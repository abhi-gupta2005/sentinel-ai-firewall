"""Policy configuration. Every change is validated in full before it is
applied, swapped in atomically, and recorded in the config_changes table with
who made it, what changed and a snapshot of the new policy."""

from __future__ import annotations

import logging
from typing import Any

import yaml
from fastapi import APIRouter, Query

from app.api.deps import Admin, Client, State
from app.api.errors import APIError
from app.api.schemas import ConfigChangeOut, PolicyChangeResult, PolicyOut, PolicyUpdate, PolicyValidation, RuntimeConfig
from app.core.policy import Policy, PolicyError, load_policy, parse_policy
from app.db.store import changed_sections

router = APIRouter(prefix="/config", tags=["configuration"])
log = logging.getLogger("sentinel.audit")


def _policy_out(policy: Policy, source: str) -> PolicyOut:
    return PolicyOut(policy=policy.model_dump(mode="json"), source=source, name=policy.name, version=policy.version)


def _parse(body: PolicyUpdate) -> Policy:
    if (body.policy is None) == (body.yaml is None):
        raise APIError(400, "bad_request", "provide exactly one of 'policy' (JSON) or 'yaml'")
    raw: Any = body.policy
    if body.yaml is not None:
        try:
            raw = yaml.safe_load(body.yaml)
        except yaml.YAMLError as exc:
            raise PolicyError(f"policy is not valid YAML: {exc}") from exc
    return parse_policy(raw)


@router.get("/policy", response_model=PolicyOut, summary="The active security policy")
def get_policy(state: State, client_id: Client) -> PolicyOut:
    return _policy_out(state.engine.policy, state.policy_source)


@router.post("/policy/validate", response_model=PolicyValidation, summary="Validate a policy without applying it")
def validate_policy(body: PolicyUpdate, state: State, client_id: Client) -> PolicyValidation:
    try:
        policy = _parse(body)
    except PolicyError as exc:
        return PolicyValidation(valid=False, errors=[str(exc)[:2000]])
    return PolicyValidation(
        valid=True,
        name=policy.name,
        version=policy.version,
        changed_sections=changed_sections(state.engine.policy, policy),
    )


@router.put("/policy", response_model=PolicyChangeResult, summary="Replace the active policy (admin)")
def update_policy(body: PolicyUpdate, state: State, actor: Admin) -> PolicyChangeResult:
    new = _parse(body)
    old = state.engine.policy
    state.engine.set_policy(new)
    state.policy_source = "api"
    change = state.config.record(actor=actor, action="update", old=old, new=new, comment=body.comment)
    log.info("policy updated", extra={"actor": actor, "to_version": new.version, "sections": change["changed_sections"]})
    return PolicyChangeResult(policy=_policy_out(new, "api"), change=ConfigChangeOut(**change))


@router.post("/policy/reset", response_model=PolicyChangeResult, summary="Reload the policy file (admin)")
def reset_policy(state: State, actor: Admin) -> PolicyChangeResult:
    new = load_policy(state.settings.resolved_policy_path())
    old = state.engine.policy
    state.engine.set_policy(new)
    state.policy_source = "file"
    change = state.config.record(actor=actor, action="reset", old=old, new=new, comment="reset to policy file")
    log.info("policy reset", extra={"actor": actor, "to_version": new.version})
    return PolicyChangeResult(policy=_policy_out(new, "file"), change=ConfigChangeOut(**change))


@router.get("/history", response_model=list[ConfigChangeOut], summary="Policy change log")
def history(state: State, client_id: Client, limit: int = Query(default=50, ge=1, le=200)) -> list[ConfigChangeOut]:
    return [ConfigChangeOut(**c) for c in state.config.history(limit)]


@router.get("/runtime", response_model=RuntimeConfig, summary="Non-secret runtime settings")
def runtime(state: State, client_id: Client) -> RuntimeConfig:
    s = state.settings
    return RuntimeConfig(
        environment=s.environment,
        provider=state.provider.describe(),
        limits={
            "max_prompt_chars": s.max_prompt_chars,
            "max_document_chars": s.max_document_chars,
            "max_documents": s.max_documents,
            "max_history_turns": s.max_history_turns,
            "max_total_chars": s.max_total_chars,
            "max_output_chars": s.max_output_chars,
            "max_tool_args_chars": s.max_tool_args_chars,
            "max_request_bytes": s.max_request_bytes,
        },
        rate_limit={"per_minute": s.rate_limit_per_minute, "burst": s.rate_limit_burst},
        auth={"api_keys_required": bool(s.client_api_keys()), "admin_key_configured": s.admin_api_key is not None},
        store_previews=s.store_previews,
        cors_origins=s.cors_origin_list(),
    )

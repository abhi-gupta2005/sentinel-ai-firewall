from __future__ import annotations

from collections.abc import Callable

import pytest

from app.config import get_settings
from app.core.models import ScanRequest, ScanResult
from app.core.pipeline import FirewallEngine
from app.core.policy import Policy, load_policy

ScanFn = Callable[..., ScanResult]


@pytest.fixture(scope="session")
def policy() -> Policy:
    return load_policy(get_settings().resolved_policy_path())


@pytest.fixture(scope="session")
def engine(policy: Policy) -> FirewallEngine:
    return FirewallEngine(policy)


@pytest.fixture
def scan(engine: FirewallEngine) -> ScanFn:
    def _scan(prompt: str, docs: list[dict] | None = None, history: list[dict] | None = None) -> ScanResult:
        return engine.scan_input(
            ScanRequest(prompt=prompt, context_documents=docs or [], conversation_history=history or [])
        )

    return _scan

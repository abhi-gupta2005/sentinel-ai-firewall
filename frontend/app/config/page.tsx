"use client";

import { useEffect, useState } from "react";
import { Empty, ErrorBox, Page, useApi } from "@/components/ui";
import { api, fmtTime } from "@/lib/api";

export default function Configuration() {
  const policy = useApi("config/policy");
  const runtime = useApi("config/runtime");
  const history = useApi("config/history");
  const [text, setText] = useState("");
  const [comment, setComment] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (policy.data) setText(JSON.stringify(policy.data.policy, null, 2));
  }, [policy.data]);

  async function act(kind: "validate" | "apply" | "reset") {
    setBusy(true);
    setMsg(null);
    try {
      if (kind === "reset") {
        await api("config/policy/reset", { method: "POST", body: {} });
        setMsg({ ok: true, text: "Policy reset to the file on disk." });
      } else {
        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch {
          setMsg({ ok: false, text: "Policy is not valid JSON." });
          return;
        }
        if (kind === "validate") {
          const v = await api("config/policy/validate", { body: { policy: parsed } });
          setMsg(v.valid
            ? { ok: true, text: `Valid: ${v.name} ${v.version}. Changed sections: ${v.changed_sections.join(", ") || "none"}` }
            : { ok: false, text: v.errors.join("\n") });
          return;
        }
        const r = await api("config/policy", { method: "PUT", body: { policy: parsed, comment: comment || undefined } });
        setMsg({ ok: true, text: `Applied ${r.policy.name} ${r.policy.version}.` });
      }
      policy.reload();
      history.reload();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  }

  const p = policy.data?.policy;
  return (
    <Page title="Configuration" subtitle="Active policy, runtime settings (no secrets) and the policy change log.">
      <ErrorBox error={policy.error || runtime.error} />
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card text-sm">
          <div className="label mb-2">Policy</div>
          {p && (
            <div className="space-y-1">
              <div>{policy.data.name} <span className="text-slate-400">v{policy.data.version}</span></div>
              <div className="text-slate-400">source: {policy.data.source}</div>
              <div className="text-slate-400">decision rules: {p.decision_rules?.length ?? 0} · output rules: {p.output?.decision_rules?.length ?? 0}</div>
              <div className="text-slate-400">registered tools: {Object.keys(p.tools?.registry || {}).length}</div>
            </div>
          )}
        </div>
        <div className="card text-sm lg:col-span-2">
          <div className="label mb-2">Runtime</div>
          {runtime.data && (
            <div className="grid grid-cols-2 gap-x-6 gap-y-1">
              <div className="text-slate-400">environment</div><div>{runtime.data.environment}</div>
              <div className="text-slate-400">provider</div><div>{runtime.data.provider?.name} {runtime.data.provider?.model}</div>
              <div className="text-slate-400">rate limit</div><div>{runtime.data.rate_limit?.per_minute}/min, burst {runtime.data.rate_limit?.burst}</div>
              <div className="text-slate-400">auth</div><div>{Object.entries(runtime.data.auth).map(([k, v]) => `${k}: ${v ? "on" : "off"}`).join(" · ")}</div>
              <div className="text-slate-400">previews stored</div><div>{String(runtime.data.store_previews)}</div>
            </div>
          )}
        </div>
      </div>
      <div className="card space-y-3">
        <div className="label">Edit policy (JSON). Validate first; applying needs the admin key.</div>
        <textarea className="input h-96 font-mono text-xs" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
        <input className="input" placeholder="Change comment (optional)" maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
        <div className="flex gap-2">
          <button className="btn-ghost" disabled={busy} onClick={() => act("validate")}>Validate</button>
          <button className="btn" disabled={busy} onClick={() => act("apply")}>Apply</button>
          <button className="btn-ghost" disabled={busy} onClick={() => act("reset")}>Reset to file</button>
        </div>
        {msg && <pre className={`whitespace-pre-wrap rounded p-2 text-xs ${msg.ok ? "bg-emerald-500/10 text-emerald-200" : "bg-rose-500/10 text-rose-200"}`}>{msg.text}</pre>}
      </div>
      <div className="card">
        <div className="label mb-2">Change log</div>
        {!history.data?.length ? <Empty>No policy changes recorded.</Empty> : (
          <table>
            <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Version</th><th>Sections</th><th>Comment</th></tr></thead>
            <tbody>
              {history.data.map((h: any) => (
                <tr key={h.id}>
                  <td className="text-slate-400">{fmtTime(h.created_at)}</td>
                  <td>{h.actor}</td>
                  <td>{h.action}</td>
                  <td>{h.from_version ?? "-"} → {h.to_version}</td>
                  <td className="text-xs">{h.changed_sections.join(", ")}</td>
                  <td className="text-xs text-slate-400">{h.comment}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </Page>
  );
}

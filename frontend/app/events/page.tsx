"use client";

import { useState } from "react";
import { DecisionBadge, Empty, ErrorBox, Page, useApi } from "@/components/ui";
import { api, fmtTime } from "@/lib/api";

const PAGE = 25;

export default function Events() {
  const [decision, setDecision] = useState("");
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const [detail, setDetail] = useState<any>(null);
  const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (decision) params.set("decision", decision);
  if (kind) params.set("kind", kind);
  if (q.trim()) params.set("q", q.trim());
  const { data, error } = useApi(`events?${params}`, 15000);
  const approvals = useApi("approvals?status=pending");

  async function open(id: string) {
    setDetail(await api(`events/${encodeURIComponent(id)}`).catch((e) => ({ error: e.message })));
  }
  async function decide(id: string, action: "approve" | "deny") {
    try {
      await api(`approvals/${encodeURIComponent(id)}/${action}`, { body: { note: `via dashboard` } });
    } catch (e) {
      alert((e as Error).message);
    }
    approvals.reload();
  }

  return (
    <Page title="Security Events" subtitle="Every firewall decision, with its explanation. Previews are secret-masked and truncated server-side.">
      {(approvals.data?.length ?? 0) > 0 && (
        <div className="card">
          <div className="label mb-2">Pending tool-call approvals</div>
          <table>
            <thead><tr><th>Tool</th><th>Principal</th><th>Arguments</th><th>Expires</th><th /></tr></thead>
            <tbody>
              {approvals.data.map((a: any) => (
                <tr key={a.id}>
                  <td className="font-mono">{a.tool_name}</td>
                  <td>{a.principal_id}</td>
                  <td className="max-w-md truncate font-mono text-xs text-slate-400">{a.args_preview}</td>
                  <td className="text-slate-400">{fmtTime(a.expires_at)}</td>
                  <td className="space-x-2 whitespace-nowrap">
                    <button className="btn text-xs" onClick={() => decide(a.id, "approve")}>Approve</button>
                    <button className="btn-ghost text-xs" onClick={() => decide(a.id, "deny")}>Deny</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <select className="input w-44" value={decision} onChange={(e) => { setDecision(e.target.value); setOffset(0); }}>
          <option value="">All decisions</option>
          {["ALLOW", "SANITIZE", "HUMAN_REVIEW", "BLOCK"].map((d) => <option key={d}>{d}</option>)}
        </select>
        <select className="input w-40" value={kind} onChange={(e) => { setKind(e.target.value); setOffset(0); }}>
          <option value="">All kinds</option>
          {["input", "output", "tool_call"].map((d) => <option key={d}>{d}</option>)}
        </select>
        <input className="input w-72" placeholder="Search request id, rule, tool, preview" value={q} maxLength={100} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
      </div>
      <ErrorBox error={error} />
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="card overflow-x-auto xl:col-span-2">
          {!data || data.items.length === 0 ? <Empty>No events match.</Empty> : (
            <table>
              <thead><tr><th>Time</th><th>Kind</th><th>Decision</th><th>Risk</th><th>Rule</th><th>Preview</th></tr></thead>
              <tbody>
                {data.items.map((e: any) => (
                  <tr key={e.request_id} className="cursor-pointer hover:bg-slate-800/50" onClick={() => open(e.request_id)}>
                    <td className="whitespace-nowrap text-slate-400">{fmtTime(e.created_at)}</td>
                    <td>{e.kind}{e.tool_name ? `:${e.tool_name}` : ""}</td>
                    <td><DecisionBadge decision={e.decision} /></td>
                    <td>{e.risk_score}</td>
                    <td className="font-mono text-xs">{e.policy_rule_id}</td>
                    <td className="max-w-xs truncate text-xs text-slate-500">{e.preview}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {data && (
            <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
              <span>{data.total} events</span>
              <div className="space-x-2">
                <button className="btn-ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Prev</button>
                <button className="btn-ghost" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
              </div>
            </div>
          )}
        </div>
        <div className="card">
          <div className="label mb-2">Event detail</div>
          {!detail ? <Empty>Select an event.</Empty> : detail.error ? <ErrorBox error={detail.error} /> : (
            <div className="space-y-2 text-sm">
              <div className="font-mono text-xs text-slate-400">{detail.request_id}</div>
              <div><DecisionBadge decision={detail.decision} /> <span className="ml-2">risk {detail.risk_score} ({detail.risk_level})</span></div>
              <div className="text-xs text-slate-400">policy {detail.policy_name} {detail.policy_version} · rule {detail.policy_rule_id}</div>
              <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-2 text-xs">{JSON.stringify(detail.details, null, 2)}</pre>
            </div>
          )}
        </div>
      </div>
    </Page>
  );
}

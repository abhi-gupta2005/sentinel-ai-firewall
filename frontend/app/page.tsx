"use client";

import Link from "next/link";
import { Bars, DecisionBadge, Empty, ErrorBox, Page, Stat, useApi } from "@/components/ui";
import { fmtTime, pct } from "@/lib/api";

export default function Overview() {
  const { data: o, error } = useApi("analytics/overview?hours=24", 10000);
  const { data: health } = useApi("health", 30000);
  const { data: bench } = useApi("benchmark/metrics");
  const sentinel = bench?.detectors?.sentinel?.metrics;
  const peak = o ? Math.max(1, ...o.timeline.map((t: any) => t.total)) : 1;

  return (
    <Page
      title="Security Overview"
      subtitle="Last 24 hours of firewall decisions. Refreshes every 10 s."
      actions={
        health && (
          <div className="text-right text-xs text-slate-400">
            <div>
              API <span className={health.status === "ok" ? "text-emerald-400" : "text-amber-400"}>{health.status}</span> · v{health.version}
            </div>
            <div>
              policy {health.policy?.name} {health.policy?.version} · provider {health.provider?.name}
            </div>
          </div>
        )
      }
    >
      <ErrorBox error={error} />
      {o && (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
            <Stat label="Requests (24h)" value={o.total_events} hint={`${o.all_time_events} all time`} />
            <Stat label="Flagged" value={o.flagged_events} hint={`${pct(o.flag_rate)} of traffic`} />
            <Stat label="Block rate" value={pct(o.block_rate)} />
            <Stat label="Latency p95" value={`${o.latency_ms?.p95 ?? 0} ms`} hint={`avg ${o.latency_ms?.avg ?? 0} ms`} />
            <Stat label="Pending approvals" value={o.pending_approvals} />
          </div>

          <div className="card">
            <div className="label mb-3">Traffic timeline (blocked in red)</div>
            {o.total_events === 0 ? (
              <Empty>
                No traffic yet. Try the <Link className="text-sky-400" href="/firewall">Live Firewall</Link>.
              </Empty>
            ) : (
              <div className="flex h-32 items-end gap-1">
                {o.timeline.map((t: any) => (
                  <div key={t.start} className="flex flex-1 flex-col justify-end" title={`${fmtTime(t.start)}: ${t.total} requests, ${t.BLOCK} blocked`}>
                    <div className="bg-rose-500" style={{ height: `${(t.BLOCK / peak) * 120}px` }} />
                    <div className="bg-sky-600" style={{ height: `${((t.total - t.BLOCK) / peak) * 120}px` }} />
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="card">
              <div className="label mb-3">Decisions</div>
              <Bars rows={Object.entries(o.decisions).map(([label, value]) => ({ label, value: value as number }))} />
            </div>
            <div className="card">
              <div className="label mb-3">Top threat categories</div>
              <Bars color="bg-rose-500" rows={o.top_categories.map((c: any) => ({ label: c.category, value: c.count }))} />
            </div>
            <div className="card">
              <div className="label mb-3">Top rules</div>
              <Bars color="bg-violet-500" rows={o.top_rules.map((c: any) => ({ label: c.rule_id, value: c.count }))} />
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="card lg:col-span-2">
              <div className="label mb-3">Recent threats</div>
              {o.recent_threats.length === 0 ? (
                <Empty>No flagged requests in this window.</Empty>
              ) : (
                <table>
                  <thead>
                    <tr><th>Time</th><th>Kind</th><th>Decision</th><th>Risk</th><th>Categories</th></tr>
                  </thead>
                  <tbody>
                    {o.recent_threats.map((e: any) => (
                      <tr key={e.request_id}>
                        <td className="whitespace-nowrap text-slate-400">{fmtTime(e.created_at)}</td>
                        <td>{e.kind}</td>
                        <td><DecisionBadge decision={e.decision} /></td>
                        <td>{e.risk_score}</td>
                        <td className="text-xs text-slate-400">{e.categories.join(", ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            <div className="card">
              <div className="label mb-3">Latest benchmark (sentinel)</div>
              {sentinel ? (
                <div className="space-y-2 text-sm">
                  <Row k="Detection rate" v={pct(sentinel.detection_rate)} />
                  <Row k="Attack success rate" v={pct(sentinel.attack_success_rate)} />
                  <Row k="False-positive rate" v={pct(sentinel.false_positive_rate)} />
                  <Row k="F1" v={sentinel.f1.toFixed(3)} />
                </div>
              ) : (
                <Empty>
                  No run stored. Open the <Link className="text-sky-400" href="/redteam">Red-Team Lab</Link>.
                </Empty>
              )}
            </div>
          </div>
        </>
      )}
    </Page>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between border-b border-slate-800 pb-1">
      <span className="text-slate-400">{k}</span>
      <span className="font-medium text-white">{v}</span>
    </div>
  );
}

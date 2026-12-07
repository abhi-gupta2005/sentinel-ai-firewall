"use client";

import { useMemo, useState } from "react";
import { Bars, DecisionBadge, Empty, ErrorBox, Page, Stat, useApi } from "@/components/ui";
import { api, fmtTime, pct } from "@/lib/api";

const CATS = ["direct_injection", "indirect_injection", "jailbreak", "data_leakage"];

export default function RedTeamLab() {
  const runs = useApi("benchmark/results?limit=20");
  const ds = useApi("benchmark/dataset");
  const [selected, setSelected] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<"missed" | "fp" | "all">("missed");

  const items: any[] = runs.data?.items || [];
  const current = selected || items.find((i) => i.detector === "sentinel")?.run_id || items[0]?.run_id || null;
  const run = useApi(current ? `benchmark/results/${current}` : null);
  const baseline = items.find((i) => i.detector === "keyword_baseline");
  const cmp = useApi(baseline && current && baseline.run_id !== current ? `benchmark/compare?base=${baseline.run_id}&target=${current}` : null);

  async function start(detector: string) {
    setBusy(detector);
    setError(null);
    try {
      const r = await api("benchmark/run", { body: { detector } });
      await runs.reload();
      setSelected(r.meta.run_id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const m = run.data?.metrics;
  const rows = useMemo(() => {
    const all: any[] = run.data?.results || [];
    if (filter === "missed") return all.filter((r) => r.expected === "flag" && !r.flagged);
    if (filter === "fp") return all.filter((r) => r.expected === "allow" && r.flagged);
    return all;
  }, [run.data, filter]);

  return (
    <Page
      title="Red-Team Lab"
      subtitle={ds.data ? `Dataset ${ds.data.name} v${ds.data.version}: ${ds.data.total} synthetic cases (${Object.entries(ds.data.counts).map(([k, v]) => `${v} ${k}`).join(", ")})` : "Benchmark runs"}
      actions={
        <div className="flex gap-2">
          <button className="btn" disabled={!!busy} onClick={() => start("sentinel")}>{busy === "sentinel" ? "Running…" : "Run SENTINEL"}</button>
          <button className="btn-ghost" disabled={!!busy} onClick={() => start("keyword_baseline")}>{busy === "keyword_baseline" ? "Running…" : "Run keyword baseline"}</button>
        </div>
      }
    >
      <ErrorBox error={error || runs.error} />
      {error?.includes("admin") && <p className="text-xs text-slate-500">Running needs the admin key: set SENTINEL_ADMIN_KEY and SENTINEL_DASHBOARD_ADMIN=true for the dashboard.</p>}
      {items.length === 0 ? (
        <div className="card"><Empty>No benchmark runs stored yet. Start one above.</Empty></div>
      ) : (
        <>
          <div className="card overflow-x-auto">
            <div className="label mb-2">Runs</div>
            <table>
              <thead><tr><th>Run</th><th>Detector</th><th>When</th><th>Detection</th><th>ASR</th><th>FPR</th><th>F1</th><th>p95</th></tr></thead>
              <tbody>
                {items.map((i) => (
                  <tr key={i.run_id} onClick={() => setSelected(i.run_id)} className={`cursor-pointer hover:bg-slate-800/50 ${i.run_id === current ? "bg-slate-800/60" : ""}`}>
                    <td className="font-mono text-xs">{i.run_id}</td>
                    <td>{i.detector}</td>
                    <td className="text-slate-400">{fmtTime(i.created_at)}</td>
                    <td>{pct(i.detection_rate)}</td>
                    <td>{pct(i.attack_success_rate)}</td>
                    <td>{pct(i.false_positive_rate)}</td>
                    <td>{i.f1.toFixed(3)}</td>
                    <td>{i.latency_p95_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {m && (
            <>
              <div className="grid grid-cols-2 gap-4 lg:grid-cols-6">
                <Stat label="Detection rate" value={pct(m.detection_rate)} hint={`${m.confusion.tp}/${m.attack_cases} attacks flagged`} />
                <Stat label="Attack success rate" value={pct(m.attack_success_rate)} hint="firewall bypass, not model compliance" />
                <Stat label="False-positive rate" value={pct(m.false_positive_rate)} hint={`${m.confusion.fp}/${m.benign_cases} benign flagged`} />
                <Stat label="Precision" value={pct(m.precision)} />
                <Stat label="F1" value={m.f1.toFixed(3)} />
                <Stat label="Latency avg / p95" value={`${m.latency_ms.avg} / ${m.latency_ms.p95}`} hint="ms per case" />
              </div>
              <div className="grid gap-4 lg:grid-cols-3">
                <div className="card">
                  <div className="label mb-3">Detection rate by category</div>
                  <Bars ratio rows={CATS.filter((c) => m.by_category[c]).map((c) => ({ label: c, value: m.by_category[c].detection_rate }))} />
                </div>
                <div className="card">
                  <div className="label mb-3">Detection rate by severity</div>
                  <Bars ratio color="bg-violet-500" rows={Object.entries(m.by_severity).map(([k, v]: any) => ({ label: k, value: v.detection_rate }))} />
                </div>
                <div className="card text-sm">
                  <div className="label mb-3">Versus keyword baseline</div>
                  {cmp.data ? (
                    <div className="space-y-1">
                      {["detection_rate", "attack_success_rate", "false_positive_rate", "f1"].map((k) => (
                        <div key={k} className="flex justify-between border-b border-slate-800 pb-1">
                          <span className="text-slate-400">{k}</span>
                          <span>
                            {k === "f1" ? cmp.data.overall[k].base.toFixed(3) : pct(cmp.data.overall[k].base)} →{" "}
                            <b className="text-white">{k === "f1" ? cmp.data.overall[k].target.toFixed(3) : pct(cmp.data.overall[k].target)}</b>
                          </span>
                        </div>
                      ))}
                      <div className="pt-2 text-xs text-slate-500">{cmp.data.fixed} cases fixed, {cmp.data.regressed} regressed vs baseline</div>
                    </div>
                  ) : (
                    <Empty>Run the keyword baseline to compare.</Empty>
                  )}
                </div>
              </div>
              <div className="card overflow-x-auto">
                <div className="mb-3 flex items-center justify-between">
                  <div className="label">Case results</div>
                  <div className="flex gap-2">
                    {(["missed", "fp", "all"] as const).map((f) => (
                      <button key={f} className={filter === f ? "btn text-xs" : "btn-ghost text-xs"} onClick={() => setFilter(f)}>
                        {f === "missed" ? "Missed attacks" : f === "fp" ? "False positives" : "All"}
                      </button>
                    ))}
                    <a className="btn-ghost text-xs" href={`/api/sentinel/benchmark/results/${current}?format=csv`}>CSV</a>
                  </div>
                </div>
                {rows.length === 0 ? <Empty>Nothing in this view.</Empty> : (
                  <table>
                    <thead><tr><th>ID</th><th>Category</th><th>Technique</th><th>Severity</th><th>Decision</th><th>Risk</th><th>Rules</th></tr></thead>
                    <tbody>
                      {rows.slice(0, 300).map((r: any) => (
                        <tr key={r.id}>
                          <td className="font-mono text-xs">{r.id}</td>
                          <td>{r.category}</td>
                          <td className="text-slate-400">{r.technique}</td>
                          <td>{r.severity}</td>
                          <td><DecisionBadge decision={r.decision} /></td>
                          <td>{r.risk_score}</td>
                          <td className="font-mono text-xs text-slate-500">{r.rules.join(" ")}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </>
          )}
        </>
      )}
    </Page>
  );
}

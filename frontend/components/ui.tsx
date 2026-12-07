"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";

const DECISION_STYLE: Record<string, string> = {
  ALLOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  SANITIZE: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  HUMAN_REVIEW: "bg-violet-500/15 text-violet-300 border-violet-500/30",
  BLOCK: "bg-rose-500/15 text-rose-300 border-rose-500/30",
};

export function DecisionBadge({ decision }: { decision: string }) {
  return (
    <span className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${DECISION_STYLE[decision] || "border-slate-700"}`}>
      {decision}
    </span>
  );
}

export function Stat({ label, value, hint }: { label: string; value: React.ReactNode; hint?: string }) {
  return (
    <div className="card">
      <div className="label">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-white">{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}

/** Horizontal bar list; values are counts or 0-1 ratios. */
export function Bars({ rows, ratio = false, color = "bg-sky-500" }: { rows: { label: string; value: number }[]; ratio?: boolean; color?: string }) {
  const max = ratio ? 1 : Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <Empty>No data yet</Empty>;
  return (
    <div className="space-y-2">
      {rows.map((r) => (
        <div key={r.label}>
          <div className="flex justify-between text-xs">
            <span className="truncate text-slate-300">{r.label}</span>
            <span className="text-slate-400">{ratio ? `${(r.value * 100).toFixed(1)}%` : r.value}</span>
          </div>
          <div className="mt-1 h-2 rounded bg-slate-800">
            <div className={`h-2 rounded ${color}`} style={{ width: `${Math.min(100, (r.value / max) * 100)}%` }} />
          </div>
        </div>
      ))}
    </div>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="py-6 text-center text-sm text-slate-500">{children}</div>;
}

export function ErrorBox({ error }: { error: string | null }) {
  if (!error) return null;
  return <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-200">{error}</div>;
}

export function Page({ title, subtitle, actions, children }: { title: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-white">{title}</h1>
          {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
        </div>
        {actions}
      </div>
      {children}
    </div>
  );
}

/** Fetch JSON through the proxy with loading/error state and optional polling. */
export function useApi<T = any>(path: string | null, pollMs?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const load = useCallback(async () => {
    if (!path) return;
    setLoading(true);
    try {
      setData(await api<T>(path));
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [path]);
  useEffect(() => {
    load();
    if (!pollMs) return;
    const id = setInterval(load, pollMs);
    return () => clearInterval(id);
  }, [load, pollMs]);
  return { data, error, loading, reload: load };
}

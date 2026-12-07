/**
 * Server-side proxy to the SENTINEL API. API keys live in server env vars and
 * are attached here, so they never reach the browser. Only /api/v1/* paths
 * are forwarded; the admin key is forwarded only when explicitly enabled.
 */
import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const API_URL = (process.env.SENTINEL_API_URL || "http://localhost:8000").replace(/\/+$/, "");
const SAFE_SEGMENT = /^[A-Za-z0-9_.-]+$/;

async function forward(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  const { path } = await ctx.params;
  if (!path.length || path.some((s) => !SAFE_SEGMENT.test(s) || s === "..")) {
    return NextResponse.json({ error: { code: "bad_path", message: "invalid path" } }, { status: 400 });
  }
  const url = `${API_URL}/api/v1/${path.join("/")}${req.nextUrl.search}`;
  const headers: Record<string, string> = { Accept: req.headers.get("accept") || "application/json" };
  const ctype = req.headers.get("content-type");
  if (ctype) headers["Content-Type"] = ctype;
  if (process.env.SENTINEL_API_KEY) headers["X-API-Key"] = process.env.SENTINEL_API_KEY;
  if (process.env.SENTINEL_DASHBOARD_ADMIN === "true" && process.env.SENTINEL_ADMIN_KEY) {
    headers["X-Admin-Key"] = process.env.SENTINEL_ADMIN_KEY;
  }
  // Pass the visitor's IP on for per-user rate limiting. Use the last hop: the one
  // appended by the hosting platform's load balancer, which the visitor cannot forge.
  const hops = (req.headers.get("x-forwarded-for") || "").split(",").map((s) => s.trim()).filter(Boolean);
  const visitor = hops.at(-1) || req.headers.get("x-real-ip");
  if (visitor) headers["X-Forwarded-For"] = visitor;
  const body = req.method === "GET" || req.method === "HEAD" ? undefined : await req.text();
  try {
    const res = await fetch(url, { method: req.method, headers, body, cache: "no-store" });
    const out = new NextResponse(await res.arrayBuffer(), { status: res.status });
    for (const h of ["content-type", "content-disposition", "x-request-id", "retry-after"]) {
      const v = res.headers.get(h);
      if (v) out.headers.set(h, v);
    }
    return out;
  } catch {
    return NextResponse.json(
      { error: { code: "upstream_unavailable", message: `SENTINEL API not reachable at ${API_URL}` } },
      { status: 502 },
    );
  }
}

export { forward as GET, forward as POST, forward as PUT };

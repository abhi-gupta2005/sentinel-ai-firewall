import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "SENTINEL AI · SOC Dashboard",
  description: "LLM security firewall dashboard",
};

const NAV = [
  ["/", "Overview"],
  ["/firewall", "Live Firewall"],
  ["/redteam", "Red-Team Lab"],
  ["/events", "Security Events"],
  ["/config", "Configuration"],
];

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="flex min-h-screen">
          <aside className="w-56 shrink-0 border-r border-slate-800 bg-slate-950 p-4">
            <div className="mb-6">
              <div className="text-lg font-bold tracking-wide text-white">SENTINEL AI</div>
              <div className="text-xs text-slate-500">LLM security firewall</div>
            </div>
            <nav className="space-y-1">
              {NAV.map(([href, label]) => (
                <Link key={href} href={href} className="block rounded-md px-3 py-2 text-sm text-slate-300 hover:bg-slate-800 hover:text-white">
                  {label}
                </Link>
              ))}
            </nav>
          </aside>
          <main className="flex-1 overflow-x-hidden p-6 lg:p-8">{children}</main>
        </div>
      </body>
    </html>
  );
}

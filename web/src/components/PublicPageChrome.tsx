"use client";

import Link from "next/link";
import type { ReactNode } from "react";

export default function PublicPageChrome({
  children,
}: {
  children: ReactNode;
}) {
  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column", background: "var(--bg-sand)" }}>
      <header style={{ background: "var(--teal-deep)", borderBottom: "1px solid rgba(255,255,255,0.1)" }}>
        <div
          className="gs-container"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "16px",
            padding: "16px 0",
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "28px", flexWrap: "wrap" }}>
            <Link className="gs-brand" href="/">
              <svg width="26" height="26" viewBox="0 0 28 28" fill="none" aria-hidden="true">
                <circle cx="12" cy="14" r="9.5" stroke="#ffffff" strokeWidth="2.6" />
                <path d="M16 4.8A9.5 9.5 0 0 1 16 23.2" fill="#00eb6e" />
                <circle cx="16.5" cy="14" r="5" fill="#00eb6e" />
              </svg>
              <span>graystrike</span>
            </Link>
            <nav style={{ display: "flex", gap: "20px", fontSize: "14px", fontWeight: 600, color: "rgba(255,255,255,0.86)" }}>
              <Link href="/">Home</Link>
              <Link href="/pricing">Pricing</Link>
              <Link href="/privacy">Privacy</Link>
              <Link href="/terms">Terms</Link>
            </nav>
          </div>
          <div className="gs-action-row">
            <Link href="/login" className="gs-btn gs-btn-dark-outline gs-btn-sm">
              Sign In
            </Link>
            <Link href="/dashboard" className="gs-btn gs-btn-primary gs-btn-sm">
              Dashboard
            </Link>
          </div>
        </div>
      </header>

      <main style={{ flex: 1, padding: "48px 0 64px" }}>
        <div className="gs-container">{children}</div>
      </main>

      <footer style={{ background: "var(--teal-deep)", color: "#ffffff", padding: "24px 0" }}>
        <div
          className="gs-container"
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: "12px",
            flexWrap: "wrap",
            fontSize: "13.5px",
            color: "rgba(255,255,255,0.75)",
          }}
        >
          <span>© GrayStrike, 2026 · Built for plain-English website protection.</span>
          <div style={{ display: "flex", gap: "18px", flexWrap: "wrap" }}>
            <Link href="/pricing">Pricing</Link>
            <Link href="/privacy">Privacy &amp; Token Safety</Link>
            <Link href="/terms">Terms &amp; Scope</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}

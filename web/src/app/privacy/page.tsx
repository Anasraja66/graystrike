import PublicPageChrome from "@/components/PublicPageChrome";

export default function PrivacyPage() {
  return (
    <PublicPageChrome>
      <div style={{ maxWidth: "760px", display: "grid", gap: "20px" }}>
        <div>
          <h1 style={{ margin: "0 0 8px", fontSize: "clamp(28px, 4vw, 38px)", fontWeight: 800, color: "var(--teal-deep)" }}>
            Privacy &amp; Temporary Credential Safety Policy
          </h1>
          <p style={{ margin: 0, fontSize: "16px", color: "var(--ink-secondary)" }}>
            Last updated: December 2026 · GrayStrike Security Platform (Anas Technology Ltd)
          </p>
        </div>

        <article className="gs-legal-card">
          <div>
            <h2>1. Zero Persistence for Temporary Tokens &amp; Login Cookies</h2>
            <p>
              Optional session cookies, Bearer headers, Cloudflare WAF tokens, and GitHub tokens entered in GrayStrike are kept strictly in active memory for the duration of your requested scan, shield update, or pull request and are never written to our audit logs or databases.
            </p>
          </div>
          <div>
            <h2>2. Domain Ownership &amp; Network Boundaries</h2>
            <p>
              Public Health Checks inspect publicly reachable HTTP security headers, TLS status, and DNS TXT authentication posture cleanly without modifying target sites. Full site scans and login-protected page inspections require verified domain ownership (HTML meta tag, DNS TXT record, or <code>.well-known</code> token), and private internal IP ranges are blocked before any request runs.
            </p>
          </div>
          <div>
            <h2>3. Organization Isolation &amp; Audit Records</h2>
            <p>
              Saved scan summaries, 24/7 monitoring alerts, and Team Fix requests are stored with strict organization boundaries so only authorized members of your workspace can inspect or approve them.
            </p>
          </div>
          <div>
            <h2>4. Compliance Evidence Disclaimer</h2>
            <p>
              GrayStrike reports and Cyber Essentials / NIS 2 packs summarize automated technical checks to help teams prepare documentation and do not constitute formal regulatory accreditation by a certification body.
            </p>
          </div>
        </article>
      </div>
    </PublicPageChrome>
  );
}

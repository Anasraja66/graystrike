import PublicPageChrome from "@/components/PublicPageChrome";

export default function TermsPage() {
  return (
    <PublicPageChrome>
      <div style={{ maxWidth: "760px", display: "grid", gap: "20px" }}>
        <div>
          <h1 style={{ margin: "0 0 8px", fontSize: "clamp(28px, 4vw, 38px)", fontWeight: 800, color: "var(--teal-deep)" }}>
            Terms of Service &amp; Authorized Security Scope
          </h1>
          <p style={{ margin: 0, fontSize: "16px", color: "var(--ink-secondary)" }}>
            Effective: December 2026 · GrayStrike Security Platform (Anas Technology Ltd)
          </p>
        </div>

        <article className="gs-legal-card">
          <div>
            <h2>1. Authorized Websites Only</h2>
            <p>
              By submitting any website URL, domain, or GitHub repository into GrayStrike, you confirm that you own the asset or hold explicit authorization from its owner to perform non-destructive security inspections and remediation checks.
            </p>
          </div>
          <div>
            <h2>2. Safe Non-Destructive Checks &amp; Code Gates</h2>
            <p>
              GrayStrike does not push code changes directly to protected production branches (such as <code>main</code> or <code>master</code>). Automated fixes are staged on isolated branches or provided as copy-paste rules requiring explicit approval by your team.
            </p>
          </div>
          <div>
            <h2>3. Collaborator Access for Done-For-You Fixes</h2>
            <p>
              When requesting Done-For-You team remediation, never send primary hosting or account passwords over chat. Use limited temporary collaborator access (such as Hostinger Account Sharing or Cloudflare domain invitations for <code>security@graystrike.co.uk</code>), which you can revoke immediately once verification is complete.
            </p>
          </div>
          <div>
            <h2>4. Subscriptions &amp; Cancellation</h2>
            <p>
              Paid workspace plans can be upgraded, downgraded, or canceled anytime from Pricing or your workspace billing settings without lock-in contracts.
            </p>
          </div>
        </article>
      </div>
    </PublicPageChrome>
  );
}

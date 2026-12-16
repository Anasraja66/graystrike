import { useState, type FormEvent } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  BadgeCheck,
  Check,
  CheckCircle2,
  ChevronRight,
  CircleAlert,
  Clock3,
  Code2,
  Fingerprint,
  GitBranch,
  HeartHandshake,
  Loader2,
  LockKeyhole,
  Menu,
  ScanLine,
  Shield,
  ShieldCheck,
  Sparkles,
  Workflow,
  X,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import scanPreview from "@/assets/graystrike-scan-product.png";

const API_BASE = (import.meta.env["VITE_API_BASE_URL"] || "").replace(/\/$/, "");

type AuditFinding = {
  cwe: string;
  title: string;
  severity: string;
  location: string;
  confidence?: string;
  evidence?: {
    request?: string;
    response_status?: number;
    observed_header?: string;
    note?: string;
  };
  repaired_code?: string | null;
  smt_verified?: boolean;
  z3_verdict?: string;
};

type ShieldRule = {
  cwe: string;
  rule_name: string;
  action: string;
  rule_snippet: string;
};

type CloudShieldResponse = {
  status: string;
  shield_id: string;
  domain: string;
  provider: string;
  active_waf_rules: number;
  rules: ShieldRule[];
};

type AuditResponse = {
  status: string;
  scan_mode?: string;
  target_url: string;
  target_domain: string;
  audit_duration_seconds: number;
  findings_count: number;
  findings: AuditFinding[];
  limitations?: string[];
  error?: string;
  pull_request_branch?: string;
};

type DomainChallenge = {
  status: string;
  domain: string;
  normalized_url: string;
  token: string;
  dns_txt_record: { type: string; host: string; value: string };
  http_well_known: { url: string; expected_body: string };
  instructions?: string[];
  errors?: string[];
};

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "GrayStrike — Find it. Fix it. Get back to work." },
      {
        name: "description",
        content:
          "Find security gaps, review fixes, and protect your website and apps with GrayStrike. Security that works in the background.",
      },
      { property: "og:title", content: "GrayStrike — Find it. Fix it. Get back to work." },
      {
        property: "og:description",
        content:
          "Find security gaps, review fixes, and protect your website and apps with GrayStrike.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: GrayStrikeHome,
});

const issues = [
  {
    number: "01",
    icon: CircleAlert,
    title: "Endless false alarms",
    copy: "When every warning sounds urgent, the real risks are harder to spot.",
  },
  {
    number: "02",
    icon: Clock3,
    title: "Slow patching cycles",
    copy: "Small security gaps linger while fixes wait in an already busy queue.",
  },
  {
    number: "03",
    icon: Workflow,
    title: "Room for human error",
    copy: "Manual checks miss things. Repeatable security shouldn't rely on memory.",
  },
];

const safeguards = [
  {
    icon: BadgeCheck,
    title: "Findings you can trust",
    copy: "Every finding is checked before it reaches your team.",
  },
  {
    icon: Sparkles,
    title: "Fixes ready to review",
    copy: "Get a practical repair alongside a clear explanation of the issue.",
  },
  {
    icon: ShieldCheck,
    title: "Protection around the clock",
    copy: "Keep an eye on your digital systems, not just during office hours.",
  },
];

const steps = [
  {
    number: "01",
    icon: ScanLine,
    title: "Connect your website",
    copy: "Start with your website or repository. No security expertise required.",
  },
  {
    number: "02",
    icon: Fingerprint,
    title: "GrayStrike checks for gaps",
    copy: "A background scan looks for the issues that put your business at risk.",
  },
  {
    number: "03",
    icon: GitBranch,
    title: "Review and apply fixes",
    copy: "See what changed, understand why, and decide when to apply the fix.",
  },
];

const productPillars = [
  { icon: ShieldCheck, label: "Evidence-backed findings" },
  { icon: Code2, label: "Reviewable repairs" },
  { icon: LockKeyhole, label: "Security, built in" },
];

function GrayStrikeHome() {
  const [website, setWebsite] = useState("");
  const [scanMessage, setScanMessage] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [auditResult, setAuditResult] = useState<AuditResponse | null>(null);
  const [verificationChallenge, setVerificationChallenge] = useState<DomainChallenge | null>(null);
  const [verifyingDomain, setVerifyingDomain] = useState(false);
  const [shieldResult, setShieldResult] = useState<CloudShieldResponse | null>(null);
  const [shieldLoading, setShieldLoading] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  async function handleEnableShield() {
    if (!auditResult) return;
    setShieldLoading(true);
    try {
      const cweIds = auditResult.findings.map((f) => f.cwe);
      const res = await fetch(`${API_BASE}/api/v1/audit/enable-cloud-shield`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_url: auditResult.target_url,
          cwe_ids: cweIds.length > 0 ? cweIds : undefined,
          provider: "cloudflare",
        }),
      });
      if (res.ok) {
        const data: CloudShieldResponse = await res.json();
        setShieldResult(data);
      }
    } finally {
      setShieldLoading(false);
    }
  }

  async function executeAudit(targetUrl: string, scanMode: "live" | "demo") {
    setShieldResult(null);
    setIsScanning(true);
    setScanMessage(
      scanMode === "demo"
        ? "Running isolated sandbox demo audit..."
        : "Checking domain authorization and running non-destructive security assessment...",
    );

    try {
      const authToken =
        typeof window !== "undefined" ? window.sessionStorage.getItem("gs_access_token") : null;
      const reqHeaders: Record<string, string> = { "Content-Type": "application/json" };
      if (authToken) {
        reqHeaders["Authorization"] = `Bearer ${authToken}`;
      }
      const response = await fetch(`${API_BASE}/api/v1/audit/run-url-audit`, {
        method: "POST",
        headers: reqHeaders,
        body: JSON.stringify({
          target_url: targetUrl,
          client_name: "Web Visitor",
          environment: "ci_cd_sandbox",
          user_role: "secops_admin",
          auto_remediate: true,
          scan_mode: scanMode,
        }),
      });

      const data = await response.json().catch(() => ({}));
      const blockedPayload = data?.detail?.status === "BLOCKED_UNVERIFIED_DOMAIN" ? data.detail : data;

      if (response.status === 403 && blockedPayload?.status === "BLOCKED_UNVERIFIED_DOMAIN") {
        setAuditResult(null);
        setVerificationChallenge(blockedPayload.challenge as DomainChallenge);
        setScanMessage(
          `Domain ownership verification required before live scanning ${blockedPayload.target_domain}.`,
        );
        return;
      }

      if (!response.ok) {
        setAuditResult(null);
        const detailText =
          typeof data?.detail === "string"
            ? data.detail
            : data?.detail?.error || `Request blocked or failed (status ${response.status}).`;
        setScanMessage(detailText);
        return;
      }

      if (data.status === "TARGET_UNREACHABLE" || data.status?.startsWith("BLOCKED_")) {
        setAuditResult(null);
        setScanMessage(data.error || "Target could not be scanned.");
        return;
      }

      setVerificationChallenge(null);
      setAuditResult(data as AuditResponse);
      const verifiedCount = (data.findings || []).filter((f: AuditFinding) => f.smt_verified).length;
      const modeText = data.scan_mode === "SANDBOX_DEMO_SIMULATION" ? "SANDBOX DEMO" : "LIVE HTTP CHECK";
      setScanMessage(
        `Completed in ${data.audit_duration_seconds}s (${modeText}): ${data.findings_count} findings observed, ${verifiedCount} checked UNSAT in Z3 subset.`,
      );
    } catch {
      setScanMessage("Could not reach the audit server. Make sure the local backend API is running.");
    } finally {
      setIsScanning(false);
    }
  }

  async function handleConfirmDomainVerification() {
    if (!verificationChallenge) return;
    setVerifyingDomain(true);
    setScanMessage(`Verifying DNS TXT / HTTP token for ${verificationChallenge.domain}...`);
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/verify-domain/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_url: verificationChallenge.normalized_url }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.verified) {
        setScanMessage(`Verified ${data.domain} via ${data.method}. Starting live audit...`);
        await executeAudit(verificationChallenge.normalized_url, "live");
      } else {
        setVerificationChallenge((prev) =>
          prev
            ? {
                ...prev,
                errors: Array.isArray(data?.errors)
                  ? data.errors
                  : [data?.detail || "Verification token was not detected yet."],
              }
            : prev,
        );
        setScanMessage("Ownership token not detected yet. Confirm DNS TXT / HTTP file propagation and retry.");
      }
    } catch {
      setScanMessage("Could not reach the verification endpoint.");
    } finally {
      setVerifyingDomain(false);
    }
  }

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const raw = website.trim();
    if (!raw) {
      setScanMessage("Enter your website or app address to run an instant audit.");
      return;
    }

    const normalizedUrl = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    setWebsite(normalizedUrl);
    await executeAudit(normalizedUrl, "live");
  }

  return (
    <main id="home">
      <header className="site-header">
        <div className="site-header-inner">
          <a className="brand" href="#home" aria-label="GrayStrike home">
            <span className="brand-mark"><Shield aria-hidden="true" /></span>
            <span>Gray<span className="brand-name-accent">Strike</span></span>
          </a>

          <nav className={`desktop-nav${menuOpen ? " nav-open" : ""}`} aria-label="Main navigation">
            <a href="#platform" onClick={() => setMenuOpen(false)}>Platform</a>
            <a href="#why-graystrike" onClick={() => setMenuOpen(false)}>The problem</a>
            <a href="#how-it-works" onClick={() => setMenuOpen(false)}>How it works</a>
            <a href="#trust" onClick={() => setMenuOpen(false)}>Trust &amp; compliance</a>
          </nav>

          <div className="header-cta">
            <Button asChild size="sm" className="button-blue header-start">
              <a href="#free-scan">Start securing <ArrowUpRight aria-hidden="true" /></a>
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="mobile-menu-toggle"
              aria-label={menuOpen ? "Close navigation" : "Open navigation"}
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen(!menuOpen)}
            >
              {menuOpen ? <X aria-hidden="true" /> : <Menu aria-hidden="true" />}
            </Button>
          </div>
        </div>
      </header>

      <section className="hero-section" id="platform">
        <div className="hero-layout page-width">
          <div className="hero-copy">
            <a className="hero-eyebrow" href="#platform">
              <span className="eyebrow-icon"><ShieldCheck aria-hidden="true" /></span>
              <span>Security should fix itself.</span>
              <ArrowRight aria-hidden="true" />
            </a>
            <h1>Autonomous security.<br />Automatic code repair.<br /><span>Zero effort.</span></h1>
            <p className="hero-description">
              Stop worrying about security gaps. GrayStrike finds vulnerabilities in your digital
              systems and helps you fix what matters—without the noise.
            </p>

            <form className="scan-form" id="free-scan" onSubmit={handleScan}>
              <label className="sr-only" htmlFor="scan-website">Your website or app URL</label>
              <div className="url-input-wrap">
                <LockKeyhole aria-hidden="true" />
                <input
                  id="scan-website"
                  name="website"
                  type="text"
                  inputMode="url"
                  placeholder="Enter your website or app URL"
                  autoComplete="url"
                  value={website}
                  onChange={(event) => {
                    setWebsite(event.target.value);
                    if (scanMessage) setScanMessage("");
                  }}
                />
                <span className="https-hint">https://</span>
              </div>
              <Button type="submit" className="button-blue scan-button" disabled={isScanning}>
                {isScanning ? (
                  <>Scanning <Loader2 className="animate-spin" aria-hidden="true" /></>
                ) : (
                  <>Scan free <ArrowRight aria-hidden="true" /></>
                )}
              </Button>
              {scanMessage && (
                <p className={`scan-feedback${auditResult && !isScanning ? " scan-feedback-success" : ""}`} role="status">
                  {scanMessage}
                </p>
              )}
            </form>
            <div className="hero-note">
              <span className="note-check"><Check aria-hidden="true" /></span>
              <span>No card needed</span>
              <span className="note-separator" aria-hidden="true">·</span>
              <span>Know what needs fixing</span>
            </div>

            <div className="trust-strip" aria-label="Security that fits into your workflow">
              {productPillars.map(({ icon: Icon, label }) => (
                <span key={label}><Icon aria-hidden="true" />{label}</span>
              ))}
            </div>
          </div>

          <div className="hero-visual" aria-label={auditResult ? `Audit report for ${auditResult.target_domain}` : "Example GrayStrike security audit"}>
            <div className="visual-topline">
              <span className="visual-live">
                <span />
                {verificationChallenge
                  ? `Verify · ${verificationChallenge.domain}`
                  : auditResult
                    ? `Audit · ${auditResult.target_domain}`
                    : "Example audit"}
              </span>
              <span className="visual-caption">
                {verificationChallenge
                  ? "OWNERSHIP CHECK REQUIRED"
                  : auditResult
                    ? `${auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION" ? "SANDBOX DEMO" : "LIVE CHECK"} · ${auditResult.findings_count} FINDINGS`
                    : "CLEAR. CHECKED. READY."}
              </span>
            </div>
            {verificationChallenge ? (
              <div className="live-audit-panel">
                <div className="live-audit-summary">
                  <div>
                    <strong>Verify Domain Ownership</strong>
                    <span>Authorize live scanning for {verificationChallenge.domain} via DNS TXT or HTTP file</span>
                  </div>
                  <div className="live-audit-actions">
                    <button
                      type="button"
                      className="shield-activate-btn"
                      disabled={verifyingDomain || isScanning}
                      onClick={handleConfirmDomainVerification}
                    >
                      {verifyingDomain ? "Checking..." : "Check & Run Live Scan"}
                    </button>
                    <button
                      type="button"
                      className="reset-preview-btn"
                      disabled={isScanning}
                      onClick={() => executeAudit(verificationChallenge.normalized_url, "demo")}
                    >
                      Run Sandbox Demo
                    </button>
                    <button
                      type="button"
                      className="reset-preview-btn"
                      onClick={() => setVerificationChallenge(null)}
                    >
                      Dismiss
                    </button>
                  </div>
                </div>
                <div className="live-finding-card">
                  <div className="live-finding-head">
                    <span className="severity-pill severity-medium">OPTION A · DNS TXT</span>
                    <span className="finding-cwe">{verificationChallenge.dns_txt_record.host}</span>
                  </div>
                  <pre className="finding-fix-preview"><code>{verificationChallenge.dns_txt_record.value}</code></pre>
                </div>
                <div className="live-finding-card">
                  <div className="live-finding-head">
                    <span className="severity-pill severity-low">OPTION B · HTTP WELL-KNOWN</span>
                  </div>
                  <p className="finding-location">{verificationChallenge.http_well_known.url}</p>
                  <pre className="finding-fix-preview"><code>{verificationChallenge.http_well_known.expected_body}</code></pre>
                </div>
                {verificationChallenge.errors && verificationChallenge.errors.length > 0 && (
                  <p className="finding-location">Latest check: {verificationChallenge.errors[0]}</p>
                )}
              </div>
            ) : auditResult ? (
              <div className="live-audit-panel">
                <div className="live-audit-summary">
                  <div>
                    <strong>Executive Risk Report</strong>
                    <span>
                      {auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION"
                        ? "Sandbox Demo Mode"
                        : "Live Non-Destructive HTTP Check"}{" "}
                      · {auditResult.audit_duration_seconds}s
                    </span>
                  </div>
                  <div className="live-audit-actions">
                    <button
                      type="button"
                      className="shield-activate-btn"
                      disabled={shieldLoading}
                      onClick={handleEnableShield}
                    >
                      {shieldResult ? "Cloud Shield Active" : shieldLoading ? "Activating..." : "1-Click Cloud Shield"}
                    </button>
                    <button
                      type="button"
                      className="reset-preview-btn"
                      onClick={() => {
                        setAuditResult(null);
                        setShieldResult(null);
                      }}
                    >
                      Reset preview
                    </button>
                  </div>
                </div>
                {shieldResult && (
                  <div className="live-finding-card shield-active-card">
                    <div className="live-finding-head">
                      <span className="severity-pill severity-low">EDGE SHIELD ACTIVE</span>
                      <span className="finding-cwe">{shieldResult.active_waf_rules} virtual-patch rules</span>
                      <span className="finding-verified">
                        <CheckCircle2 aria-hidden="true" /> No Code Edits Required
                      </span>
                    </div>
                    <p className="finding-location">
                      Cloudflare WAF / edge rules ready for {shieldResult.domain}:
                    </p>
                    <pre className="finding-fix-preview">
                      <code>{shieldResult.rules.map((r) => `${r.cwe}: ${r.rule_snippet}`).join("\n")}</code>
                    </pre>
                  </div>
                )}
                <div className="live-findings-list">
                  {auditResult.findings.length === 0 ? (
                    <article className="live-finding-card">
                      <h3>No passive security header or CORS gaps flagged on landing URL.</h3>
                      <p className="finding-location">Deep authenticated or API testing requires authorization.</p>
                    </article>
                  ) : (
                    auditResult.findings.map((finding, idx) => (
                      <article className="live-finding-card" key={`${finding.cwe}-${idx}`}>
                        <div className="live-finding-head">
                          <span className={`severity-pill severity-${finding.severity.toLowerCase()}`}>
                            {finding.severity}
                          </span>
                          <span className="finding-cwe">{finding.cwe}</span>
                          <span className={finding.smt_verified ? "finding-verified" : "finding-cwe"}>
                            <CheckCircle2 aria-hidden="true" />
                            {finding.smt_verified ? "Z3 Subset Checked (UNSAT)" : "Advisory Review"}
                          </span>
                        </div>
                        <h3>{finding.title}</h3>
                        <p className="finding-location">{finding.location}</p>
                        {finding.evidence?.observed_header && (
                          <p className="finding-location">Evidence: {finding.evidence.observed_header}</p>
                        )}
                        {finding.repaired_code && (
                          <pre className="finding-fix-preview"><code>{finding.repaired_code}</code></pre>
                        )}
                      </article>
                    ))
                  )}
                </div>
                {auditResult.limitations && auditResult.limitations.length > 0 && (
                  <p className="finding-location">
                    Scope note: {auditResult.limitations[0]}
                  </p>
                )}
              </div>
            ) : (
              <div className="product-preview">
                <img
                  src={scanPreview}
                  width={1536}
                  height={1024}
                  alt="Example GrayStrike security audit: three findings analyzed with remediation previews ready for review."
                  fetchPriority="high"
                />
              </div>
            )}
            <div className="visual-footline">
              <span><CheckCircle2 aria-hidden="true" /> Reviewable fixes · Human gate</span>
              <a href="#how-it-works">See how it works <ArrowRight aria-hidden="true" /></a>
            </div>
          </div>
        </div>
        <a className="hero-scroll" href="#why-graystrike">
          <ArrowDownRight aria-hidden="true" /> The cost of waiting
        </a>
      </section>

      <section className="problem-section section-pad" id="why-graystrike">
        <div className="page-width">
          <div className="section-heading problem-heading">
            <div>
              <span className="section-kicker"><span /> WHY GRAYSTRIKE</span>
              <h2>Security shouldn't become<br />another full-time job.</h2>
            </div>
            <p>Keeping your business safe matters. Chasing alerts, patches, and checklists shouldn’t take over your day.</p>
          </div>

          <div className="contrast-grid">
            <div className="contrast-column challenge-column">
              <div className="contrast-overline"><CircleAlert aria-hidden="true" />WITHOUT A BETTER WAY</div>
              {issues.map(({ number, icon: Icon, title, copy }) => (
                <article className="issue-row" key={number}>
                  <span className="issue-number">{number}</span>
                  <span className="issue-icon"><Icon aria-hidden="true" /></span>
                  <span className="issue-text"><strong>{title}</strong><span>{copy}</span></span>
                </article>
              ))}
            </div>
            <div className="contrast-column benefit-column">
              <div className="contrast-overline"><ShieldCheck aria-hidden="true" />A CLEARER WAY FORWARD</div>
              {safeguards.map(({ icon: Icon, title, copy }) => (
                <article className="benefit-row" key={title}>
                  <span className="benefit-icon"><Icon aria-hidden="true" /></span>
                  <span className="issue-text"><strong>{title}</strong><span>{copy}</span></span>
                  <Check aria-hidden="true" className="benefit-check" />
                </article>
              ))}
              <a href="#free-scan" className="text-link">Make security a little simpler <ArrowRight aria-hidden="true" /></a>
            </div>
          </div>
        </div>
      </section>

      <section className="how-section section-pad" id="how-it-works">
        <div className="page-width">
          <div className="section-heading how-heading">
            <div>
              <span className="section-kicker"><span /> HOW IT WORKS</span>
              <h2>Three steps.<br /><span>Less on your plate.</span></h2>
            </div>
            <p>From the first check to a reviewed repair, every step stays clear and in your hands.</p>
          </div>

          <div className="steps-grid">
            {steps.map(({ number, icon: Icon, title, copy }, index) => (
              <article className="step-card" key={number}>
                <div className="step-topline">
                  <span className="step-icon"><Icon aria-hidden="true" /></span>
                  <span className="step-index">STEP {number}</span>
                  {index < steps.length - 1 && <span className="step-track" aria-hidden="true"><ChevronRight /></span>}
                </div>
                <h3>{title}</h3>
                <p>{copy}</p>
              </article>
            ))}
          </div>
          <div className="steps-reassurance"><ShieldCheck aria-hidden="true" /><span>See what changed and choose when to apply a fix.</span><a href="#trust">Our approach to trust <ArrowRight aria-hidden="true" /></a></div>
        </div>
      </section>

      <section className="compliance-section section-pad" id="trust">
        <div className="page-width compliance-layout">
          <div className="compliance-copy">
            <span className="section-kicker"><span /> TRUST, NOT JUST CHECKLISTS</span>
            <h2>Make room for good security practice.</h2>
            <p>
              Standards like NIS 2 and ISO/IEC 42001 can help teams ask the right questions.
              GrayStrike helps keep the day-to-day work visible, reviewable, and easier to explain.
            </p>
            <a href="#free-scan" className="text-link">Get to know GrayStrike <ArrowRight aria-hidden="true" /></a>
          </div>
          <div className="compliance-details">
            <article className="compliance-item">
              <span className="compliance-icon"><BadgeCheck aria-hidden="true" /></span>
              <div><span className="compliance-label">READINESS, MADE VISIBLE</span><h3>Know where you stand.</h3><p>Keep track of security issues and the steps your team takes to address them.</p></div>
              <ArrowUpRight aria-hidden="true" className="compliance-arrow" />
            </article>
            <article className="compliance-item">
              <span className="compliance-icon"><HeartHandshake aria-hidden="true" /></span>
              <div><span className="compliance-label">WORK THAT’S EASIER TO REVIEW</span><h3>Keep your team in the loop.</h3><p>Make findings and proposed fixes understandable to both technical and business teams.</p></div>
              <ArrowUpRight aria-hidden="true" className="compliance-arrow" />
            </article>
            <p className="compliance-caveat">GrayStrike supports security work; it does not itself certify compliance with a standard.</p>
          </div>
        </div>
      </section>

      <section className="closing-section" aria-label="Security, made a little easier">
        <div className="page-width closing-layout">
          <div className="closing-icon"><ShieldCheck aria-hidden="true" /></div>
          <div className="closing-copy"><span>GOOD SECURITY IS WITHIN REACH</span><h2>Spend less time worrying.<br />Get back to what you do best.</h2></div>
          <Button asChild className="button-blue closing-cta"><a href="#free-scan">Secure your business <ArrowRight aria-hidden="true" /></a></Button>
          <span className="closing-mark" aria-hidden="true">GS<span>.</span></span>
        </div>
      </section>

      <footer className="site-footer">
        <div className="page-width footer-main">
          <div className="footer-brand">
            <a className="brand" href="#home">
              <span className="brand-mark"><Shield aria-hidden="true" /></span>
              <span>Gray<span className="brand-name-accent">Strike</span></span>
            </a>
            <p>Security that looks after the details,<br />so you don’t have to.</p>
          </div>
          <nav className="footer-nav" aria-label="Footer navigation">
            <a href="#platform">Platform</a>
            <a href="#why-graystrike">The problem</a>
            <a href="#how-it-works">How it works</a>
            <a href="#trust">Trust &amp; compliance</a>
            <Link to="/audit-console">Audit Console</Link>
          </nav>
          <a href="#free-scan" className="footer-contact">Start securing <ArrowUpRight aria-hidden="true" /></a>
        </div>
        <div className="page-width footer-bottom">
          <span>© 2026 GrayStrike. All rights reserved.</span>
          <span className="footer-note"><ShieldCheck aria-hidden="true" /> Security, without the busywork.</span>
          <a href="#home">Back to top <ArrowUpRight aria-hidden="true" /></a>
        </div>
      </footer>
    </main>
  );
}
import { useEffect, useState, type FormEvent } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  Code2,
  Cpu,
  Download,
  FileCheck2,
  GitBranch,
  Globe,
  Layers,
  Loader2,
  LockKeyhole,
  Menu,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import cardSurfaceInspectBg from "../assets/card-surface-inspect.jpg";
import cardDomainGateBg from "../assets/card-domain-gate.jpg";
import cardSafeFixesBg from "../assets/card-safe-fixes.jpg";
import cardCloudShieldBg from "../assets/card-cloud-shield.jpg";
import cardTeamApprovalBg from "../assets/card-team-approval.jpg";
import cardIntegrationsBg from "../assets/card-integrations.jpg";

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
  business_summary?: {
    plain_title?: string;
    business_impact?: string;
    quick_action?: string;
  };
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
  deployment_mode?: string;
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
  security_score?: number;
  risk_band?: string;
  domain_verification?: {
    verified?: boolean;
    method?: string;
  };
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

const businessShowcaseTabs = [
  {
    id: "sme",
    step: "01 · FOUNDERS & SMES",
    label: "Protect Your Website Today",
    title: "Spot risks and block attacks without waiting for developers",
    copy: "Confirm you own your domain in one quick step, get an instant plain-English security score, and switch on 1-Click Cloudflare protection while your developers plan updates.",
    metrics: [
      { label: "Ownership Check", value: "Simple Domain Verification" },
      { label: "Instant Edge Shield", value: "Cloudflare / Nginx 1-Click" },
      { label: "Live Site Safety", value: "Zero Disruption Guaranteed" },
    ],
    ctaLabel: "Try Interactive Sandbox Demo",
  },
  {
    id: "team",
    step: "02 · TEAM APPROVAL",
    label: "Safe Code Updates With Sign-Off",
    title: "Fixes drafted safely and reviewed by your team before going live",
    copy: "Every suggested code repair is tested on a separate copy first. Nothing touches your live website or main codebase until your team explicitly clicks Approve.",
    metrics: [
      { label: "Live Website Lock", value: "No Automatic Overwrites" },
      { label: "Pre-Release Check", value: "Double-Tested Safely" },
      { label: "Final Control", value: "Approve or Roll Back Anytime" },
    ],
    ctaLabel: "Open Approval Console",
  },
  {
    id: "compliance",
    step: "03 · AUDIT EVIDENCE",
    label: "UK Cyber Essentials & Governance Pack",
    title: "Download clear security proof ready for assessors and partners",
    copy: "Export plain-English PDF or JSON summaries covering boundary protection, secure configuration, and approved change logs to support Cyber Essentials preparation.",
    metrics: [
      { label: "Report Downloads", value: "PDF & JSON Evidence Packs" },
      { label: "Framework Alignment", value: "UK Cyber Essentials Ready" },
      { label: "Transparency Note", value: "Clear Non-Certification Scope" },
    ],
    ctaLabel: "Inspect Audit Trail",
  },
];

const engineeringShowcaseTabs = [
  {
    id: "sme",
    step: "01 · FOUNDERS & SMES",
    label: "Business Owners & Edge Protection",
    title: "Protect live web apps without waiting for developer sprints",
    copy: "Verify ownership of your domain, run a passive posture inspection in seconds, and deploy 1-Click Cloudflare WAF or Nginx virtual-patching rules while permanent code fixes are scheduled.",
    metrics: [
      { label: "Domain Verification", value: "DNS TXT / .well-known" },
      { label: "Edge Protection", value: "Cloudflare / Nginx Rules" },
      { label: "Destructive Payloads", value: "Disabled (Passive Only)" },
    ],
    ctaLabel: "Activate 1-Click Shield Demo",
  },
  {
    id: "dev",
    step: "02 · DEVSECOPS TEAMS",
    label: "Engineering & Pull Request Gate",
    title: "Targeted AST patches paired with regression checks before merge",
    copy: "Every modeled SQLi, Command Injection, Path Traversal, XSS, or CORS sink runs through sketch-constrained CEGIS repair, ghost-symbol unification, and isolated remediation branches—never pushing directly to main.",
    metrics: [
      { label: "Protected Branches", value: "Direct Merge Blocked" },
      { label: "Hallucination Guard", value: "Symbolic Unification" },
      { label: "Merge Control", value: "Human Approve / Rollback" },
    ],
    ctaLabel: "Open Authorized Audit Console",
  },
  {
    id: "formal",
    step: "03 · ASSURANCE & RESEARCH",
    label: "Z3 Subset Checks & Causal Telemetry",
    title: "Honest formal checks backed by vector clocks and selective rollback",
    copy: "When an invariant is modeled in Z3, GrayStrike requires UNSAT before approval; unmodeled checks stay explicitly flagged as NOT_MODELED_IN_Z3 and route straight to human review.",
    metrics: [
      { label: "Formal Oracle", value: "Microsoft Z3 (Fail-Closed)" },
      { label: "Stale Merge Prevention", value: "CPL Vector Clocks" },
      { label: "Post-Compromise", value: "Provenance DAG Rollback" },
    ],
    ctaLabel: "Inspect Z3 Verdicts",
  },
];

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "GrayStrike — Verifiable AppSec & Automated Remediation" },
      {
        name: "description",
        content:
          "Find security gaps, verify domain ownership, deploy edge shields, and review Z3-checked fixes in one unified security workspace.",
      },
      { property: "og:title", content: "GrayStrike — Verifiable AppSec & Automated Remediation" },
      {
        property: "og:description",
        content:
          "Find security gaps, deploy 1-Click Cloud WAF rules, and review isolated code fixes with GrayStrike.",
      },
      { property: "og:type", content: "website" },
    ],
  }),
  component: GrayStrikeHome,
});

function GrayStrikeHome() {
  const [persona, setPersona] = useState<"business" | "engineering">("business");
  const [scrolled, setScrolled] = useState(false);
  const [megaOpen, setMegaOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState(0);

  const [website, setWebsite] = useState("");
  const [scanMessage, setScanMessage] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [auditResult, setAuditResult] = useState<AuditResponse | null>(null);
  const [verificationChallenge, setVerificationChallenge] = useState<DomainChallenge | null>(null);
  const [verifyingDomain, setVerifyingDomain] = useState(false);
  const [shieldResult, setShieldResult] = useState<CloudShieldResponse | null>(null);
  const [shieldLoading, setShieldLoading] = useState(false);
  const [downloadingFormat, setDownloadingFormat] = useState<"pdf" | "json" | null>(null);

  useEffect(() => {
    function onScroll() {
      setScrolled(window.scrollY > 24);
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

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

  async function handleDownloadEvidencePack(format: "pdf" | "json") {
    if (!auditResult) return;
    setDownloadingFormat(format);
    try {
      const score = typeof auditResult.security_score === "number" ? auditResult.security_score : 85;
      const band = auditResult.risk_band || (score >= 85 ? "PROTECTED" : score >= 55 ? "SOME_RISKS_FOUND" : "HIGH_EXPOSURE");
      const res = await fetch(`${API_BASE}/api/v1/audit/cyber-essentials-pack`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_domain: auditResult.target_domain,
          security_score: score,
          risk_band: band,
          domain_verified: Boolean(auditResult.domain_verification?.verified),
          shield_active: Boolean(shieldResult),
          findings: auditResult.findings,
          format,
        }),
      });
      if (!res.ok) {
        setScanMessage("Could not generate the Cyber Essentials evidence pack right now.");
        return;
      }
      const blob = await res.blob();
      const safeDomain = auditResult.target_domain.replace(/[^a-zA-Z0-9._-]+/g, "_") || "website";
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = `graystrike-cyber-essentials-${safeDomain}.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
      setScanMessage(`Downloaded Cyber Essentials Evidence Pack (${format.toUpperCase()}) for ${auditResult.target_domain}.`);
    } catch {
      setScanMessage("Could not download the evidence pack. Confirm the backend server is running.");
    } finally {
      setDownloadingFormat(null);
    }
  }

  async function executeAudit(targetUrl: string, scanMode: "live" | "demo") {
    setShieldResult(null);
    setIsScanning(true);
    setScanMessage(
      scanMode === "demo"
        ? "Running safe sandbox preview..."
        : "Checking ownership and scanning website posture safely...",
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
          client_name: persona === "business" ? "Business Owner" : "Engineering Team",
          environment: "ci_cd_sandbox",
          user_role: "secops_admin",
          auto_remediate: true,
          scan_mode: scanMode,
        }),
      });

      const data = await response.json().catch(() => ({}));
      const blockedPayload =
        data?.detail?.status === "BLOCKED_UNVERIFIED_DOMAIN" ? data.detail : data;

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
      const scoreVal = typeof data.security_score === "number" ? data.security_score : 85;
      const riskLabel =
        data.risk_band === "PROTECTED"
          ? "Protected"
          : data.risk_band === "HIGH_EXPOSURE"
            ? "High Exposure"
            : "Some Risks Found";
      if (persona === "business") {
        setScanMessage(
          `Finished in ${data.audit_duration_seconds}s: Security Score ${scoreVal}/100 (${riskLabel}).`,
        );
      } else {
        const modeText = data.scan_mode === "SANDBOX_DEMO_SIMULATION" ? "SANDBOX DEMO" : "LIVE HTTP CHECK";
        setScanMessage(
          `Completed in ${data.audit_duration_seconds}s (${modeText}): ${data.findings_count} findings observed, ${verifiedCount} checked UNSAT in Z3 subset.`,
        );
      }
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
      setScanMessage("Enter your website or app URL to inspect posture or launch the sandbox demo.");
      return;
    }

    const normalizedUrl = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    setWebsite(normalizedUrl);
    await executeAudit(normalizedUrl, "live");
  }

  function triggerQuickDemo() {
    const demoTarget = website.trim()
      ? /^https?:\/\//i.test(website.trim())
        ? website.trim()
        : `https://${website.trim()}`
      : "https://elixlumi.com";
    setWebsite(demoTarget);
    executeAudit(demoTarget, "demo");
    const el = document.getElementById("platform");
    if (el) el.scrollIntoView({ behavior: "smooth" });
  }

  const activeShowcaseTabs = persona === "business" ? businessShowcaseTabs : engineeringShowcaseTabs;
  const currentTab = activeShowcaseTabs[activeTab] ?? {
    id: "sme",
    step: "",
    label: "",
    title: "",
    copy: "",
    metrics: [] as Array<{ label: string; value: string }>,
    ctaLabel: "",
  };

  return (
    <main id="home">
      {/* 2-Tier Floating Header */}
      <header className="pl-header-shell">
        <div className="page-width">
          <div className="pl-persona-bar">
            <div className="pl-persona-tabs" role="tablist" aria-label="Target audience">
              <button
                type="button"
                role="tab"
                aria-selected={persona === "business"}
                className={`pl-persona-tab${persona === "business" ? " pl-persona-tab-active" : ""}`}
                onClick={() => setPersona("business")}
              >
                <Building2 aria-hidden="true" />
                For Businesses
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={persona === "engineering"}
                className={`pl-persona-tab${persona === "engineering" ? " pl-persona-tab-active" : ""}`}
                onClick={() => setPersona("engineering")}
              >
                <Terminal aria-hidden="true" />
                For Engineering Teams
              </button>
            </div>
            <Link to="/audit-console" className="pl-login-link">
              Sign in · Audit Console
            </Link>
          </div>

          <div className={`pl-navbar${scrolled ? " pl-navbar-scrolled" : ""}`}>
            <div className="pl-navbar-row">
              <div className="pl-brand-group">
                <a className="pl-brand" href="#home" aria-label="GrayStrike home">
                  <span className="pl-brand-icon">
                    <span className="pl-brand-inner">
                      <Shield aria-hidden="true" />
                    </span>
                  </span>
                  <span>GrayStrike</span>
                </a>

                <nav className="pl-nav-links" aria-label="Primary navigation">
                  <button
                    type="button"
                    className={`pl-nav-item${megaOpen ? " pl-nav-item-open" : ""}`}
                    aria-expanded={megaOpen}
                    onClick={() => setMegaOpen((v) => !v)}
                  >
                    Capabilities <ChevronDown aria-hidden="true" />
                  </button>
                  <a className="pl-nav-item" href="#capabilities">Platform</a>
                  <a className="pl-nav-item" href="#workflow">Workflow</a>
                  <a className="pl-nav-item" href="#trust">Trust &amp; Governance</a>
                </nav>
              </div>

              <div className="pl-nav-actions">
                <span className="pl-region-badge">
                  <Globe size={13} aria-hidden="true" /> UK / EU
                </span>
                <button
                  type="button"
                  className="pl-btn-secondary-dark pl-btn-sm"
                  onClick={triggerQuickDemo}
                >
                  Run Sandbox Demo
                </button>
                <a href="#free-scan" className="pl-btn-primary pl-btn-sm">
                  Scan free
                </a>
              </div>

              <button
                type="button"
                className="pl-mobile-toggle"
                aria-label={mobileMenuOpen ? "Close menu" : "Open menu"}
                onClick={() => setMobileMenuOpen((v) => !v)}
              >
                {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
              </button>
            </div>

            {megaOpen && (
              <div className="pl-mega-panel">
                <div className="pl-mega-grid">
                  <a href="#capabilities" className="pl-mega-item" onClick={() => setMegaOpen(false)}>
                    <span className="pl-mega-icon"><ShieldCheck aria-hidden="true" /></span>
                    <div>
                      <strong>{persona === "business" ? "Website Health Check" : "Passive Surface Audit"}</strong>
                      <span>
                        {persona === "business"
                          ? "Finds missing security locks, open leaks, and exposed setup files without downtime."
                          : "Checks HTTPS/HSTS, CSP, cookies, CORS reflection, and exposed dotfiles."}
                      </span>
                    </div>
                  </a>
                  <a href="#capabilities" className="pl-mega-item" onClick={() => setMegaOpen(false)}>
                    <span className="pl-mega-icon"><Code2 aria-hidden="true" /></span>
                    <div>
                      <strong>{persona === "business" ? "Double-Checked Fixes" : "CEGIS + Z3 Subset Repair"}</strong>
                      <span>
                        {persona === "business"
                          ? "Clean repair updates tested on a separate copy before your team reviews them."
                          : "Surgical fixes for modeled CWEs without ghost APIs or hidden silent merges."}
                      </span>
                    </div>
                  </a>
                  <a href="#capabilities" className="pl-mega-item" onClick={() => setMegaOpen(false)}>
                    <span className="pl-mega-icon"><Layers aria-hidden="true" /></span>
                    <div>
                      <strong>1-Click Cloud Protection</strong>
                      <span>Ready-to-deploy Cloudflare WAF &amp; Nginx edge shield rules with zero code edits.</span>
                    </div>
                  </a>
                  <a href="#trust" className="pl-mega-item" onClick={() => setMegaOpen(false)}>
                    <span className="pl-mega-icon"><GitBranch aria-hidden="true" /></span>
                    <div>
                      <strong>{persona === "business" ? "Your Team Approves Changes" : "Human-Gated Pull Requests"}</strong>
                      <span>
                        {persona === "business"
                          ? "No silent changes go live—your team reviews, approves, or rolls back any update."
                          : "Direct push to main blocked; isolated fix branches reviewed via JWT Audit Console."}
                      </span>
                    </div>
                  </a>
                </div>
                <div className="pl-mega-promo">
                  <div>
                    <span className="pl-mega-promo-tag">
                      {persona === "business" ? "CYBER ESSENTIALS · EVIDENCE READY" : "ASSUME-GUARANTEE · Z3 VERIFIED"}
                    </span>
                    <h3>
                      {persona === "business"
                        ? "Download clear security packs and review team approvals"
                        : "Inspect agent votes and formal verdicts in real time"}
                    </h3>
                    <p>
                      {persona === "business"
                        ? "Export UK Cyber Essentials summaries and keep an audit trail of every approved fix."
                        : "Every scan logs domain verification, Z3 verdicts, and human approval status in PostgreSQL/SQLite."}
                    </p>
                  </div>
                  <Link to="/audit-console" className="pl-btn-primary pl-btn-sm" onClick={() => setMegaOpen(false)}>
                    Open Audit Console <ArrowRight size={14} aria-hidden="true" />
                  </Link>
                </div>
              </div>
            )}

            {mobileMenuOpen && (
              <div className="pl-mobile-drawer">
                <a href="#capabilities" onClick={() => setMobileMenuOpen(false)}>Platform Capabilities</a>
                <a href="#workflow" onClick={() => setMobileMenuOpen(false)}>How It Works</a>
                <a href="#trust" onClick={() => setMobileMenuOpen(false)}>Trust &amp; Governance</a>
                <Link to="/audit-console" onClick={() => setMobileMenuOpen(false)}>Audit Console</Link>
                <button
                  type="button"
                  className="pl-btn-primary"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    triggerQuickDemo();
                  }}
                >
                  Run Sandbox Demo
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Split Hero */}
      <section className="pl-hero" id="platform">
        <div className="page-width">
          <div className="pl-hero-grid">
            <div>
              <div className="pl-rating-row">
                <span className="pl-rating-pill">
                  <Sparkles aria-hidden="true" /> UK &amp; EU Ready
                </span>
                <span>
                  {persona === "business"
                    ? "Plain-English website security · Non-intrusive & fast"
                    : "176 verified engine tests · Fail-closed Z3 oracle"}
                </span>
              </div>

              {persona === "business" ? (
                <h1 className="pl-hero-title">
                  The all-in-one security engine that keeps your apps{" "}
                  <span className="pl-hero-highlight">protected automatically.</span>
                </h1>
              ) : (
                <h1 className="pl-hero-title">
                  Neuro-symbolic AppSec built for{" "}
                  <span className="pl-hero-highlight">verified code remediation.</span>
                </h1>
              )}

              <p className="pl-hero-sub">
                {persona === "business"
                  ? "Verify you own your domain in one step, spot exposures without touching live traffic, and block attacks via 1-Click Cloud Shield."
                  : "Unify passive HTTP/EASM inspection, sketch-constrained CEGIS repair, Z3 subset checks, and human-gated pull requests in one verifiable pipeline."}
              </p>

              <form className="pl-scan-box" id="free-scan" onSubmit={handleScan}>
                <label className="sr-only" htmlFor="scan-website">Website or application URL</label>
                <div className="pl-scan-row">
                  <div className="pl-input-wrap">
                    <LockKeyhole aria-hidden="true" />
                    <input
                      id="scan-website"
                      name="website"
                      type="text"
                      inputMode="url"
                      placeholder="Enter your website URL (e.g. yourcompany.co.uk)"
                      autoComplete="url"
                      value={website}
                      onChange={(e) => {
                        setWebsite(e.target.value);
                        if (scanMessage) setScanMessage("");
                      }}
                    />
                  </div>
                  <button type="submit" className="pl-btn-primary pl-btn-lg" disabled={isScanning}>
                    {isScanning ? (
                      <>Scanning <Loader2 size={16} className="animate-spin" aria-hidden="true" /></>
                    ) : (
                      <>Scan free <ArrowRight size={16} aria-hidden="true" /></>
                    )}
                  </button>
                </div>

                <div className="pl-hero-cta-row">
                  <button
                    type="button"
                    className="pl-btn-outline-light"
                    disabled={isScanning}
                    onClick={triggerQuickDemo}
                  >
                    Try Instant Sandbox Demo
                  </button>
                  <Link to="/audit-console" className="pl-login-link">
                    Review approvals in Audit Console
                  </Link>
                </div>

                {scanMessage && (
                  <p className={`scan-feedback${auditResult && !isScanning ? " scan-feedback-success" : ""}`} role="status">
                    {scanMessage}
                  </p>
                )}

                <div className="pl-hero-checks">
                  {persona === "business" ? (
                    <>
                      <span><Check aria-hidden="true" /> We only scan websites you own</span>
                      <span><Check aria-hidden="true" /> Zero access to private code</span>
                      <span><Check aria-hidden="true" /> Nothing changes without your OK</span>
                    </>
                  ) : (
                    <>
                      <span><Check aria-hidden="true" /> Domain ownership gated</span>
                      <span><Check aria-hidden="true" /> SSRF-protected requests</span>
                      <span><Check aria-hidden="true" /> Direct main merge blocked</span>
                    </>
                  )}
                </div>
              </form>
            </div>

            {/* Right Visual: Interactive Result / Ownership Verification OR Pennylane Dual-Node Card */}
            <div className="pl-hero-visual" aria-label={auditResult ? `Audit report for ${auditResult.target_domain}` : "GrayStrike architecture preview"}>
              <div className="pl-visual-bar">
                <span className="pl-visual-dot">
                  <i aria-hidden="true" />
                  {verificationChallenge
                    ? `Ownership Check · ${verificationChallenge.domain}`
                    : auditResult
                      ? `${auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION" ? "Sandbox Preview" : persona === "business" ? "Website Health Check" : "Live Inspection"} · ${auditResult.target_domain}`
                      : persona === "business"
                        ? "Website Protection Overview"
                        : "Business + Engineering Control Plane"}
                </span>
                <span>
                  {verificationChallenge
                    ? "VERIFICATION REQUIRED"
                    : auditResult
                      ? persona === "business"
                        ? `SCORE ${auditResult.security_score ?? 85}/100`
                        : `${auditResult.findings_count} FINDINGS`
                      : persona === "business"
                        ? "SAFE · VERIFIED · NO DOWNTIME"
                        : "CLEAR · CHECKED · GATED"}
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
                  {(() => {
                    const score = typeof auditResult.security_score === "number" ? auditResult.security_score : 85;
                    const band = auditResult.risk_band || (score >= 85 ? "PROTECTED" : score >= 55 ? "SOME_RISKS_FOUND" : "HIGH_EXPOSURE");
                    const scoreClass = band === "PROTECTED" ? "score-green" : band === "HIGH_EXPOSURE" ? "score-red" : "score-amber";
                    const bandHeading =
                      band === "PROTECTED"
                        ? "Protected — Good Security Posture"
                        : band === "HIGH_EXPOSURE"
                          ? "High Exposure — Turn On Protection"
                          : "Some Risks Found — Quick Fix Ready";
                    const bandNote =
                      band === "PROTECTED"
                        ? "Key browser and connection protections passed."
                        : band === "HIGH_EXPOSURE"
                          ? "Enable 1-Click Cloud Shield below to block threats now."
                          : "Non-urgent gaps spotted—protect with 1 click or download pack.";

                    return (
                      <div className="score-banner">
                        <div className="score-banner-left">
                          <div className={`score-badge ${scoreClass}`}>
                            {score}
                            <small>/ 100</small>
                          </div>
                          <div className="score-meta">
                            <strong>{bandHeading}</strong>
                            <span>{bandNote}</span>
                          </div>
                        </div>
                        <div className="score-downloads">
                          <button
                            type="button"
                            className="download-pack-btn"
                            disabled={downloadingFormat !== null}
                            onClick={() => handleDownloadEvidencePack("pdf")}
                          >
                            <Download aria-hidden="true" />
                            {downloadingFormat === "pdf" ? "Preparing PDF..." : "Cyber Essentials PDF"}
                          </button>
                          <button
                            type="button"
                            className="reset-preview-btn"
                            disabled={downloadingFormat !== null}
                            onClick={() => handleDownloadEvidencePack("json")}
                          >
                            {downloadingFormat === "json" ? "..." : "JSON Pack"}
                          </button>
                        </div>
                      </div>
                    );
                  })()}

                  <div className="live-audit-summary">
                    <div>
                      <strong>{persona === "business" ? "Website Risk Breakdown" : "Executive Risk Report"}</strong>
                      <span>
                        {auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION"
                          ? "Sandbox Demo Preview"
                          : persona === "business"
                            ? "Non-Intrusive Live Check"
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
                          setScanMessage("");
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
                        <span className="finding-cwe">{shieldResult.active_waf_rules} protection rules ready</span>
                        <span className="finding-verified">
                          <CheckCircle2 aria-hidden="true" /> No Code Edits Required
                        </span>
                      </div>
                      <p className="finding-location">
                        {shieldResult.provider.toUpperCase()} edge protection configured for {shieldResult.domain}:
                      </p>
                      {persona === "engineering" ? (
                        <pre className="finding-fix-preview">
                          <code>{shieldResult.rules.map((r) => `${r.cwe}: ${r.rule_snippet}`).join("\n")}</code>
                        </pre>
                      ) : (
                        <p className="finding-impact-copy">
                          Active rules: {shieldResult.rules.map((r) => r.rule_name).join(" · ")}
                        </p>
                      )}
                    </div>
                  )}
                  <div className="live-findings-list">
                    {auditResult.findings.length === 0 ? (
                      <article className="live-finding-card">
                        <h3>No urgent security gaps flagged on your homepage.</h3>
                        <p className="finding-impact-copy">Download the Cyber Essentials evidence pack above for your records.</p>
                      </article>
                    ) : (
                      auditResult.findings.map((finding, idx) => {
                        const biz = finding.business_summary;
                        const sevRaw = finding.severity.toUpperCase();
                        const bizSev =
                          sevRaw === "CRITICAL"
                            ? "HIGH PRIORITY"
                            : sevRaw === "HIGH"
                              ? "IMPORTANT"
                              : sevRaw === "LOW"
                                ? "GOOD TO FIX"
                                : "RECOMMENDED";
                        return (
                          <article className="live-finding-card" key={`${finding.cwe}-${idx}`}>
                            <div className="live-finding-head">
                              <span className={`severity-pill severity-${finding.severity.toLowerCase()}`}>
                                {persona === "business" ? bizSev : finding.severity}
                              </span>
                              {persona === "engineering" && (
                                <span className="finding-cwe">{finding.cwe}</span>
                              )}
                              <span className={finding.smt_verified ? "finding-verified" : "finding-cwe"}>
                                <CheckCircle2 aria-hidden="true" />
                                {persona === "business"
                                  ? biz?.quick_action || (finding.smt_verified ? "Protection checked & safe" : "Can be protected in 1 click")
                                  : finding.smt_verified
                                    ? "Z3 Subset Checked (UNSAT)"
                                    : "Advisory Review"}
                              </span>
                            </div>
                            <h3>{persona === "business" ? biz?.plain_title || finding.title : finding.title}</h3>
                            {persona === "business" ? (
                              <p className="finding-impact-copy">
                                {biz?.business_impact || "Quick protection rule can strengthen your website security."}
                              </p>
                            ) : (
                              <>
                                <p className="finding-location">{finding.location}</p>
                                {finding.evidence?.observed_header && (
                                  <p className="finding-location">Evidence: {finding.evidence.observed_header}</p>
                                )}
                                {finding.repaired_code && (
                                  <pre className="finding-fix-preview"><code>{finding.repaired_code}</code></pre>
                                )}
                              </>
                            )}
                          </article>
                        );
                      })
                    )}
                  </div>
                  {auditResult.limitations && auditResult.limitations.length > 0 && (
                    <p className="finding-location">
                      Note: {persona === "business" ? "This preview checks public homepage security posture without modifying live traffic." : auditResult.limitations[0]}
                    </p>
                  )}
                </div>
              ) : (
                <div className="pl-collab-diagram">
                  <div className="pl-collab-grid">
                    <div className="pl-collab-card">
                      <div className="pl-collab-head">
                        <span className="pl-avatar-badge">BO</span>
                        <div>
                          <strong>Business Owner</strong>
                          <span>{persona === "business" ? "Your Live Website" : "Production Domain"}</span>
                        </div>
                      </div>
                      <div className="pl-chip-list">
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><Globe aria-hidden="true" /></span>
                          <span>{persona === "business" ? "1-Step Ownership Check" : "DNS TXT / .well-known Gate"}</span>
                        </div>
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><ShieldCheck aria-hidden="true" /></span>
                          <span>{persona === "business" ? "Checks Encryption & Leaks" : "TLS, CSP, CORS & Secrets"}</span>
                        </div>
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><Layers aria-hidden="true" /></span>
                          <span>1-Click Cloudflare Shield</span>
                        </div>
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><FileCheck2 aria-hidden="true" /></span>
                          <span>{persona === "business" ? "Cyber Essentials PDF Report" : "Audit Evidence Receipts"}</span>
                        </div>
                      </div>
                    </div>

                    <div className="pl-center-node">
                      <span className="pl-center-circle">
                        <Shield aria-hidden="true" />
                      </span>
                      <span>{persona === "business" ? "SAFE SYNC" : "VERIFIED SYNC"}</span>
                    </div>

                    <div className="pl-collab-card">
                      <div className="pl-collab-head">
                        <span className="pl-avatar-badge">SE</span>
                        <div>
                          <strong>Security &amp; Dev Team</strong>
                          <span>{persona === "business" ? "Protected Codebase" : "Protected Repo"}</span>
                        </div>
                      </div>
                      <div className="pl-chip-list">
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><Cpu aria-hidden="true" /></span>
                          <span>{persona === "business" ? "Auto-Drafted Safe Fixes" : "CEGIS + Z3 Subset Oracle"}</span>
                        </div>
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><Code2 aria-hidden="true" /></span>
                          <span>{persona === "business" ? "Double-Checked Before Release" : "Ghost-Symbol Unification"}</span>
                        </div>
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><GitBranch aria-hidden="true" /></span>
                          <span>{persona === "business" ? "Isolated Review Copy" : "Isolated Fix PR Branch"}</span>
                        </div>
                        <div className="pl-chip-row">
                          <span className="pl-chip-icon"><LockKeyhole aria-hidden="true" /></span>
                          <span>{persona === "business" ? "Team Approves Updates" : "Human Approve / Rollback"}</span>
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className="pl-collab-footer">
                    <span>
                      {persona === "business" ? (
                        <><strong>Built-in Safety Lock:</strong> Nothing changes on your live site without approval</>
                      ) : (
                        <><strong>Fail-Closed Boundary:</strong> Direct push to protected main blocked</>
                      )}
                    </span>
                    <span>Enter a URL or click Sandbox Demo</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Press / Standards Strip */}
      <div className="pl-press-strip">
        <div className="page-width pl-press-inner">
          <div className="pl-press-logos" aria-label="Supported standards and integrations">
            {persona === "business" ? (
              <>
                <span className="pl-press-logo">HTTPS Encryption</span>
                <span className="pl-press-logo">OWASP Standards</span>
                <span className="pl-press-logo">Cloudflare WAF</span>
                <span className="pl-press-logo">GitHub Approvals</span>
                <span className="pl-press-logo">UK Cyber Essentials</span>
                <span className="pl-press-logo">EU NIS 2 Ready</span>
              </>
            ) : (
              <>
                <span className="pl-press-logo">Microsoft Z3 SMT</span>
                <span className="pl-press-logo">OWASP Top 10</span>
                <span className="pl-press-logo">Cloudflare WAF</span>
                <span className="pl-press-logo">GitHub PRs</span>
                <span className="pl-press-logo">EU NIS 2 Workflow</span>
                <span className="pl-press-logo">ISO/IEC 42001</span>
              </>
            )}
          </div>
          <span className="pl-press-caption">
            {persona === "business"
              ? "Built for business clarity and Cyber Essentials readiness"
              : "Engineered for transparent AppSec & formal governance"}
          </span>
        </div>
      </div>

      {/* 6-Card Asymmetric Bento Grid */}
      <section className="pl-section pl-section-beige" id="capabilities">
        <div className="page-width">
          <div className="pl-section-header">
            <span className="pl-kicker">UNIFIED PLATFORM</span>
            <h2>Detection, verification, and protection in one place</h2>
            <p>
              Stop switching between noisy vulnerability spreadsheets, unverified AI chat fixes, and manual edge rules.
            </p>
          </div>

          <div className="pl-bento-row-top">
            <article className="pl-bento-card">
              <div className="pl-bento-card-bg" style={{ backgroundImage: `url(${cardSurfaceInspectBg})` }} aria-hidden="true" />
              <div>
                <h3>{persona === "business" ? "Complete Website Health Check" : "Live HTTP & Dependency Inspection"}</h3>
                <p>
                  {persona === "business"
                    ? "Spots missing encryption locks, leaky privacy settings, exposed setup files, and risky third-party plugins in seconds."
                    : "Detects missing HSTS/CSP, insecure cookies, wildcard CORS reflection, exposed .env/.git artifacts, and known vulnerable npm/PyPI dependencies."}
                </p>
              </div>
              <div className="pl-bento-mock">
                {persona === "business" ? (
                  <>
                    <div className="pl-mini-row">
                      <span>Website shares data too openly</span>
                      <span className="pl-status-green">CHECKED SAFE</span>
                    </div>
                    <div className="pl-mini-row">
                      <span>Missing visitor browser shield</span>
                      <span className="severity-pill severity-medium">1-CLICK FIX</span>
                    </div>
                    <div className="pl-mini-row">
                      <span>Publicly visible setup files</span>
                      <span className="severity-pill severity-low">LOGGED</span>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="pl-mini-row">
                      <span>CWE-942 · Untrusted CORS Reflection</span>
                      <span className="pl-status-green">Z3 UNSAT</span>
                    </div>
                    <div className="pl-mini-row">
                      <span>CWE-693 · Missing Content-Security-Policy</span>
                      <span className="severity-pill severity-medium">ADVISORY</span>
                    </div>
                    <div className="pl-mini-row">
                      <span>CWE-200 · Passive Artifact Probe</span>
                      <span className="severity-pill severity-low">EVIDENCE LOGGED</span>
                    </div>
                  </>
                )}
              </div>
            </article>

            <article className="pl-bento-card">
              <div className="pl-bento-card-bg" style={{ backgroundImage: `url(${cardDomainGateBg})` }} aria-hidden="true" />
              <div>
                <h3>{persona === "business" ? "Strict Ownership Verification" : "SSRF & Domain Gate"}</h3>
                <p>
                  {persona === "business"
                    ? "We verify that you own a domain before running any live check—keeping private company servers completely off-limits."
                    : "Requires DNS TXT or .well-known ownership proof before scanning third-party origins and blocks internal/metadata IPs."}
                </p>
              </div>
              <div className="pl-bento-mock">
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Private internal servers" : "169.254.169.254"}</span>
                  <span className="severity-pill severity-critical">BLOCKED</span>
                </div>
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Your website ownership" : "_graystrike-verify"}</span>
                  <span className="pl-status-green">VERIFIED</span>
                </div>
              </div>
            </article>

            <article className="pl-bento-card">
              <div className="pl-bento-card-bg" style={{ backgroundImage: `url(${cardSafeFixesBg})` }} aria-hidden="true" />
              <div>
                <h3>{persona === "business" ? "Double-Checked Code Fixes" : "CEGIS + Regression Checks"}</h3>
                <p>
                  {persona === "business"
                    ? "Drafts clean repair suggestions and runs safety checks on a separate copy first so live features never break."
                    : "Synthesizes surgical diffs in JS & Python while rejecting fabricated helper functions and running regression checks."}
                </p>
              </div>
              <div className="pl-bento-mock">
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Broken / invented code" : "Ghost Identifiers"}</span>
                  <span className="pl-status-green">REJECTED</span>
                </div>
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Pre-release safety checks" : "Modeled CWE Fixes"}</span>
                  <span className="pl-status-green">{persona === "business" ? "ALL TESTED" : "12/12 TESTED"}</span>
                </div>
              </div>
            </article>
          </div>

          <div className="pl-bento-row-bottom">
            <article className="pl-bento-card">
              <div className="pl-bento-card-bg" style={{ backgroundImage: `url(${cardCloudShieldBg})` }} aria-hidden="true" />
              <div>
                <h3>{persona === "business" ? "1-Click Cloud Protection" : "1-Click Cloud WAF Shield"}</h3>
                <p>
                  {persona === "business"
                    ? "Turn on ready-made Cloudflare or server security rules immediately to stop attacks even before developers release updates."
                    : "Generate ready-to-paste Nginx directives or push live Cloudflare WAF custom rulesets when scoped credentials are configured."}
                </p>
              </div>
              <div className="pl-bento-mock">
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Live traffic protection" : "Cloudflare Ruleset API"}</span>
                  <span className="pl-status-green">{persona === "business" ? "1-CLICK READY" : "READY"}</span>
                </div>
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Zero code edits needed" : "Zero App Code Edits"}</span>
                  <span className="pl-status-green">{persona === "business" ? "INSTANT SHIELD" : "VIRTUAL PATCH"}</span>
                </div>
              </div>
            </article>

            <article className="pl-bento-card">
              <div className="pl-bento-card-bg" style={{ backgroundImage: `url(${cardTeamApprovalBg})` }} aria-hidden="true" />
              <div>
                <h3>{persona === "business" ? "Your Team Decides" : "Tenant-Isolated Human Gate"}</h3>
                <p>
                  {persona === "business"
                    ? "Nothing changes on your live website automatically. Your team reviews, approves, or rolls back any update with one click."
                    : "Organization admins sign in via JWT to inspect evaluator quorum votes and approve or roll back remediation branches."}
                </p>
              </div>
              <div className="pl-bento-mock">
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Unapproved live edits" : "Direct Main Merge"}</span>
                  <span className="severity-pill severity-critical">LOCKED</span>
                </div>
                <div className="pl-mini-row">
                  <span>{persona === "business" ? "Signed audit trail" : "Reviewer Attribution"}</span>
                  <span className="pl-status-green">{persona === "business" ? "TEAM APPROVED" : "JWT BOUND"}</span>
                </div>
              </div>
            </article>

            <article className="pl-bento-card">
              <div className="pl-bento-card-bg" style={{ backgroundImage: `url(${cardIntegrationsBg})` }} aria-hidden="true" />
              <div>
                <h3>{persona === "business" ? "Fits Into Your Setup" : "Connects Across Your Stack"}</h3>
                <p>
                  {persona === "business"
                    ? "Works smoothly alongside modern hosting platforms, Cloudflare, GitHub teams, and Cyber Essentials audit reporting."
                    : "Built cleanly around modern web deployments, PostgreSQL/SQLite persistence, Redis rate limiting, and GitHub workflows."}
                </p>
              </div>
              <div className="pl-bento-mock">
                <div className="pl-tile-grid">
                  {persona === "business" ? (
                    <>
                      <span className="pl-tile">Cloudflare</span>
                      <span className="pl-tile">GitHub</span>
                      <span className="pl-tile">Nginx</span>
                      <span className="pl-tile">Web Apps</span>
                      <span className="pl-tile">PDF Pack</span>
                      <span className="pl-tile">1-Click Shield</span>
                    </>
                  ) : (
                    <>
                      <span className="pl-tile">GitHub PRs</span>
                      <span className="pl-tile">Cloudflare</span>
                      <span className="pl-tile">Nginx</span>
                      <span className="pl-tile">FastAPI</span>
                      <span className="pl-tile">PostgreSQL</span>
                      <span className="pl-tile">Z3 SMT</span>
                    </>
                  )}
                </div>
              </div>
            </article>
          </div>
        </div>
      </section>

      {/* Dark Gradient Highlight Banner */}
      <section className="pl-section">
        <div className="page-width">
          <div className="pl-highlight-box">
            <div>
              <span className="pl-badge-pill">
                {persona === "business" ? "BUILT-IN SAFETY GUARANTEES" : "ASSUME-GUARANTEE · CPL VECTOR CLOCKS"}
              </span>
              <h2>
                {persona === "business"
                  ? "Protection built so nothing breaks your live website"
                  : "Built for adversarial safety—even when targets fight back"}
              </h2>
              <ul className="pl-check-list">
                {persona === "business" ? (
                  <>
                    <li>
                      <CheckCircle2 aria-hidden="true" />
                      <span>Three built-in safety layers verify permissions, protect servers, and double-check proposed updates.</span>
                    </li>
                    <li>
                      <CheckCircle2 aria-hidden="true" />
                      <span>Outdated checks can never overwrite newer code changes on your team branches.</span>
                    </li>
                    <li>
                      <CheckCircle2 aria-hidden="true" />
                      <span>Plain-English PDF and JSON packs give you clear, honest evidence without empty promises.</span>
                    </li>
                  </>
                ) : (
                  <>
                    <li>
                      <CheckCircle2 aria-hidden="true" />
                      <span>Three sequential assurance layers constrain user intent, execution bounds, and Z3 tool sinks.</span>
                    </li>
                    <li>
                      <CheckCircle2 aria-hidden="true" />
                      <span>Causal Past Logic vector clocks prevent stale test approvals from merging modified code.</span>
                    </li>
                    <li>
                      <CheckCircle2 aria-hidden="true" />
                      <span>Unmodeled findings clearly stay labeled NOT_MODELED_IN_Z3 instead of faking formal proofs.</span>
                    </li>
                  </>
                )}
              </ul>
              <Link to="/audit-console" className="pl-btn-primary pl-btn-lg">
                Inspect Audit Console <ArrowRight size={16} aria-hidden="true" />
              </Link>
            </div>

            <div className="pl-proof-panel">
              {persona === "business" ? (
                <>
                  <div className="pl-proof-metric">
                    <span>Traffic-Light Posture Score</span>
                    <strong>0–100 LIVE</strong>
                  </div>
                  <div className="pl-proof-metric">
                    <span>1-Click Cloud Protection</span>
                    <strong>CLOUDFLARE / NGINX</strong>
                  </div>
                  <div className="pl-proof-metric">
                    <span>Cyber Essentials Evidence</span>
                    <strong>PDF &amp; JSON READY</strong>
                  </div>
                  <div className="pl-proof-metric">
                    <span>Team Approval Control</span>
                    <strong>ZERO SILENT EDITS</strong>
                  </div>
                </>
              ) : (
                <>
                  <div className="pl-proof-metric">
                    <span>Engine &amp; API Test Suite</span>
                    <strong>176 PASSED</strong>
                  </div>
                  <div className="pl-proof-metric">
                    <span>Polyglot CEGIS Benchmark (E1)</span>
                    <strong>12 / 12 UNSAT</strong>
                  </div>
                  <div className="pl-proof-metric">
                    <span>Adversarial Control Plane (E2)</span>
                    <strong>40 / 40 BLOCKED</strong>
                  </div>
                  <div className="pl-proof-metric">
                    <span>Causal Recovery Completeness (E3)</span>
                    <strong>1.00 (RCR 0.0)</strong>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Interactive 3-Tab Switcher */}
      <section className="pl-section pl-section-beige" id="workflow">
        <div className="page-width">
          <div className="pl-section-header">
            <span className="pl-kicker">THREE WORKFLOWS · ONE ARCHITECTURE</span>
            <h2>How teams run GrayStrike day to day</h2>
          </div>

          <div className="pl-switcher-tabs" role="tablist" aria-label="GrayStrike workflow modes">
            {activeShowcaseTabs.map((tab, idx) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={activeTab === idx}
                className={`pl-switcher-tab${activeTab === idx ? " pl-switcher-tab-active" : ""}`}
                onClick={() => setActiveTab(idx)}
              >
                <span>{tab.step}</span>
                {tab.label}
              </button>
            ))}
          </div>

          <div className="pl-switcher-body">
            <div>
              <h3>{currentTab.title}</h3>
              <p>{currentTab.copy}</p>
              {activeTab === 0 ? (
                <button type="button" className="pl-btn-primary" onClick={triggerQuickDemo}>
                  {currentTab.ctaLabel} <ArrowRight size={15} aria-hidden="true" />
                </button>
              ) : (
                <Link to="/audit-console" className="pl-btn-primary">
                  {currentTab.ctaLabel} <ArrowRight size={15} aria-hidden="true" />
                </Link>
              )}
            </div>

            <div className="pl-proof-panel">
              {currentTab.metrics.map((m) => (
                <div className="pl-proof-metric" key={m.label}>
                  <span>{m.label}</span>
                  <strong>{m.value}</strong>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* 3 Dark Trust & Governance Cards */}
      <section className="pl-section pl-section-dark" id="trust">
        <div className="page-width">
          <div className="pl-section-header">
            <span className="pl-kicker">TRUST &amp; GOVERNANCE</span>
            <h2>Security evidence designed for real review—not theater</h2>
            <p>
              {persona === "business"
                ? "GrayStrike records clear security evidence to support UK Cyber Essentials and partner reviews—without claiming automatic certification."
                : "GrayStrike records operational evidence to support EU NIS 2 and ISO/IEC 42001 practices without overclaiming automatic regulatory certification."}
            </p>
          </div>

          <div className="pl-trust-grid">
            <article className="pl-trust-card">
              <span className="pl-trust-icon"><ShieldCheck aria-hidden="true" /></span>
              <h3>{persona === "business" ? "Only Websites You Own" : "Authorized Scope Only"}</h3>
              <p>
                {persona === "business"
                  ? "We verify domain ownership before scanning live pages and keep private internal company servers completely off-limits."
                  : "Every live HTTP check requires verified domain ownership and validates redirect hops through SSRFGuard against private subnets."}
              </p>
            </article>
            <article className="pl-trust-card">
              <span className="pl-trust-icon"><FileCheck2 aria-hidden="true" /></span>
              <h3>{persona === "business" ? "Downloadable Audit Evidence" : "Persistent Evidence Trail"}</h3>
              <p>
                {persona === "business"
                  ? "Every scan score, protection toggle, and team sign-off is stored safely so you can download PDF or JSON evidence anytime."
                  : "Findings, Z3 solver verdicts, evaluator quorum votes, and human sign-offs persist cleanly across PostgreSQL or SQLite restarts."}
              </p>
            </article>
            <article className="pl-trust-card">
              <span className="pl-trust-icon"><LockKeyhole aria-hidden="true" /></span>
              <h3>{persona === "business" ? "Honest & Clear Scope" : "Honest Formal Boundaries"}</h3>
              <p>
                {persona === "business"
                  ? "Reports clearly distinguish automated checks from human-reviewed recommendations—no exaggerated certification claims."
                  : "Formal UNSAT proofs apply strictly to modeled invariants; non-modeled checks escalate cleanly for human review."}
              </p>
            </article>
          </div>
        </div>
      </section>

      {/* Centered Pre-Footer CTA */}
      <section className="pl-prefooter">
        <div className="page-width">
          <h2>
            {persona === "business"
              ? "Run your first website health check today"
              : "Run your first verified posture check today"}
          </h2>
          <p>
            {persona === "business"
              ? "Try the safe Sandbox Demo in one click or verify your domain to check live protection."
              : "Test your domain safely or explore the interactive Sandbox Demo and JWT Audit Console in minutes."}
          </p>
          <div className="pl-hero-cta-row" style={{ justifyContent: "center" }}>
            <a href="#free-scan" className="pl-btn-primary pl-btn-lg">
              Scan your website <ArrowRight size={16} aria-hidden="true" />
            </a>
            <Link to="/audit-console" className="pl-btn-outline-light">
              Open Audit Console
            </Link>
          </div>
        </div>
      </section>

      {/* Pennylane Dark Multi-Column Footer */}
      <footer className="pl-footer">
        <div className="page-width">
          <div className="pl-footer-grid">
            <div>
              <a className="pl-brand" href="#home" aria-label="GrayStrike">
                <span className="pl-brand-icon">
                  <span className="pl-brand-inner">
                    <Shield aria-hidden="true" />
                  </span>
                </span>
                <span>GrayStrike</span>
              </a>
              <p style={{ marginTop: "14px", fontSize: "14px", lineHeight: 1.65, color: "oklch(1 0 0 / 80%)", maxWidth: "250px" }}>
                {persona === "business"
                  ? "Simple website risk checks, 1-click cloud protection, and clear Cyber Essentials reports."
                  : "Autonomous application security, verifiable code remediation, and 1-Click edge protection."}
              </p>
            </div>

            <div className="pl-footer-col">
              <h4>Platform</h4>
              <ul>
                <li><a href="#platform">{persona === "business" ? "Website Health Check" : "Live URL Check"}</a></li>
                <li><a href="#capabilities">{persona === "business" ? "Double-Checked Fixes" : "CEGIS + Z3 Engine"}</a></li>
                <li><a href="#capabilities">{persona === "business" ? "1-Click Cloud Protection" : "1-Click Cloud Shield"}</a></li>
                <li><a href="#workflow">{persona === "business" ? "How It Works" : "Workflow Switcher"}</a></li>
              </ul>
            </div>

            <div className="pl-footer-col">
              <h4>Teams</h4>
              <ul>
                <li><a href="#platform" onClick={() => setPersona("business")}>For Businesses</a></li>
                <li><a href="#platform" onClick={() => setPersona("engineering")}>For Engineering</a></li>
                <li><Link to="/audit-console">Audit Console</Link></li>
              </ul>
            </div>

            <div className="pl-footer-col">
              <h4>Governance</h4>
              <ul>
                <li><a href="#trust">{persona === "business" ? "Ownership Check" : "Domain Verification"}</a></li>
                <li><a href="#trust">{persona === "business" ? "Private Server Lock" : "SSRF Protection"}</a></li>
                <li><a href="#trust">{persona === "business" ? "UK Cyber Essentials" : "NIS 2 & ISO 42001"}</a></li>
              </ul>
            </div>

            <div className="pl-footer-col">
              <h4>Open Source</h4>
              <ul>
                <li><a href="https://github.com/Anasraja66/graystrike" target="_blank" rel="noreferrer">GitHub Repository</a></li>
                <li><a href="#free-scan">Run Sandbox Demo</a></li>
              </ul>
            </div>
          </div>

          <div className="pl-footer-bottom">
            <span>© 2026 GrayStrike · Anas Technology Ltd.</span>
            <span>GrayStrike supports operational security workflows; it does not itself certify regulatory compliance.</span>
          </div>
        </div>
      </footer>
    </main>
  );
}

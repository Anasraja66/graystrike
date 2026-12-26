"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import {
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  Download,
  Loader2,
  LockKeyhole,
  RotateCcw,
  Shield,
  Sparkles,
  UserCheck,
} from "lucide-react";

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");

type AuditFinding = {
  cwe: string;
  title: string;
  severity: string;
  location: string;
  smt_verified?: boolean;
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
  error?: string;
};

type DomainChallenge = {
  status: string;
  domain: string;
  normalized_url: string;
  token: string;
  dns_txt_record: { type: string; host: string; value: string };
  http_well_known: { url: string; expected_body: string };
  errors?: string[];
};

const featureCards = [
  {
    title: "Complete Website Health Check",
    body: "Spots missing encryption locks, leaky settings, and exposed setup files without slowing down your live website.",
    bg: "/images/card-surface-inspect.jpg",
    rows: [
      { label: "Data privacy & sharing rules", badge: "Checked Safe", tone: "green" as const },
      { label: "Visitor browser protection", badge: "1-Click Fix", tone: "amber" as const },
      { label: "Public config file leak check", badge: "Logged", tone: "green" as const },
    ],
  },
  {
    title: "Strict Ownership Verification",
    body: "We check that you own a website before running any live scan, while blocking private company servers automatically.",
    bg: "/images/card-domain-gate.jpg",
    rows: [
      { label: "Private internal networks", badge: "Blocked", tone: "red" as const },
      { label: "Your domain ownership", badge: "Verified", tone: "green" as const },
    ],
  },
  {
    title: "Double-Checked Code Fixes",
    body: "Drafts clean fixes and tests them safely on a separate copy first—so working features on your site never break.",
    bg: "/images/card-safe-fixes.jpg",
    rows: [
      { label: "Unsafe AI code guesses", badge: "Rejected", tone: "green" as const },
      { label: "Pre-release safety checks", badge: "Tested", tone: "green" as const },
    ],
  },
  {
    title: "1-Click Cloud Protection",
    body: "Turn on ready-made Cloudflare or server shield rules immediately to block attackers before developers ship code changes.",
    bg: "/images/card-cloud-shield.jpg",
    rows: [
      { label: "Instant attack blocking", badge: "1-Click Ready", tone: "green" as const },
      { label: "Zero code edits needed", badge: "Live Shield", tone: "green" as const },
    ],
  },
  {
    title: "Your Team Keeps Full Control",
    body: "Nothing changes on your live website silently. Your trusted reviewer approves or rolls back any code update cleanly.",
    bg: "/images/card-team-approval.jpg",
    rows: [
      { label: "Unapproved live pushes", badge: "Locked", tone: "red" as const },
      { label: "Signed approval history", badge: "Team Gate", tone: "green" as const },
    ],
  },
  {
    title: "Cyber Essentials Audit Packs",
    body: "Export plain-English PDF or JSON reports ready for UK Cyber Essentials assessments, partners, and insurers.",
    bg: "/images/card-integrations.jpg",
    rows: [
      { label: "Plain-English PDF pack", badge: "Downloadable", tone: "green" as const },
      { label: "Signed JSON evidence receipt", badge: "SHA-256", tone: "green" as const },
    ],
  },
];

export default function GrayStrikeLanding() {
  const [audience, setAudience] = useState<"business" | "team">("business");
  const [featuresOpen, setFeaturesOpen] = useState(false);
  const [region, setRegion] = useState<"UK" | "EU">("UK");
  const [website, setWebsite] = useState("");
  const [scanMessage, setScanMessage] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [auditResult, setAuditResult] = useState<AuditResponse | null>(null);
  const [verificationChallenge, setVerificationChallenge] = useState<DomainChallenge | null>(null);
  const [verifyingDomain, setVerifyingDomain] = useState(false);
  const [shieldResult, setShieldResult] = useState<CloudShieldResponse | null>(null);
  const [shieldLoading, setShieldLoading] = useState(false);
  const [downloadingFormat, setDownloadingFormat] = useState<"pdf" | "json" | null>(null);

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
        setScanMessage(`1-Click Cloud Shield active for ${data.domain} (${data.active_waf_rules} rules ready).`);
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
      const band =
        auditResult.risk_band ||
        (score >= 85 ? "PROTECTED" : score >= 55 ? "SOME_RISKS_FOUND" : "HIGH_EXPOSURE");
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
        setScanMessage("Could not generate the Cyber Essentials report right now.");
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
      setScanMessage(
        `Downloaded Cyber Essentials Report (${format.toUpperCase()}) for ${auditResult.target_domain}.`,
      );
    } catch {
      setScanMessage("Could not reach the report service. Confirm the API server is running.");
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
        : "Checking ownership and inspecting website posture...",
    );

    try {
      const authToken =
        typeof window !== "undefined" ? window.sessionStorage.getItem("gs_access_token") : null;
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (authToken) headers["Authorization"] = `Bearer ${authToken}`;

      const response = await fetch(`${API_BASE}/api/v1/audit/run-url-audit`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          target_url: targetUrl,
          client_name: "Business Owner",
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
          `Confirm you own ${blockedPayload.target_domain} before live scanning, or run the Sandbox Demo.`,
        );
        return;
      }

      if (!response.ok || data.status === "TARGET_UNREACHABLE" || data.status?.startsWith("BLOCKED_")) {
        setAuditResult(null);
        setScanMessage(
          typeof data?.detail === "string"
            ? data.detail
            : data?.detail?.error || data?.error || "Target could not be checked right now.",
        );
        return;
      }

      setVerificationChallenge(null);
      setAuditResult(data as AuditResponse);
      const scoreVal = typeof data.security_score === "number" ? data.security_score : 85;
      const bandLabel =
        data.risk_band === "PROTECTED"
          ? "Protected"
          : data.risk_band === "HIGH_EXPOSURE"
            ? "High Exposure"
            : "Some Risks Found";
      setScanMessage(`Check finished in ${data.audit_duration_seconds}s: Score ${scoreVal}/100 (${bandLabel}).`);
    } catch {
      setScanMessage("Could not connect to the scan server. Make sure the local backend API is running.");
    } finally {
      setIsScanning(false);
    }
  }

  async function handleConfirmVerification() {
    if (!verificationChallenge) return;
    setVerifyingDomain(true);
    setScanMessage(`Checking ownership record for ${verificationChallenge.domain}...`);
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/verify-domain/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_url: verificationChallenge.normalized_url }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.verified) {
        await executeAudit(verificationChallenge.normalized_url, "live");
      } else {
        setVerificationChallenge((prev) =>
          prev
            ? {
                ...prev,
                errors: Array.isArray(data?.errors)
                  ? data.errors
                  : [data?.detail || "Ownership token not found yet."],
              }
            : prev,
        );
        setScanMessage("Ownership record not found yet. Confirm DNS or well-known file and try again.");
      }
    } catch {
      setScanMessage("Could not reach the verification endpoint.");
    } finally {
      setVerifyingDomain(false);
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const raw = website.trim();
    if (!raw) {
      setScanMessage("Enter your website link above or click Try Instant Demo.");
      return;
    }
    const normalized = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    setWebsite(normalized);
    await executeAudit(normalized, "live");
  }

  function handleRunDemo() {
    const raw = website.trim();
    const demoTarget = raw ? (/^https?:\/\//i.test(raw) ? raw : `https://${raw}`) : "https://elixlumi.com";
    setWebsite(demoTarget);
    executeAudit(demoTarget, "demo");
  }

  return (
    <main>
      {/* Pennylane-Style Two-Tier Floating Header */}
      <header className="gs-header-wrap">
        <div className="gs-container">
          <div className="gs-audience-bar">
            <div className="gs-audience-tabs" role="tablist" aria-label="Choose view">
              <button
                type="button"
                role="tab"
                aria-selected={audience === "business"}
                className={`gs-audience-tab${audience === "business" ? " gs-audience-tab-active" : ""}`}
                onClick={() => setAudience("business")}
              >
                <UserCheck size={16} aria-hidden="true" />
                <span>For businesses</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={audience === "team"}
                className={`gs-audience-tab${audience === "team" ? " gs-audience-tab-active" : ""}`}
                onClick={() => setAudience("team")}
              >
                <Building2 size={16} aria-hidden="true" />
                <span>For security teams</span>
              </button>
            </div>

            <Link href="/login" className="gs-register-link">
              Sign in / Register
            </Link>
          </div>

          <nav className="gs-nav" aria-label="Main navigation">
            <div className="gs-nav-left">
              <Link className="gs-brand" href="/">
                <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
                  <circle cx="12" cy="14" r="9.5" stroke="#ffffff" strokeWidth="2.6" />
                  <path d="M16 4.8A9.5 9.5 0 0 1 16 23.2" fill="#00eb6e" />
                  <circle cx="16.5" cy="14" r="5" fill="#00eb6e" />
                </svg>
                <span>graystrike</span>
              </Link>

              <div className="gs-nav-links">
                <button
                  type="button"
                  className="gs-nav-dropbtn"
                  aria-expanded={featuresOpen}
                  onClick={() => setFeaturesOpen((v) => !v)}
                >
                  <span>Features</span>
                  <ChevronDown size={15} aria-hidden="true" />
                </button>
                <a href="#protection" onClick={() => setFeaturesOpen(false)}>Defense</a>
                <a href="#features" onClick={() => setFeaturesOpen(false)}>Reports</a>
                <Link href="/dashboard" onClick={() => setFeaturesOpen(false)}>Dashboard</Link>
              </div>
            </div>

            <div className="gs-nav-actions">
              <button
                type="button"
                className="gs-region-pill"
                aria-label="Toggle region standard"
                onClick={() => setRegion((r) => (r === "UK" ? "EU" : "UK"))}
                title={region === "UK" ? "UK Cyber Essentials Mode" : "EU NIS 2 Mode"}
              >
                {region === "UK" ? (
                  <svg width="20" height="14" viewBox="0 0 20 14" aria-hidden="true" style={{ borderRadius: "2px", flexShrink: 0 }}>
                    <rect width="20" height="14" fill="#012169" />
                    <path d="M0 0L20 14M20 0L0 14" stroke="#ffffff" strokeWidth="2.4" />
                    <path d="M0 0L20 14M20 0L0 14" stroke="#C8102E" strokeWidth="1.2" />
                    <path d="M10 0V14M0 7H20" stroke="#ffffff" strokeWidth="3.8" />
                    <path d="M10 0V14M0 7H20" stroke="#C8102E" strokeWidth="2.2" />
                  </svg>
                ) : (
                  <svg width="20" height="14" viewBox="0 0 20 14" aria-hidden="true" style={{ borderRadius: "2px", flexShrink: 0 }}>
                    <rect width="20" height="14" fill="#003399" />
                    <circle cx="10" cy="7" r="4" fill="none" stroke="#FFCC00" strokeWidth="1.3" strokeDasharray="1.2 1.8" />
                  </svg>
                )}
                <span>{region}</span>
                <ChevronDown size={13} aria-hidden="true" />
              </button>
              <button type="button" className="gs-btn gs-btn-dark-outline gs-btn-sm" onClick={handleRunDemo}>
                Try instant demo
              </button>
              <a href="#scan-input" className="gs-btn gs-btn-primary gs-btn-sm">
                Scan for free
              </a>
            </div>

            {featuresOpen && (
              <div className="gs-nav-dropdown">
                <a href="#scan-input" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>30-Second Health Check</strong>
                  <span>Plain-English security score from 0 to 100 for websites you own.</span>
                </a>
                <a href="#protection" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>1-Click Cloud Shield</strong>
                  <span>Ready-made Cloudflare &amp; server rules to block attacks instantly.</span>
                </a>
                <a href="#features" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>Cyber Essentials PDF</strong>
                  <span>Download clear audit packs and signed evidence receipts in one click.</span>
                </a>
                <Link href="/audit-console" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>Team Approval Gate</strong>
                  <span>Review verified fixes and approve or roll back changes safely.</span>
                </Link>
              </div>
            )}
          </nav>
        </div>
      </header>

      {/* Split Hero: Simple Business Message + Studio Laptop Visual / Live Score */}
      <section className="gs-hero">
        <div className="gs-container">
          <div className="gs-hero-grid">
            <div>
              <div className="gs-eyebrow-pill">
                <Sparkles aria-hidden="true" />
                <span>
                  {audience === "business"
                    ? region === "UK"
                      ? "Plain-English Website Security · UK Cyber Essentials Ready"
                      : "Plain-English Website Security · EU NIS 2 Ready"
                    : "Security Team Workspace · Verified Fix Review & Audit Trail"}
                </span>
              </div>

              <h1 className="gs-hero-title">
                {audience === "business" ? (
                  <>
                    Keep your website safe{" "}
                    <span className="gs-hero-accent">without security complexity.</span>
                  </>
                ) : (
                  <>
                    Verify website exposure{" "}
                    <span className="gs-hero-accent">with human-gated approvals.</span>
                  </>
                )}
              </h1>

              <p className="gs-hero-sub">
                Check your website in 30 seconds, see a clear 0–100 safety score, block attacks with
                1-Click Cloud Protection, and download PDF proof for partners.
              </p>

              <form className="gs-scan-form" id="scan-input" onSubmit={handleSubmit}>
                <label className="sr-only" htmlFor="website-url">
                  Website URL
                </label>
                <div className="gs-scan-row">
                  <div className="gs-input-box">
                    <LockKeyhole aria-hidden="true" />
                    <input
                      id="website-url"
                      name="website"
                      type="text"
                      inputMode="url"
                      placeholder="Enter your website URL (e.g. yourcompany.co.uk)"
                      value={website}
                      onChange={(e) => {
                        setWebsite(e.target.value);
                        if (scanMessage) setScanMessage("");
                      }}
                    />
                  </div>
                  <button type="submit" className="gs-btn gs-btn-primary" disabled={isScanning}>
                    {isScanning ? (
                      <>
                        Checking <Loader2 size={17} className="animate-spin" aria-hidden="true" />
                      </>
                    ) : (
                      <>
                        Check My Site <ArrowRight size={17} aria-hidden="true" />
                      </>
                    )}
                  </button>
                </div>

                <div className="gs-hero-actions">
                  <button
                    type="button"
                    className="gs-btn gs-btn-light-outline gs-btn-sm"
                    disabled={isScanning}
                    onClick={handleRunDemo}
                  >
                    Try Instant Demo
                  </button>
                  <Link href="/signup" className="gs-btn gs-btn-light-outline gs-btn-sm">
                    Open Security Dashboard
                  </Link>
                </div>

                {scanMessage && (
                  <p className={`gs-feedback${auditResult && !isScanning ? " gs-feedback-ok" : ""}`} role="status">
                    {scanMessage}
                  </p>
                )}

                <div className="gs-trust-inline">
                  <span>
                    <Check aria-hidden="true" /> Only scans sites you own
                  </span>
                  <span>
                    <Check aria-hidden="true" /> Zero code edits or downtime
                  </span>
                  <span>
                    <Check aria-hidden="true" /> PDF evidence included
                  </span>
                </div>
              </form>
            </div>

            {/* Right Panel: Interactive Result Card OR Clean Laptop + Phone + Pass Studio Showcase */}
            {verificationChallenge ? (
              <div className="gs-report-card">
                <div className="gs-report-top">
                  <span>Confirm Ownership · {verificationChallenge.domain}</span>
                  <button
                    type="button"
                    className="gs-btn gs-btn-dark-outline gs-btn-sm"
                    onClick={() => setVerificationChallenge(null)}
                  >
                    Close
                  </button>
                </div>
                <div className="gs-report-body">
                  <div className="gs-finding-item">
                    <div className="gs-finding-head">
                      <h3>Verify you own this website to run a live scan</h3>
                      <span className="gs-pill gs-pill-amber">Required once</span>
                    </div>
                    <p>Add the DNS TXT record or upload the verification file below, then click Check &amp; Scan.</p>
                    <div className="gs-action-row" style={{ marginTop: "6px" }}>
                      <button
                        type="button"
                        className="gs-btn gs-btn-primary gs-btn-sm"
                        disabled={verifyingDomain || isScanning}
                        onClick={handleConfirmVerification}
                      >
                        {verifyingDomain ? "Checking..." : "Check & Run Live Scan"}
                      </button>
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        onClick={() => executeAudit(verificationChallenge.normalized_url, "demo")}
                      >
                        Run Safe Demo Instead
                      </button>
                    </div>
                  </div>
                  <div className="gs-finding-item">
                    <h3>Option 1: Add DNS TXT Record ({verificationChallenge.dns_txt_record.host})</h3>
                    <pre className="gs-code-snippet">{verificationChallenge.dns_txt_record.value}</pre>
                  </div>
                  <div className="gs-finding-item">
                    <h3>Option 2: Place File ({verificationChallenge.http_well_known.url})</h3>
                    <pre className="gs-code-snippet">{verificationChallenge.http_well_known.expected_body}</pre>
                  </div>
                </div>
              </div>
            ) : auditResult ? (
              <div className="gs-report-card" aria-label={`Security report for ${auditResult.target_domain}`}>
                <div className="gs-report-top">
                  <span>
                    {auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION" ? "Sandbox Demo" : "Website Health Check"} ·{" "}
                    {auditResult.target_domain}
                  </span>
                  <button
                    type="button"
                    className="gs-btn gs-btn-dark-outline gs-btn-sm"
                    onClick={() => {
                      setAuditResult(null);
                      setShieldResult(null);
                      setScanMessage("");
                    }}
                  >
                    <RotateCcw size={14} aria-hidden="true" /> Preview Mode
                  </button>
                </div>

                <div className="gs-report-body">
                  {(() => {
                    const score = typeof auditResult.security_score === "number" ? auditResult.security_score : 85;
                    const band =
                      auditResult.risk_band ||
                      (score >= 85 ? "PROTECTED" : score >= 55 ? "SOME_RISKS_FOUND" : "HIGH_EXPOSURE");
                    const badgeClass =
                      band === "PROTECTED"
                        ? "gs-score-green"
                        : band === "HIGH_EXPOSURE"
                          ? "gs-score-red"
                          : "gs-score-amber";
                    const titleText =
                      band === "PROTECTED"
                        ? "Protected — Looking Good"
                        : band === "HIGH_EXPOSURE"
                          ? "High Exposure — Protect Now"
                          : "Some Risks Found";

                    return (
                      <div className="gs-score-box">
                        <div className="gs-score-left">
                          <div className={`gs-score-badge ${badgeClass}`}>
                            {score}
                            <small>/ 100</small>
                          </div>
                          <div className="gs-score-meta">
                            <strong>{titleText}</strong>
                            <span>Completed in {auditResult.audit_duration_seconds}s</span>
                          </div>
                        </div>

                        <div className="gs-action-row">
                          <button
                            type="button"
                            className="gs-btn gs-btn-primary gs-btn-sm"
                            disabled={shieldLoading}
                            onClick={handleEnableShield}
                          >
                            {shieldResult
                              ? "Cloud Shield Active"
                              : shieldLoading
                                ? "Activating..."
                                : "1-Click Cloud Shield"}
                          </button>
                          <button
                            type="button"
                            className="gs-btn gs-btn-light-outline gs-btn-sm"
                            disabled={downloadingFormat !== null}
                            onClick={() => handleDownloadEvidencePack("pdf")}
                          >
                            <Download size={14} aria-hidden="true" />
                            {downloadingFormat === "pdf" ? "Generating..." : "Cyber Essentials PDF"}
                          </button>
                          <button
                            type="button"
                            className="gs-btn gs-btn-light-outline gs-btn-sm"
                            disabled={downloadingFormat !== null}
                            onClick={() => handleDownloadEvidencePack("json")}
                          >
                            JSON
                          </button>
                        </div>
                      </div>
                    );
                  })()}

                  {shieldResult && (
                    <div className="gs-finding-item" style={{ background: "var(--bg-mint-soft)", borderColor: "#8ee0b0" }}>
                      <div className="gs-finding-head">
                        <span className="gs-pill gs-pill-green">
                          <CheckCircle2 size={14} aria-hidden="true" /> Cloud Shield Active ({shieldResult.active_waf_rules} rules)
                        </span>
                        <span className="gs-pill gs-pill-green">Zero Code Edits Needed</span>
                      </div>
                      <h3>Edge protection configured for {shieldResult.domain}</h3>
                      <p>Active rules: {shieldResult.rules.map((r) => r.rule_name).join(" · ")}</p>
                    </div>
                  )}

                  {auditResult.findings.map((finding, idx) => {
                    const sev = finding.severity.toUpperCase();
                    const pillClass =
                      sev === "CRITICAL" || sev === "HIGH"
                        ? "gs-pill-red"
                        : sev === "LOW"
                          ? "gs-pill-green"
                          : "gs-pill-amber";
                    const sevLabel =
                      sev === "CRITICAL" ? "High Priority" : sev === "HIGH" ? "Important" : "Recommended";

                    return (
                      <article className="gs-finding-item" key={`${finding.cwe}-${idx}`}>
                        <div className="gs-finding-head">
                          <span className={`gs-pill ${pillClass}`}>{sevLabel}</span>
                          <span className="gs-pill gs-pill-green">
                            <CheckCircle2 size={13} aria-hidden="true" />
                            {finding.business_summary?.quick_action || "Can be protected in 1 click"}
                          </span>
                        </div>
                        <h3>{finding.business_summary?.plain_title || finding.title}</h3>
                        <p>
                          {finding.business_summary?.business_impact ||
                            "Recommended security update to protect customer accounts and business data."}
                        </p>
                      </article>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div className="gs-showcase-frame">
                <div className="gs-showcase-photo-wrap">
                  <img
                    className="gs-showcase-photo"
                    src="/images/hero-laptop-showcase.jpg"
                    alt="GrayStrike website security score dashboard on laptop, mobile alerts, and verified security pass card"
                  />
                </div>
                <div className="gs-showcase-caption">
                  <span>
                    <strong>Live Dashboard + Mobile Alerts:</strong> Clear 0–100 score &amp; 1-click protection
                  </span>
                  <span>Click Try Instant Demo to test live</span>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Redesigned Second Visual Card: How Hackers Are Stopped Before Reaching Your Site */}
      <section className="gs-defense-section" id="protection">
        <div className="gs-container">
          <div className="gs-defense-card">
            <div className="gs-defense-copy">
              <span className="gs-kicker-light">HOW GRAYSTRIKE PROTECTS YOU</span>
              <h2>Stop threats at the edge before they reach your business</h2>

              <div className="gs-defense-steps">
                <div className="gs-step-item">
                  <span className="gs-step-num">1</span>
                  <div>
                    <strong>Verify &amp; Check in 30 Seconds</strong>
                    <span>Confirm domain ownership once and spot weak points safely without touching your live site.</span>
                  </div>
                </div>

                <div className="gs-step-item">
                  <span className="gs-step-num">2</span>
                  <div>
                    <strong>Turn On 1-Click Cloud Shield</strong>
                    <span>Block attackers automatically with ready-made edge protection rules while keeping traffic fast.</span>
                  </div>
                </div>

                <div className="gs-step-item">
                  <span className="gs-step-num">3</span>
                  <div>
                    <strong>Team Review &amp; Audit Proof</strong>
                    <span>Your team approves clean code fixes and downloads PDF evidence ready for Cyber Essentials.</span>
                  </div>
                </div>
              </div>
            </div>

            <div className="gs-defense-art-pane">
              <img
                src="/images/darkweb-ops-real.jpg"
                alt="Real-life cybersecurity specialist blocking dark-web attack probes with GrayStrike protection"
              />
              <div className="gs-defense-scrim" aria-hidden="true" />
              <div className="gs-threat-alert-pill">
                <span>Dark-Web Threat Probe Detected</span>
              </div>
              <div className="gs-defense-badge">
                <div className="gs-defense-badge-top">
                  <span>
                    <strong>GrayStrike Solution Active:</strong> Attack Blocked in Real Time
                  </span>
                  <span className="gs-pill gs-pill-green">Website Protected 24/7</span>
                </div>
                <p>
                  GrayStrike stops leaked-credential logins, brute-force bots, and exploit probes at your cloud edge—before hackers reach customer data.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 6 Crisp Feature Cards with Clean Artwork & High Readability */}
      <section className="gs-bento-section" id="features">
        <div className="gs-container">
          <div className="gs-section-head">
            <span className="gs-kicker-dark">BUILT FOR BUSINESS CLARITY</span>
            <h2>Everything you need to keep your website safe—zero technical clutter</h2>
            <p>
              No confusing security codes or noisy spreadsheets. Just plain-English answers, 1-click protection, and downloadable proof.
            </p>
          </div>

          <div className="gs-cards-grid">
            {featureCards.map((card) => (
              <article className="gs-card" key={card.title}>
                <div
                  className="gs-card-bg"
                  style={{ backgroundImage: `url(${card.bg})` }}
                  aria-hidden="true"
                />
                <div>
                  <h3>{card.title}</h3>
                  <p>{card.body}</p>
                </div>
                <div className="gs-card-status">
                  {card.rows.map((row) => {
                    const pillClass =
                      row.tone === "red"
                        ? "gs-pill-red"
                        : row.tone === "amber"
                          ? "gs-pill-amber"
                          : "gs-pill-green";
                    return (
                      <div className="gs-card-row" key={row.label}>
                        <span>{row.label}</span>
                        <span className={`gs-pill ${pillClass}`}>{row.badge}</span>
                      </div>
                    );
                  })}
                </div>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* Pre-Footer Callout */}
      <section className="gs-prefooter">
        <div className="gs-container">
          <h2>Check your website score in 30 seconds</h2>
          <p>
            Run a safe instant preview right now, protect exposures in one click, and export your Cyber Essentials PDF pack.
          </p>
          <div className="gs-hero-actions" style={{ justifyContent: "center" }}>
            <a href="#scan-input" className="gs-btn gs-btn-primary">
              Scan Website Now <ArrowRight size={17} aria-hidden="true" />
            </a>
            <Link href="/audit-console" className="gs-btn gs-btn-light-outline">
              Team Approvals Console
            </Link>
          </div>
        </div>
      </section>

      {/* Pennylane-Style Multi-Column Dark Footer */}
      <footer className="gs-footer">
        <div className="gs-container">
          <div className="gs-footer-brand-row">
            <Link className="gs-brand" href="/">
              <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
                <circle cx="12" cy="14" r="9.5" stroke="#ffffff" strokeWidth="2.6" />
                <path d="M16 4.8A9.5 9.5 0 0 1 16 23.2" fill="#00eb6e" />
                <circle cx="16.5" cy="14" r="5" fill="#00eb6e" />
              </svg>
              <span>graystrike</span>
            </Link>

            <a
              href="https://github.com/Anasraja66/graystrike"
              target="_blank"
              rel="noreferrer"
              className="gs-footer-social"
              aria-label="GrayStrike GitHub"
            >
              GH
            </a>

            <button
              type="button"
              className="gs-region-pill"
              style={{ display: "inline-flex" }}
              onClick={() => setRegion((r) => (r === "UK" ? "EU" : "UK"))}
            >
              {region === "UK" ? (
                <svg width="20" height="14" viewBox="0 0 20 14" aria-hidden="true" style={{ borderRadius: "2px", flexShrink: 0 }}>
                  <rect width="20" height="14" fill="#012169" />
                  <path d="M0 0L20 14M20 0L0 14" stroke="#ffffff" strokeWidth="2.4" />
                  <path d="M0 0L20 14M20 0L0 14" stroke="#C8102E" strokeWidth="1.2" />
                  <path d="M10 0V14M0 7H20" stroke="#ffffff" strokeWidth="3.8" />
                  <path d="M10 0V14M0 7H20" stroke="#C8102E" strokeWidth="2.2" />
                </svg>
              ) : (
                <svg width="20" height="14" viewBox="0 0 20 14" aria-hidden="true" style={{ borderRadius: "2px", flexShrink: 0 }}>
                  <rect width="20" height="14" fill="#003399" />
                  <circle cx="10" cy="7" r="4" fill="none" stroke="#FFCC00" strokeWidth="1.3" strokeDasharray="1.2 1.8" />
                </svg>
              )}
              <span>{region === "UK" ? "United Kingdom" : "European Union"}</span>
              <ChevronDown size={13} aria-hidden="true" />
            </button>
          </div>

          <div className="gs-footer-grid">
            <div>
              <div className="gs-footer-stars" aria-label="5 out of 5 trust rating">
                {[0, 1, 2, 3, 4].map((idx) => (
                  <svg key={idx} width="20" height="20" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                    <path d="M10 1.5l2.55 5.17 5.7.83-4.12 4.02.97 5.68L10 14.52l-5.1 2.68.97-5.68L1.75 7.5l5.7-.83L10 1.5z" />
                  </svg>
                ))}
              </div>
              <p style={{ marginTop: "10px", fontSize: "13.5px", color: "rgba(255,255,255,0.72)", lineHeight: 1.5 }}>
                Built for business clarity &amp; safe remediation
              </p>
            </div>

            <div className="gs-footer-col">
              <h4>For businesses</h4>
              <ul>
                <li><a href="#scan-input">Website Health Check</a></li>
                <li><a href="#protection">1-Click Cloud Shield</a></li>
                <li><a href="#features">Cyber Essentials PDF</a></li>
                <li><a href="#scan-input" onClick={handleRunDemo}>Try Instant Demo</a></li>
              </ul>
            </div>

            <div className="gs-footer-col">
              <h4>For security teams</h4>
              <ul>
                <li><Link href="/audit-console">Team Approvals</Link></li>
                <li><Link href="/audit-console">Audit Telemetry</Link></li>
                <li><a href="#features">Ownership Verification</a></li>
                <li><a href="#protection">Edge Threat Defense</a></li>
              </ul>
            </div>

            <div className="gs-footer-col">
              <h4>Resources</h4>
              <ul>
                <li><a href="#protection">How GrayStrike Works</a></li>
                <li><a href="#features">Security Cards</a></li>
                <li><a href="https://github.com/Anasraja66/graystrike" target="_blank" rel="noreferrer">GitHub Repository</a></li>
              </ul>
            </div>

            <div className="gs-footer-col">
              <h4>Governance</h4>
              <ul>
                <li><a href="#features">Scope &amp; Ownership</a></li>
                <li><a href="#protection">Zero Silent Edits</a></li>
                <li><Link href="/audit-console">Signed Audit Receipts</Link></li>
              </ul>
            </div>

            <div className="gs-footer-col">
              <h4>Company</h4>
              <ul>
                <li><a href="#scan-input">Anas Technology Ltd</a></li>
                <li><Link href="/audit-console">Reviewer Sign In</Link></li>
                <li><a href="#features">UK &amp; EU Readiness</a></li>
              </ul>
            </div>
          </div>

          <div className="gs-footer-badges">
            <div className="gs-trust-seal-dark">
              <Shield size={24} color="#00eb6e" aria-hidden="true" />
              <div>
                <strong>UK Cyber Essentials</strong>
                <span>Evidence Pack Ready</span>
              </div>
            </div>

            <div className="gs-trust-seal-light">
              <CheckCircle2 size={18} color="#04783a" aria-hidden="true" />
              <span>EU NIS 2 Workflow Ready</span>
            </div>
          </div>

          <div className="gs-footer-bottom">
            <span>© GrayStrike, 2026.</span>
            <div className="gs-footer-legal-links">
              <a href="#features">Scope Policy</a>
              <a href="#protection">Security</a>
              <Link href="/audit-console">Trust &amp; Approvals</Link>
              <a href="https://github.com/Anasraja66/graystrike" target="_blank" rel="noreferrer">GitHub</a>
            </div>
            <span>GrayStrike supports security workflows and does not itself certify regulatory compliance.</span>
          </div>
        </div>
      </footer>
    </main>
  );
}

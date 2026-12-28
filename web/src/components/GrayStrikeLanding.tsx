"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  LockKeyhole,
  Shield,
  Sparkles,
  UserCheck,
} from "lucide-react";

const TOKEN_STORAGE_KEY = "gs_access_token";
const PENDING_URL_KEY = "gs_pending_scan_url";
const PENDING_MODE_KEY = "gs_pending_scan_mode";

const trustedPartners = [
  {
    name: "Elix Lumi",
    src: "/images/partners/elix-lumi.png",
    alt: "Elix Lumi Perfume trusted partner logo",
    darkBadge: false,
  },
  {
    name: "Partner Security Emblem",
    src: "/images/partners/partner-3.png",
    alt: "Protected enterprise partner emblem",
    darkBadge: true,
  },
  {
    name: "myinvestin",
    src: "/images/partners/myinvestin.png",
    alt: "myinvestin Property Platform trusted partner logo",
    darkBadge: false,
  },
  {
    name: "Partner Cyber Crest",
    src: "/images/partners/partner-4.png",
    alt: "Protected automation partner crest",
    darkBadge: true,
  },
];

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
  {
    title: "AI Chatbot & Automation Firewall",
    body: "Stops hidden prompt hijacks, leaked API keys, and unsafe n8n or Zapier webhook calls before your bot executes them.",
    bg: "/images/card-cloud-shield.jpg",
    rows: [
      { label: "Prompt hijack & secret leaks", badge: "Blocked", tone: "red" as const },
      { label: "Real-time guardrail speed", badge: "< 1 ms", tone: "green" as const },
    ],
  },
  {
    title: "Live AI Chatbot Endpoint Check",
    body: "Safely tests your own chat API for system-prompt leaks, exposed credentials, and unauthenticated access.",
    bg: "/images/card-surface-inspect.jpg",
    rows: [
      { label: "System prompt & key leak probes", badge: "Verified", tone: "green" as const },
      { label: "AI Bot Safety Score", badge: "0–100", tone: "green" as const },
    ],
  },
  {
    title: "Safe Claude & Cursor MCP Shield",
    body: "Connects your AI editor to safe defensive tools while auditing external MCP plugins for hidden tool-poisoning traps.",
    bg: "/images/card-safe-fixes.jpg",
    rows: [
      { label: "Poisoned tool descriptions", badge: "Flagged", tone: "amber" as const },
      { label: "Defensive Claude & Cursor MCP", badge: "6 Safe Tools", tone: "green" as const },
    ],
  },
];

const useCases = [
  {
    badge: "UK Businesses & Founders",
    title: "Clear answers in plain English",
    body: "See your 0–100 website safety score in 30 seconds, block threats in one click on Cloudflare or Nginx, and export Cyber Essentials PDF evidence for clients.",
  },
  {
    badge: "AI Chatbots & Automations",
    title: "Stop bot hijacks in under 1 ms",
    body: "Issue a workspace API key and guard every customer chat message, n8n workflow, or Zapier webhook against hidden prompt attacks and data leaks.",
  },
  {
    badge: "Developers & Security Teams",
    title: "Verified fixes & Safe MCP tools",
    body: "Review double-checked Pull Requests before anything reaches main, connect Claude/Cursor via Safe MCP, and audit third-party agent plugins before installing.",
  },
];

const landingFaqs = [
  {
    q: "Will scanning slow down or break my live website?",
    a: "No. Health checks are passive and read-only after confirming domain ownership. Any code fix is tested on a separate copy first and never changes live files without team approval.",
  },
  {
    q: "Do I need an in-house security engineer to fix problems?",
    a: "No. Every issue explains what is at risk in plain English, provides copy-paste setup rules, 1-Click Cloud Shield protection, or lets you send the scan straight to GrayStrike engineers.",
  },
  {
    q: "How does GrayStrike protect AI chatbots and n8n/Zapier automations?",
    a: "Add 5 lines of code or a webhook check calling your workspace API key. GrayStrike isolates untrusted customer text, blocks leaked keys, and stops bots from calling private servers.",
  },
  {
    q: "Can I use GrayStrike directly inside Claude Desktop or Cursor?",
    a: "Yes. Copy the 1-block Safe MCP configuration from your dashboard to run health checks, test chatbots, and verify code fixes safely from your AI editor.",
  },
];

export default function GrayStrikeLanding() {
  const router = useRouter();
  const [audience, setAudience] = useState<"business" | "team">("business");
  const [featuresOpen, setFeaturesOpen] = useState(false);
  const [region, setRegion] = useState<"UK" | "EU">("UK");
  const [website, setWebsite] = useState("");

  function routeToWorkspace(mode: "live" | "public" | "demo", rawUrl?: string) {
    const raw = (rawUrl ?? website).trim();
    if (typeof window !== "undefined") {
      if (raw) {
        const normalized = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
        window.sessionStorage.setItem(PENDING_URL_KEY, normalized);
      } else {
        window.sessionStorage.removeItem(PENDING_URL_KEY);
      }
      window.sessionStorage.setItem(PENDING_MODE_KEY, mode);
      const hasToken = Boolean(window.sessionStorage.getItem(TOKEN_STORAGE_KEY));
      router.push(hasToken ? "/dashboard" : "/login");
      return;
    }
    router.push("/login");
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    routeToWorkspace("public", website);
  }

  function handleRunDemo() {
    routeToWorkspace("demo", website.trim() || "https://elixlumi.com");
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
                <a href="#features" onClick={() => setFeaturesOpen(false)}>AI &amp; Reports</a>
                <a href="#faq" onClick={() => setFeaturesOpen(false)}>FAQ</a>
                <Link href="/pricing" onClick={() => setFeaturesOpen(false)}>Pricing</Link>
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
              <button type="button" className="gs-btn gs-btn-dark-outline gs-btn-sm gs-nav-secondary-btn" onClick={handleRunDemo}>
                Try instant demo
              </button>
              <Link href="/login" className="gs-btn gs-btn-primary gs-btn-sm">
                Scan for free
              </Link>
            </div>

            {featuresOpen && (
              <div className="gs-nav-dropdown">
                <Link href="/login" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>30-Second Health Check</strong>
                  <span>Plain-English security score from 0 to 100 for websites you own.</span>
                </Link>
                <a href="#protection" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>1-Click Cloud Shield</strong>
                  <span>Ready-made Cloudflare &amp; server rules to block attacks instantly.</span>
                </a>
                <a href="#features" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
                  <strong>Cyber Essentials PDF</strong>
                  <span>Download clear audit packs and signed evidence receipts in one click.</span>
                </a>
                <Link href="/login" className="gs-drop-item" onClick={() => setFeaturesOpen(false)}>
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
                Protect your website, AI chatbots, and automations in 30 seconds—get a clear 0–100 safety score,
                turn on 1-Click Cloud Protection, block prompt hijacks, and export PDF proof for partners.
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
                      onChange={(e) => setWebsite(e.target.value)}
                    />
                  </div>
                  <button type="submit" className="gs-btn gs-btn-primary">
                    Check My Site <ArrowRight size={17} aria-hidden="true" />
                  </button>
                </div>

                <div className="gs-hero-actions">
                  <button
                    type="button"
                    className="gs-btn gs-btn-light-outline gs-btn-sm"
                    onClick={handleRunDemo}
                  >
                    Try Instant Demo
                  </button>
                  <Link href="/signup" className="gs-btn gs-btn-light-outline gs-btn-sm">
                    Open Security Dashboard
                  </Link>
                </div>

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

            {/* Right Panel: Clean Laptop + Phone + Security Pass Showcase */}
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
                  <strong>Before &amp; After Proof:</strong> Track score jumps (58/100 {"->"} 81/100) &amp; RESOLVED checks
                </span>
                <span>Sign in to open your full security workspace</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Scrolling Trusted Partner Logos Strip */}
      <section className="gs-partners-section" aria-label="Your Trusted Partner">
        <div className="gs-container">
          <div className="gs-partners-band">
            <div className="gs-partners-head">
              <span className="gs-partners-rule" aria-hidden="true" />
              <span className="gs-partners-dot" aria-hidden="true" />
              <p className="gs-partners-label">Your Trusted Partner</p>
              <span className="gs-partners-rule" aria-hidden="true" />
            </div>

            <div className="gs-partners-marquee">
              <div className="gs-partners-track">
                {[0, 1].map((dupIdx) => (
                  <div
                    className="gs-partners-group"
                    key={dupIdx}
                    aria-hidden={dupIdx === 1 ? "true" : undefined}
                  >
                    {[0, 1].map((repeatIdx) =>
                      trustedPartners.map((partner, idx) => (
                        <div
                          className="gs-partner-item"
                          key={`${dupIdx}-${repeatIdx}-${idx}-${partner.name}`}
                        >
                          <img
                            className={
                              partner.darkBadge
                                ? "gs-partner-logo gs-partner-logo-emblem"
                                : "gs-partner-logo gs-partner-logo-brand"
                            }
                            src={partner.src}
                            alt={dupIdx === 0 && repeatIdx === 0 ? partner.alt : ""}
                          />
                        </div>
                      )),
                    )}
                  </div>
                ))}
              </div>
            </div>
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
                    <strong>Fix Yourself or Connect Our Team</strong>
                    <span>Follow clear copy-paste fixes with Cyber Essentials PDF proof, or hand the report straight to GrayStrike engineers.</span>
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

      {/* Who Uses GrayStrike + Plain-English FAQ */}
      <section className="gs-bento-section" id="faq" style={{ paddingTop: "12px" }}>
        <div className="gs-container">
          <div className="gs-section-head">
            <span className="gs-kicker-dark">FOR WEBSITES, CHATBOTS &amp; AI BUILDERS</span>
            <h2>Built for modern websites and AI automations</h2>
            <p>
              Whether you run a growing UK company website, a customer support chatbot, or automated workflows, GrayStrike keeps every layer protected.
            </p>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 250px), 1fr))",
              gap: "18px",
              marginBottom: "42px",
            }}
          >
            {useCases.map((uc) => (
              <article
                key={uc.title}
                style={{
                  background: "#ffffff",
                  border: "1px solid #d9e7df",
                  borderRadius: "20px",
                  padding: "24px",
                  display: "grid",
                  gap: "10px",
                  alignContent: "start",
                }}
              >
                <span className="gs-pill gs-pill-green" style={{ width: "fit-content" }}>
                  {uc.badge}
                </span>
                <h3 style={{ margin: 0, fontSize: "20px", color: "#0a2a1d" }}>{uc.title}</h3>
                <p style={{ margin: 0, fontSize: "15px", lineHeight: 1.6, color: "#435a4f" }}>{uc.body}</p>
              </article>
            ))}
          </div>

          <div className="gs-section-head" style={{ marginBottom: "24px" }}>
            <span className="gs-kicker-dark">COMMON QUESTIONS</span>
            <h2>Everything explained simply</h2>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 260px), 1fr))",
              gap: "16px",
            }}
          >
            {landingFaqs.map((item) => (
              <div
                key={item.q}
                style={{
                  background: "#f7fbf8",
                  border: "1px solid #ddeae2",
                  borderRadius: "16px",
                  padding: "20px",
                }}
              >
                <h3 style={{ margin: "0 0 8px", fontSize: "16px", color: "#0a2a1d" }}>{item.q}</h3>
                <p style={{ margin: 0, fontSize: "14px", lineHeight: 1.6, color: "#435a4f" }}>{item.a}</p>
              </div>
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
            <Link href="/login" className="gs-btn gs-btn-primary">
              Sign In &amp; Open Dashboard <ArrowRight size={17} aria-hidden="true" />
            </Link>
            <Link href="/signup" className="gs-btn gs-btn-light-outline">
              Create Workspace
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
                <li><Link href="/login">Website Health Check</Link></li>
                <li><a href="#protection">1-Click Cloud Shield</a></li>
                <li><a href="#features">Cyber Essentials PDF</a></li>
                <li><Link href="/login">Try Instant Demo</Link></li>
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
                <li><Link href="/pricing">Pricing &amp; Plans</Link></li>
                <li><Link href="/privacy">Privacy &amp; Token Safety</Link></li>
                <li><Link href="/terms">Terms &amp; Scope</Link></li>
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
              <Link href="/pricing">Pricing</Link>
              <Link href="/privacy">Privacy Policy</Link>
              <Link href="/terms">Terms of Use</Link>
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

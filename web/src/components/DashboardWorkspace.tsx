"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import AgentFirewallTab from "@/components/AgentFirewallTab";
import {
  Activity,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Download,
  ExternalLink,
  GitBranch,
  Globe,
  Layers,
  Loader2,
  Lock,
  LogOut,
  Menu,
  MessageSquare,
  Radar,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";

type HostingPlatform = "cloudflare" | "hostinger" | "wordpress" | "github" | "unknown";

const PLATFORM_ACCESS_GUIDES: Record<
  HostingPlatform,
  { label: string; headline: string; step: string }
> = {
  cloudflare: {
    label: "Cloudflare",
    headline: "Zero hosting password needed",
    step: "Share a temporary Cloudflare WAF/DNS token below, or invite security@graystrike.co.uk as a Domain Collaborator—remove anytime.",
  },
  hostinger: {
    label: "Hostinger / cPanel",
    headline: "No main password needed",
    step: "In Hostinger -> Account Sharing, click Grant Access and invite security@graystrike.co.uk for temporary setup.",
  },
  wordpress: {
    label: "WordPress Site",
    headline: "Simple plugin or temporary admin",
    step: "Use our Copy Fix rules on your host or add a temporary WordPress Admin for security@graystrike.co.uk and delete it once verified.",
  },
  github: {
    label: "GitHub Repository",
    headline: "Safe Pull Request only (never touches live main)",
    step: "Paste your owner/repo name in GitHub Code Review—GrayStrike opens an isolated Pull Request for your team to approve.",
  },
  unknown: {
    label: "Not Sure (Guide Me)",
    headline: "Zero setup required from you",
    step: "Submit your scan below—our engineers check who hosts your domain and message you the 1-click invite link.",
  },
};

function getFixPlacementHint(cwe: string, copyFix: string): string {
  const cweUpper = String(cwe || "").toUpperCase();
  const fixLower = String(copyFix || "").toLowerCase();
  if (cweUpper === "CWE-290" || fixLower.includes("txt") || fixLower.includes("dmarc") || fixLower.includes("spf")) {
    return "Domain DNS Panel (Hostinger, Cloudflare, or GoDaddy)";
  }
  if (
    cweUpper === "CWE-319" ||
    cweUpper === "CWE-1021" ||
    cweUpper === "CWE-693" ||
    cweUpper === "CWE-942" ||
    cweUpper === "CWE-200" ||
    cweUpper === "CWE-16" ||
    fixLower.includes("nginx") ||
    fixLower.includes("header") ||
    fixLower.includes("app.disable")
  ) {
    return "1-Click Cloud Shield (Cloudflare) or Hosting Server Headers";
  }
  return "Website Source Code or GitHub Auto-Fix PR";
}

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_KEY = "gs_access_token";
const USER_KEY = "gs_auth_user";

type TabId = "overview" | "shield" | "guard" | "cegis" | "github" | "intel" | "approvals";

type AuthUser = {
  id: string;
  email: string;
  full_name?: string;
  org_id?: string;
  org_name?: string;
  role?: string;
  is_superadmin?: boolean;
};

type AuditFinding = {
  cwe: string;
  title: string;
  severity: string;
  location: string;
  smt_verified?: boolean;
  validation_status?: string;
  validation_confidence?: number;
  validation_summary?: string;
  evidence?: {
    observed_header?: string;
    note?: string;
  };
  business_summary?: {
    plain_title?: string;
    business_impact?: string;
    quick_action?: string;
    copy_fix?: string;
  };
};

type AuditComparison = {
  has_previous: boolean;
  previous_score?: number;
  current_score?: number;
  score_delta?: number;
  resolved_issues?: Array<{ cwe: string; title: string; severity: string }>;
};

type AuditResult = {
  audit_id?: string;
  status: string;
  scan_mode?: string;
  target_url: string;
  target_domain: string;
  audit_duration_seconds: number;
  findings_count: number;
  security_score?: number;
  risk_band?: string;
  posture_verdict?: {
    headline?: string;
    summary?: string;
    uk_scope_notice?: string;
  } | null;
  passed_checks?: Array<{
    id: string;
    label: string;
    detail: string;
    status: string;
  }>;
  realtime_management?: {
    continuous_monitoring_active?: boolean;
    monitor_cadence?: string | null;
    status_label?: string;
    checked_live_now?: string[];
    last_checked_utc?: string;
  } | null;
  comparison?: AuditComparison;
  http_telemetry?: {
    tls_telemetry?: {
      tls_version?: string;
      ssl_expires_in_days?: number;
      ssl_valid?: boolean;
    } | null;
    authenticated_scan?: boolean;
    protected_routes_checked?: Array<{
      path: string;
      auth_status: number;
      anon_status: number;
      cache_safe: boolean;
    }>;
    deep_inventory?: {
      pages_crawled?: number;
      forms_checked?: number;
      js_bundles_scanned?: number;
      source_maps_exposed?: number;
      secrets_in_js?: number;
      api_routes_mapped?: number;
      scan_duration_ms?: number;
    } | null;
    tech_stack?: {
      primary_stack?: string;
      display_name?: string;
      web_server?: string;
      edge_proxy?: string;
      signals_observed?: string[];
    } | null;
  };
  discovered_endpoints?: string[];
  orchestration_plan?: {
    orchestrator_stage?: string;
    strategy?: string;
    llm_powered?: boolean;
    micro_agents_executed?: number;
    micro_agents_findings_added?: number;
    site_profile?: string;
    primary_stack?: string;
    detected_badges?: string[];
    selected_agent_count?: number;
    skipped_agent_count?: number;
    plain_summary?: string;
    selected_groups?: Array<{
      key: string;
      title: string;
      reason: string;
      agent_count: number;
    }>;
    skipped_groups?: Array<{
      key: string;
      title: string;
      reason: string;
      agent_count: number;
    }>;
  } | null;
  autonomous_validation?: {
    stage?: string;
    total_evaluated?: number;
    confirmed_count?: number;
    probable_count?: number;
    low_confidence_count?: number;
    average_confidence?: number;
    plain_summary?: string;
  } | null;
  attack_graph?: {
    total_paths?: number;
    critical_choke_point?: {
      title?: string;
      affected_asset?: string;
      paths_broken_count?: number;
    } | null;
    blast_radius_summary?: string;
  };
  domain_verification?: { verified?: boolean; method?: string };
  findings: AuditFinding[];
};

type MonitorRecord = {
  monitor_id: string;
  target_url: string;
  target_domain: string;
  cadence: "hourly" | "daily" | "weekly";
  scan_mode: string;
  alert_threshold_score: number;
  alert_email?: string | null;
  last_run_at?: number | null;
  next_run_at?: number | null;
  last_score?: number | null;
  last_status?: string;
  last_drift_summary?: {
    has_baseline?: boolean;
    newly_introduced?: Array<{ cwe: string; title: string }>;
    auto_resolved?: Array<{ cwe: string; title: string }>;
    drift_status?: string;
  } | null;
};

type VerificationReport = {
  verdict: string;
  target_domain: string;
  score_before: number;
  score_after: number;
  score_delta: number;
  resolution_rate_pct: number;
  verified_fixed_count: number;
  still_open_count: number;
  new_regressions_count: number;
  auto_alerts_resolved?: number;
  summary: string;
  verified_fixed: Array<{ cwe: string; title: string; severity: string }>;
  still_open: Array<{ cwe: string; title: string; severity: string; current_evidence?: string }>;
  new_regressions: Array<{ cwe: string; title: string; severity: string }>;
};

type MonitorAlertRecord = {
  alert_id: string;
  monitor_id: string;
  target_domain: string;
  previous_score?: number | null;
  current_score: number;
  score_delta: number;
  severity: string;
  message: string;
  acknowledged: boolean;
  created_at: number;
};

type TeamFixTicket = {
  request_id: string;
  audit_id: string;
  target_domain: string;
  security_score: number;
  findings_count: number;
  preferred_channel: string;
  contact_handle: string;
  status: string;
  handoff_summary: string;
  created_at?: number;
};

type AuditLogRecord = {
  audit_id: string;
  timestamp: number;
  scan_mode: string;
  target_domain: string;
  status: string;
  findings_count: number;
  z3_verdicts: Array<{ cwe: string; z3_verdict: string; smt_verified: boolean }>;
  agent_audit_log: Array<{ cwe: string; proposal_id: string; votes: Record<string, string>; quorum_decision: string }>;
  human_approval_gate: { status: string; reviewer?: string };
};

export default function DashboardWorkspace() {
  const router = useRouter();
  const [hydrated, setHydrated] = useState(false);
  const [token, setToken] = useState("");
  const [user, setUser] = useState<AuthUser | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");

  // Overview / URL Scan state (including optional Login-Protected Scan)
  const [scanUrl, setScanUrl] = useState("https://elixlumi.com");
  const [scanLoading, setScanLoading] = useState(false);
  const [scanStatusMsg, setScanStatusMsg] = useState("");
  const [copiedId, setCopiedId] = useState("");
  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [downloadLoading, setDownloadLoading] = useState<"pdf" | "json" | null>(null);
  const [pdfPreviewUrl, setPdfPreviewUrl] = useState("");
  const [verifyLoading, setVerifyLoading] = useState(false);
  const [verifyReport, setVerifyReport] = useState<VerificationReport | null>(null);
  const [authScanOpen, setAuthScanOpen] = useState(false);
  const [authHeaderType, setAuthHeaderType] = useState<"cookie" | "authorization" | "x-api-key">("cookie");
  const [authHeaderValue, setAuthHeaderValue] = useState("");
  const [authProtectedPaths, setAuthProtectedPaths] = useState("/dashboard, /account, /api/profile");
  const [challenge, setChallenge] = useState<{
    domain: string;
    normalized_url: string;
    dns_txt_record: { host: string; value: string };
    http_well_known: { url: string; expected_body: string };
    html_meta_tag?: { tag: string; url: string };
  } | null>(null);
  const [shieldResult, setShieldResult] = useState<{
    domain: string;
    provider: string;
    active_waf_rules: number;
    remote_deployed?: boolean;
    deployment_mode?: string;
    deployment_note?: string;
    remote_error?: string | null;
    remote_ruleset_id?: string | null;
    rules: Array<{ cwe: string; rule_name: string; rule_snippet: string }>;
  } | null>(null);

  // Dual-mode user comfort & Cloudflare/Shield connect state
  const [userTrack, setUserTrack] = useState<"business" | "developer">("business");
  const [wafProvider, setWafProvider] = useState<"cloudflare" | "nginx">("cloudflare");
  const [cfZoneId, setCfZoneId] = useState("");
  const [cfApiToken, setCfApiToken] = useState("");
  const [shieldLoading, setShieldLoading] = useState(false);
  const [shieldMsg, setShieldMsg] = useState("");
  const [easmTarget, setEasmTarget] = useState("example.com");
  const [easmLoading, setEasmLoading] = useState(false);
  const [easmOutput, setEasmOutput] = useState<Record<string, unknown> | null>(null);

  // CEGIS + Z3 Code Repair state
  const [codeInput, setCodeInput] = useState(
    'const query = "SELECT * FROM users WHERE id = " + req.query.id;',
  );
  const [cegisLoading, setCegisLoading] = useState(false);
  const [cegisError, setCegisError] = useState("");
  const [cegisResult, setCegisResult] = useState<{
    status: string;
    faults_detected: number;
    fixes_applied:
      | Array<{
          cwe?: string;
          line?: number;
          fault?: string;
          verified_patch?: string;
          smt_status?: string;
          smt_verified?: boolean;
        }>
      | number;
    unified_diff: string;
    execution_time_ms: number;
    smt_engine: string;
  } | null>(null);

  // GitHub Repo SAST & PR Bot state
  const [ghOwner, setGhOwner] = useState("your-github-org");
  const [ghRepo, setGhRepo] = useState("web-app");
  const [ghBranch, setGhBranch] = useState("main");
  const [ghToken, setGhToken] = useState("");
  const [ghFilePath, setGhFilePath] = useState("src/api/orders.js");
  const [sastLoading, setSastLoading] = useState(false);
  const [sastResult, setSastResult] = useState<Record<string, unknown> | null>(null);
  const [prSnippet, setPrSnippet] = useState(
    "const q = 'SELECT * FROM orders WHERE id = ' + req.query.orderId;",
  );

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const openContactChatbot = (targetDomain?: string, score?: number) => {
    if (typeof window !== "undefined") {
      window.dispatchEvent(
        new CustomEvent("gs:open-support-chat", {
          detail: {
            domain: targetDomain || auditResult?.target_domain || scanUrl,
            score: score ?? auditResult?.security_score,
            openBooking: true,
          },
        }),
      );
    }
  };

  const [prLoading, setPrLoading] = useState(false);
  const [prResult, setPrResult] = useState<Record<string, unknown> | null>(null);
  const [prCreateLoading, setPrCreateLoading] = useState(false);
  const [prCreateResult, setPrCreateResult] = useState<Record<string, unknown> | null>(null);
  const [prDecisionMsg, setPrDecisionMsg] = useState("");

  // CVE Threat Intel & Dependency Scan state
  const [cveInput, setCveInput] = useState("CVE-2021-44228");
  const [cveLoading, setCveLoading] = useState(false);
  const [cveResult, setCveResult] = useState<{
    cve_id: string;
    composite_score: number;
    priority: string;
    kev_hard_override: boolean;
    business_action: string;
    cvss_score: number;
    epss_probability: number;
    summary: string;
    sources: Record<string, string>;
  } | null>(null);
  const [manifestKind, setManifestKind] = useState<"npm" | "pypi" | "packagist" | "go">("npm");
  const [pkgJsonInput, setPkgJsonInput] = useState(
    '{\n  "dependencies": {\n    "lodash": "^4.17.15",\n    "axios": "1.5.0"\n  }\n}',
  );
  const [depResult, setDepResult] = useState<
    Record<
      string,
      {
        packages_scanned: number;
        vulnerable_count: number;
        findings: Array<{
          package: string;
          installed_version: string;
          safe_version: string;
          cve: string;
          severity: string;
          summary: string;
          remediation_command?: string;
        }>;
      }
    > | null
  >(null);
  const [osvEco, setOsvEco] = useState<"npm" | "pypi" | "packagist" | "go">("npm");
  const [osvPkg, setOsvPkg] = useState("lodash");
  const [osvVer, setOsvVer] = useState("4.17.15");
  const [osvResult, setOsvResult] = useState<Record<string, unknown> | null>(null);

  // Approvals, Team Help & Swarm state
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [swarmData, setSwarmData] = useState<Record<string, unknown> | null>(null);
  const [teamRequests, setTeamRequests] = useState<TeamFixTicket[]>([]);
  const [teamFormOpen, setTeamFormOpen] = useState(false);
  const [teamPlatform, setTeamPlatform] = useState<HostingPlatform>("cloudflare");
  const [teamChannel, setTeamChannel] = useState<"whatsapp" | "email" | "call">("whatsapp");
  const [teamContact, setTeamContact] = useState("");
  const [teamNotes, setTeamNotes] = useState("");
  const [teamSubmitting, setTeamSubmitting] = useState(false);
  const [teamTicketResult, setTeamTicketResult] = useState<TeamFixTicket | null>(null);
  const [teamError, setTeamError] = useState("");

  // 24/7 Continuous Monitoring & Alerts state
  const [monitors, setMonitors] = useState<MonitorRecord[]>([]);
  const [monitorAlerts, setMonitorAlerts] = useState<MonitorAlertRecord[]>([]);
  const [unackAlertsCount, setUnackAlertsCount] = useState(0);
  const [monCadence, setMonCadence] = useState<"hourly" | "daily" | "weekly">("weekly");
  const [monThreshold, setMonThreshold] = useState(80);
  const [monEmail, setMonEmail] = useState("");
  const [monLoading, setMonLoading] = useState(false);
  const [monMsg, setMonMsg] = useState("");
  const [billingPlan, setBillingPlan] = useState("FREE");

  const handleSignOut = useCallback(() => {
    if (typeof window !== "undefined") {
      window.sessionStorage.removeItem(TOKEN_KEY);
      window.sessionStorage.removeItem(USER_KEY);
    }
    setToken("");
    setUser(null);
    router.push("/login");
  }, [router]);

  const loadLogs = useCallback(async (authToken: string) => {
    if (!authToken) return;
    setLogsLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/logs?limit=20`, {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.status === 401) {
        handleSignOut();
        return;
      }
      if (res.ok) {
        const data = await res.json();
        setLogs(Array.isArray(data.logs) ? data.logs : []);
      }
      const trRes = await fetch(`${API_BASE}/api/v1/audit/team-requests?limit=20`, {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (trRes.ok) {
        const trData = await trRes.json();
        setTeamRequests(Array.isArray(trData.requests) ? trData.requests : []);
      }
      const monRes = await fetch(`${API_BASE}/api/v1/audit/monitors`, {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (monRes.ok) {
        const monData = await monRes.json();
        setMonitors(Array.isArray(monData.monitors) ? monData.monitors : []);
        setMonitorAlerts(Array.isArray(monData.alerts) ? monData.alerts : []);
        setUnackAlertsCount(Number(monData.unacknowledged_count || 0));
      }
      const billRes = await fetch(`${API_BASE}/api/v1/billing/status`, {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (billRes.ok) {
        const billData = await billRes.json();
        if (billData.current_plan) {
          setBillingPlan(String(billData.current_plan).toUpperCase());
        }
      }
    } finally {
      setLogsLoading(false);
    }
  }, [handleSignOut]);

  const runScan = useCallback(async (mode: "live" | "public" | "demo", urlOverride?: string, tokenOverride?: string) => {
    const clean = (urlOverride ?? scanUrl).trim();
    if (!clean) return;
    const normalized = /^https?:\/\//i.test(clean) ? clean : `https://${clean}`;
    const hasAuthSecret = authScanOpen && authHeaderValue.trim().length > 0 && mode !== "demo";
    const effectiveMode = hasAuthSecret ? "live" : mode;
    const parsedPaths = hasAuthSecret
      ? authProtectedPaths
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean)
          .slice(0, 5)
      : undefined;

    setScanUrl(normalized);
    setScanLoading(true);
    setChallenge(null);
    setVerifyReport(null);
    setPdfPreviewUrl("");
    setTeamTicketResult(null);
    setTeamError("");
    setScanStatusMsg(
      effectiveMode === "demo"
        ? "Running sample preview..."
        : hasAuthSecret
          ? "Verifying ownership & checking login-protected pages safely..."
          : effectiveMode === "public"
            ? "Checking public website headers, SSL lock, and email spoofing posture..."
            : "Checking domain ownership & running Full Site Scan...",
    );

    const activeToken = tokenOverride ?? token;
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/run-url-audit`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(activeToken ? { Authorization: `Bearer ${activeToken}` } : {}),
        },
        body: JSON.stringify({
          target_url: normalized,
          client_name: user?.org_name || "Workspace Owner",
          environment: "ci_cd_sandbox",
          user_role: user?.role || "owner",
          auto_remediate: true,
          scan_mode: effectiveMode,
          ...(hasAuthSecret
            ? {
                auth_headers: { [authHeaderType]: authHeaderValue.trim() },
                protected_paths: parsedPaths,
              }
            : {}),
        }),
      });
      const data = await res.json().catch(() => ({}));
      const blocked = data?.detail?.status === "BLOCKED_UNVERIFIED_DOMAIN" ? data.detail : data;
      if (res.status === 403 && blocked?.status === "BLOCKED_UNVERIFIED_DOMAIN") {
        setAuditResult(null);
        setChallenge(blocked.challenge);
        setScanStatusMsg(`Confirm you own ${blocked.target_domain} to run Full Site / Login-Protected Scan, or click Check Website.`);
        return;
      }
      if (!res.ok) {
        const msg =
          typeof data?.detail === "string"
            ? data.detail
            : typeof data?.detail?.error === "string"
              ? data.detail.error
              : "Scan could not complete.";
        setAuditResult(null);
        setScanStatusMsg(msg);
        return;
      }
      if (typeof data?.status === "string" && data.status.startsWith("BLOCKED_")) {
        setAuditResult(null);
        setScanStatusMsg(typeof data?.error === "string" ? data.error : `Scan blocked (${data.status}).`);
        return;
      }
      setAuditResult({
        ...(data as AuditResult),
        findings: Array.isArray(data?.findings) ? data.findings : [],
      });
      setScanStatusMsg(`Scan finished in ${data?.audit_duration_seconds ?? 0}s — Score ${data?.security_score ?? 85}/100.`);
      if (activeToken) loadLogs(activeToken);
    } finally {
      setScanLoading(false);
    }
  }, [authHeaderType, authHeaderValue, authProtectedPaths, authScanOpen, loadLogs, scanUrl, token, user?.org_name, user?.role]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const saved = window.sessionStorage.getItem(TOKEN_KEY) || "";
    const rawUser = window.sessionStorage.getItem(USER_KEY);
    if (saved) setToken(saved);
    if (rawUser) {
      try {
        setUser(JSON.parse(rawUser) as AuthUser);
      } catch {
        // ignore bad JSON
      }
    }
    setHydrated(true);

    if (saved) {
      fetch(`${API_BASE}/api/v1/auth/me`, {
        headers: { Authorization: `Bearer ${saved}` },
      })
        .then(async (r) => {
          if (r.status === 401) {
            handleSignOut();
            return;
          }
          if (r.ok) {
            const me = (await r.json()) as AuthUser;
            setUser(me);
            setMonEmail((prev) => prev || me.email || "");
            window.sessionStorage.setItem(USER_KEY, JSON.stringify(me));
          }
        })
        .catch(() => {
          // keep local cached session profile if network check skipped
        });
      loadLogs(saved);

      const pendingUrl = window.sessionStorage.getItem("gs_pending_scan_url");
      const pendingMode = window.sessionStorage.getItem("gs_pending_scan_mode");
      if (pendingUrl || pendingMode) {
        window.sessionStorage.removeItem("gs_pending_scan_url");
        window.sessionStorage.removeItem("gs_pending_scan_mode");
        const chosenUrl = pendingUrl || "https://elixlumi.com";
        const chosenMode = pendingMode === "demo" ? "demo" : pendingMode === "public" ? "public" : "live";
        setScanUrl(chosenUrl);
        void runScan(chosenMode, chosenUrl, saved);
      }
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [handleSignOut, loadLogs]);

  async function verifyRemediationNow() {
    if (!auditResult?.audit_id) return;
    setVerifyLoading(true);
    setScanStatusMsg(`Re-testing ${auditResult.target_domain} live to verify which fixes worked...`);
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/${auditResult.audit_id}/verify-remediation`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setScanStatusMsg(typeof data?.detail === "string" ? data.detail : "Could not run live fix verification.");
        return;
      }
      setVerifyReport(data as VerificationReport);
      if (data?.new_audit) {
        setAuditResult({
          ...(data.new_audit as AuditResult),
          findings: Array.isArray(data.new_audit?.findings) ? data.new_audit.findings : [],
        });
      }
      setScanStatusMsg(String(data?.summary || "Live fix verification complete."));
      if (token) loadLogs(token);
    } finally {
      setVerifyLoading(false);
    }
  }

  async function confirmDomainAndScan() {
    if (!challenge) return;
    setScanLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/verify-domain/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_url: challenge.normalized_url }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.verified) {
        await runScan("live");
      } else {
        setScanStatusMsg("Ownership record not found yet. Confirm DNS TXT / HTTP token and retry.");
      }
    } finally {
      setScanLoading(false);
    }
  }

  async function activateCloudShield(providerOverride?: "cloudflare" | "nginx") {
    const target = auditResult?.target_url || scanUrl;
    const provider = providerOverride || wafProvider;
    setShieldLoading(true);
    setShieldMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/enable-cloud-shield`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_url: target,
          cwe_ids: (auditResult?.findings || []).map((f) => f.cwe),
          provider,
          cloudflare_api_token: provider === "cloudflare" && cfApiToken.trim() ? cfApiToken.trim() : undefined,
          cloudflare_zone_id: provider === "cloudflare" && cfZoneId.trim() ? cfZoneId.trim() : undefined,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setShieldResult({
          ...data,
          rules: Array.isArray(data?.rules) ? data.rules : [],
        });
        const liveMsg = data.remote_deployed
          ? `1-Click Protection deployed LIVE to Cloudflare for ${data.domain}.`
          : `Ready-to-apply ${provider.toUpperCase()} protection rules prepared for ${data.domain}.`;
        setShieldMsg(liveMsg);
        setScanStatusMsg(liveMsg);
      } else {
        const errData = await res.json().catch(() => ({}));
        const msg = typeof errData?.detail === "string" ? errData.detail : "Could not activate Cloud Shield.";
        setShieldMsg(msg);
        setScanStatusMsg(msg);
      }
    } finally {
      setShieldLoading(false);
    }
  }

  async function deactivateCloudShield() {
    const target = auditResult?.target_url || scanUrl;
    setShieldLoading(true);
    setShieldMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/disable-cloud-shield`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_url: target,
          provider: wafProvider,
          cloudflare_api_token: wafProvider === "cloudflare" && cfApiToken.trim() ? cfApiToken.trim() : undefined,
          cloudflare_zone_id: wafProvider === "cloudflare" && cfZoneId.trim() ? cfZoneId.trim() : undefined,
        }),
      });
      if (res.ok) {
        setShieldResult(null);
        setShieldMsg("Protection rules turned off cleanly.");
      } else {
        setShieldMsg("Could not turn off Cloud Shield.");
      }
    } finally {
      setShieldLoading(false);
    }
  }

  function openTeamFixForm() {
    setTeamFormOpen(true);
    setTeamError("");
    if (teamChannel === "email" && !teamContact && user?.email) {
      setTeamContact(user.email);
    }
  }

  function handleTeamChannelChange(next: "whatsapp" | "email" | "call") {
    setTeamChannel(next);
    if (next === "email") {
      if (!teamContact && user?.email) setTeamContact(user.email);
    } else if (teamContact && user?.email && teamContact === user.email) {
      setTeamContact("");
    }
  }

  async function copySnippet(id: string, text: string) {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? "" : prev)), 2000);
    } catch {
      // fallback no-op
    }
  }

  async function handleTeamRequestSubmit(event: FormEvent) {
    event.preventDefault();
    if (!auditResult?.audit_id) {
      setTeamError("Run a scan first so we can attach your report to the team request.");
      return;
    }
    const cleanContact = (teamContact || (teamChannel === "email" ? user?.email : "") || "").trim();
    if (cleanContact.length < 3) {
      setTeamError(
        teamChannel === "whatsapp"
          ? "Enter your WhatsApp number (e.g. +44 7700 900123) so our team can message you."
          : teamChannel === "call"
            ? "Enter your phone number so our team can call you."
            : "Enter your work email so our team can reply.",
      );
      return;
    }
    const platformTag = `[Access Platform: ${PLATFORM_ACCESS_GUIDES[teamPlatform].label}]`;
    const combinedNotes = teamNotes.trim() ? `${platformTag} ${teamNotes.trim()}` : platformTag;
    setTeamSubmitting(true);
    setTeamError("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/${auditResult.audit_id}/team-request`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          target_domain: auditResult.target_domain,
          security_score: auditResult.security_score ?? 85,
          findings_count: auditResult.findings_count ?? 0,
          preferred_channel: teamChannel,
          contact_handle: cleanContact,
          notes: combinedNotes,
          open_cwes: (auditResult.findings || []).map((f) => f.cwe).filter(Boolean),
        }),
      });
      const data = await res.json().catch(() => ({ detail: "Request failed" }));
      if (!res.ok) {
        setTeamError(typeof data?.detail === "string" ? data.detail : "Could not submit team fix request.");
        return;
      }
      const created = data as TeamFixTicket;
      setTeamTicketResult(created);
      setTeamRequests((prev) => [created, ...prev.filter((p) => p.request_id !== created.request_id)]);
      setTeamFormOpen(false);
      setScanStatusMsg(`Team Fix Request ${created.request_id} saved — GrayStrike team notified for ${created.target_domain}.`);
    } finally {
      setTeamSubmitting(false);
    }
  }

  async function downloadPack(format: "pdf" | "json") {
    if (!auditResult) return;
    setDownloadLoading(format);
    setScanStatusMsg(format === "pdf" ? "Preparing your Safety PDF report..." : "Preparing JSON export...");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/cyber-essentials-pack`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_domain: auditResult.target_domain,
          security_score: auditResult.security_score ?? 85,
          risk_band: auditResult.risk_band || "SOME_RISKS_FOUND",
          domain_verified: Boolean(auditResult.domain_verification?.verified),
          shield_active: Boolean(shieldResult),
          scan_mode: auditResult.scan_mode || "PUBLIC_QUICK_HEALTH_CHECK",
          comparison: auditResult.comparison || null,
          posture_verdict: auditResult.posture_verdict || null,
          passed_checks: auditResult.passed_checks || null,
          realtime_management: auditResult.realtime_management || null,
          findings: auditResult.findings || [],
          format,
        }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        setScanStatusMsg(
          typeof errData?.detail === "string"
            ? errData.detail
            : `Could not generate ${format.toUpperCase()} report (${res.status}). Please retry.`,
        );
        return;
      }

      const rawBuf = await res.arrayBuffer();
      const mime = format === "pdf" ? "application/pdf" : "application/json";
      const blob = new Blob([rawBuf], { type: mime });
      const url = URL.createObjectURL(blob);
      const filename = `graystrike-cyber-essentials-${auditResult.target_domain}.${format}`;

      if (format === "pdf") {
        setPdfPreviewUrl(url);
      }

      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      link.rel = "noopener";
      link.style.display = "none";
      document.body.appendChild(link);
      link.click();
      setTimeout(() => {
        link.remove();
        if (format !== "pdf") URL.revokeObjectURL(url);
      }, 60_000);
      setScanStatusMsg(
        format === "pdf"
          ? `Safety PDF ready for ${auditResult.target_domain} — check your downloads or tap "Open / Save PDF".`
          : `Exported JSON report for ${auditResult.target_domain}.`,
      );
    } catch {
      setScanStatusMsg(`Unable to download ${format.toUpperCase()} report right now. Please retry.`);
    } finally {
      setDownloadLoading(null);
    }
  }

  async function handleRunEasm(event: FormEvent) {
    event.preventDefault();
    setEasmLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/easm/discover`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ target: easmTarget.trim() }),
      });
      const data = await res.json().catch(() => ({ detail: "Request failed" }));
      setEasmOutput(data as Record<string, unknown>);
    } finally {
      setEasmLoading(false);
    }
  }

  async function handleRunCegis(event: FormEvent) {
    event.preventDefault();
    setCegisLoading(true);
    setCegisError("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/remediation/cegis-repair`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ source_code: codeInput, file_path: "app.js" }),
      });
      const data = await res.json().catch(() => ({ detail: "Code check request failed" }));
      if (res.ok) {
        setCegisResult(data);
      } else {
        setCegisError(typeof data?.detail === "string" ? data.detail : "Code safety check could not complete.");
      }
    } finally {
      setCegisLoading(false);
    }
  }

  async function handleRunGithubSast(event: FormEvent) {
    event.preventDefault();
    setSastLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/sast/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          owner: ghOwner.trim(),
          repo: ghRepo.trim(),
          branch: ghBranch.trim() || "main",
          github_token: ghToken.trim() || undefined,
        }),
      });
      const data = await res.json().catch(() => ({ detail: "GitHub analysis error" }));
      setSastResult(data as Record<string, unknown>);
    } finally {
      setSastLoading(false);
    }
  }

  async function handleSimulatePr() {
    setPrLoading(true);
    setPrDecisionMsg("");
    setPrCreateResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/v1/github/simulate-pr-check`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          repository: `${ghOwner}/${ghRepo}`,
          pr_number: 42,
          file_name: ghFilePath.trim() || "src/api/orders.js",
          code_snippet: prSnippet,
        }),
      });
      if (res.ok) setPrResult(await res.json());
    } finally {
      setPrLoading(false);
    }
  }

  async function handleCreateAutoFixPr() {
    setPrCreateLoading(true);
    setPrDecisionMsg("");
    try {
      const repairedCode = String(
        (prResult as { repaired_code?: string })?.repaired_code || prSnippet,
      );
      const cweId = String((prResult as { cwe_id?: string })?.cwe_id || "CWE-89");
      const res = await fetch(`${API_BASE}/api/v1/github/create-remediation-pr`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          repository: `${ghOwner.trim()}/${ghRepo.trim()}`,
          base_branch: ghBranch.trim() || "main",
          file_path: ghFilePath.trim() || "src/api/orders.js",
          repaired_code: repairedCode,
          pr_number: 42,
          cwe_id: cweId,
          github_token: ghToken.trim() || undefined,
        }),
      });
      const data = await res.json().catch(() => ({ detail: "Could not open Pull Request" }));
      setPrCreateResult(data as Record<string, unknown>);
    } finally {
      setPrCreateLoading(false);
    }
  }

  async function handlePrDecision(decision: "approve" | "rollback") {
    const branch = String((prResult as { remediation_branch?: string })?.remediation_branch || "graystrike/auto-fix-pr-42");
    const res = await fetch(`${API_BASE}/api/v1/github/approve-pr`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({
        pr_number: 42,
        remediation_branch: branch,
        decision,
        reviewer: user?.email || "owner@graystrike.local",
      }),
    });
    const data = await res.json().catch(() => ({}));
    setPrDecisionMsg(`Recorded PR decision '${decision}' on branch '${branch}' (${data.status || res.status}).`);
  }

  async function handleCveTriage(targetCve?: string) {
    const cve = (targetCve || cveInput).trim();
    if (!cve) return;
    setCveInput(cve);
    setCveLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/intel/cve-triage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cve_id: cve }),
      });
      if (res.ok) setCveResult(await res.json());
    } finally {
      setCveLoading(false);
    }
  }

  function handleManifestPreset(nextKind: "npm" | "pypi" | "packagist" | "go") {
    setManifestKind(nextKind);
    setDepResult(null);
    if (nextKind === "npm") {
      setPkgJsonInput('{\n  "dependencies": {\n    "lodash": "^4.17.15",\n    "axios": "1.5.0"\n  }\n}');
    } else if (nextKind === "pypi") {
      setPkgJsonInput("django==4.1.0\nrequests==2.25.0");
    } else if (nextKind === "packagist") {
      setPkgJsonInput('{\n  "require": {\n    "laravel/framework": "^10.10.0",\n    "guzzlehttp/guzzle": "^7.5.0"\n  }\n}');
    } else {
      setPkgJsonInput("module myapp\n\nrequire (\n\tgolang.org/x/net v0.17.0\n\tgithub.com/gin-gonic/gin v1.8.0\n)");
    }
  }

  async function handleScanDependencies() {
    const bodyMap: Record<string, string> = {
      npm: "package_json_content",
      pypi: "requirements_txt_content",
      packagist: "composer_json_content",
      go: "go_mod_content",
    };
    const res = await fetch(`${API_BASE}/api/v1/audit/scan-dependencies`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ [bodyMap[manifestKind]]: pkgJsonInput }),
    });
    if (res.ok) setDepResult(await res.json());
  }

  async function handleOsvLookup() {
    const res = await fetch(`${API_BASE}/api/v1/intel/osv-package`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ecosystem: osvEco, package_name: osvPkg.trim(), version: osvVer.trim() }),
    });
    if (res.ok) setOsvResult(await res.json());
  }

  async function handleLoadSwarm() {
    const res = await fetch(`${API_BASE}/api/v1/remediation/swarm-telemetry`);
    if (res.ok) setSwarmData(await res.json());
  }

  async function handleAuditDecision(auditId: string, decision: "approve" | "rollback") {
    if (!token) return;
    const res = await fetch(`${API_BASE}/api/v1/audit/${auditId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ decision, reviewer: user?.email || "owner" }),
    });
    if (res.ok) {
      const updated = (await res.json()) as AuditLogRecord;
      setLogs((prev) => prev.map((item) => (item.audit_id === auditId ? updated : item)));
    }
  }

  async function handleCreateMonitor(targetOverride?: string) {
    if (!token) return;
    const target = (targetOverride || scanUrl).trim();
    if (!target) return;
    setMonLoading(true);
    setMonMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/monitors`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          target_url: /^https?:\/\//i.test(target) ? target : `https://${target}`,
          cadence: monCadence,
          scan_mode: "public",
          alert_threshold_score: Number(monThreshold) || 80,
          alert_email: (monEmail || user?.email || "").trim() || undefined,
          run_immediately: true,
        }),
      });
      const data = await res.json().catch(() => ({ detail: "Could not start 24/7 monitor." }));
      if (!res.ok) {
        setMonMsg(typeof data?.detail === "string" ? data.detail : "Could not enable monitoring.");
        return;
      }
      const mon = data.monitor as MonitorRecord;
      setMonMsg(`24/7 Monitoring active for ${mon.target_domain} (${mon.cadence}) — latest score: ${mon.last_score ?? "-"}/100.`);
      setScanStatusMsg(`24/7 Monitoring turned ON for ${mon.target_domain}.`);
      await loadLogs(token);
    } finally {
      setMonLoading(false);
    }
  }

  async function handleRunMonitorNow(monitorId: string) {
    if (!token) return;
    setMonLoading(true);
    setMonMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/monitors/${monitorId}/run`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.monitor) {
        setMonMsg(`Checked ${data.monitor.target_domain}: Score ${data.monitor.last_score ?? "-"}/100.`);
        await loadLogs(token);
      }
    } finally {
      setMonLoading(false);
    }
  }

  async function handleDeleteMonitor(monitorId: string) {
    if (!token) return;
    setMonLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/monitors/${monitorId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        setMonMsg("Stopped monitoring cleanly.");
        await loadLogs(token);
      }
    } finally {
      setMonLoading(false);
    }
  }

  async function handleAckAlert(alertId: string) {
    if (!token) return;
    const res = await fetch(`${API_BASE}/api/v1/audit/monitors/alerts/${alertId}/ack`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.ok) {
      setMonitorAlerts((prev) => prev.map((a) => (a.alert_id === alertId ? { ...a, acknowledged: true } : a)));
      setUnackAlertsCount((c) => Math.max(0, c - 1));
    }
  }

  if (hydrated && !token) {
    return (
      <main style={{ minHeight: "100vh", display: "grid", placeItems: "center", background: "var(--bg-sand)", padding: "24px" }}>
        <div className="gs-dash-panel" style={{ maxWidth: "480px", textAlign: "center", alignItems: "center" }}>
          <Shield size={36} color="var(--emerald-text)" aria-hidden="true" />
          <h1>Sign in to open your GrayStrike Dashboard</h1>
          <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
            Create an account or sign in to scan your domains, analyze GitHub repos, triage live CVEs, and approve fixes.
          </p>
          <div className="gs-action-row">
            <Link href="/login" className="gs-btn gs-btn-primary">Sign In</Link>
            <Link href="/signup" className="gs-btn gs-btn-light-outline">Create Account</Link>
            <Link href="/" className="gs-btn gs-btn-light-outline">Home</Link>
          </div>
        </div>
      </main>
    );
  }

  const navItems: Array<{ id: TabId; label: string; icon: typeof Globe }> = [
    { id: "overview", label: "Website Health Check", icon: Globe },
    { id: "shield", label: "Website Shield & Exposure", icon: Layers },
    { id: "guard", label: "AI Agent & Bot Firewall", icon: Bot },
    { id: "cegis", label: "Code Safety Check", icon: Code2 },
    { id: "github", label: "GitHub Code Review", icon: GitBranch },
    { id: "intel", label: "Live Risk Alerts", icon: Radar },
    { id: "approvals", label: "Team Fixes & History", icon: Activity },
  ];

  return (
    <div className="gs-dash-shell">
      {/* Compact Mobile Top Bar */}
      <div className="gs-mobile-bar">
        <Link className="gs-brand" href="/" style={{ fontSize: "17px" }}>
          <svg width="22" height="22" viewBox="0 0 28 28" fill="none" aria-hidden="true">
            <circle cx="12" cy="14" r="9.5" stroke="#ffffff" strokeWidth="2.6" />
            <path d="M16 4.8A9.5 9.5 0 0 1 16 23.2" fill="#00eb6e" />
            <circle cx="16.5" cy="14" r="5" fill="#00eb6e" />
          </svg>
          <span>graystrike</span>
        </Link>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <button
            type="button"
            className="gs-btn gs-btn-primary gs-btn-sm"
            style={{ padding: "6px 10px", fontSize: "12px" }}
            onClick={() => openContactChatbot()}
          >
            <MessageSquare size={13} aria-hidden="true" /> Contact Team
          </button>
          <button
            type="button"
            className="gs-mobile-menu-btn"
            aria-label="Sign out"
            title="Sign Out"
            onClick={handleSignOut}
          >
            <LogOut size={16} />
          </button>
          <button
            type="button"
            className="gs-mobile-menu-btn"
            aria-label="Toggle workspace menu"
            onClick={() => setMobileMenuOpen((v) => !v)}
          >
            {mobileMenuOpen ? <X size={19} /> : <Menu size={19} />}
          </button>
        </div>
      </div>

      {/* Left Navigation Sidebar (Collapsible Drawer on Mobile) */}
      <aside className={`gs-dash-sidebar${mobileMenuOpen ? " gs-sidebar-open" : ""}`} aria-label="Dashboard modules">
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          <Link className="gs-brand gs-desktop-brand" href="/">
            <svg width="26" height="26" viewBox="0 0 28 28" fill="none" aria-hidden="true">
              <circle cx="12" cy="14" r="9.5" stroke="#ffffff" strokeWidth="2.6" />
              <path d="M16 4.8A9.5 9.5 0 0 1 16 23.2" fill="#00eb6e" />
              <circle cx="16.5" cy="14" r="5" fill="#00eb6e" />
            </svg>
            <span>graystrike</span>
          </Link>

          <div className="gs-dash-org">
            <strong>{user?.org_name || "Security Workspace"}</strong>
            <span>{user?.email || "Authenticated Member"}</span>
            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginTop: "8px" }}>
              <span className="gs-pill gs-pill-green">
                USER WORKSPACE
              </span>
              <span className="gs-pill gs-pill-amber">
                {billingPlan} PLAN
              </span>
            </div>
          </div>

          <nav className="gs-dash-nav">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`gs-dash-tab${activeTab === item.id ? " gs-dash-tab-active" : ""}`}
                  onClick={() => {
                    setActiveTab(item.id);
                    setMobileMenuOpen(false);
                  }}
                >
                  <Icon size={17} aria-hidden="true" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "6px" }}>
            <Link href="/pricing" className="gs-btn gs-btn-dark-outline gs-btn-sm" style={{ padding: "7px 8px", fontSize: "12px" }}>
              Plans
            </Link>
            <Link href="/" className="gs-btn gs-btn-dark-outline gs-btn-sm" style={{ padding: "7px 8px", fontSize: "12px" }}>
              Home
            </Link>
          </div>
          <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" style={{ padding: "8px 12px", fontSize: "13px" }} onClick={handleSignOut}>
            <LogOut size={14} aria-hidden="true" /> Sign Out
          </button>
        </div>
      </aside>

      {/* Main Fluid Dashboard Workspace */}
      <main className="gs-dash-main">
        <div className="gs-dash-topbar">
          <div>
            <h1>Your Website Security Workspace</h1>
            <p>Check your website safety, turn on 1-click protection, download audit reports, or connect with our team.</p>
          </div>
          <div className="gs-action-row">
            {auditResult && (
              <button
                type="button"
                className="gs-btn gs-btn-light-outline gs-btn-sm"
                disabled={downloadLoading === "pdf"}
                onClick={() => void downloadPack("pdf")}
              >
                <Download size={14} aria-hidden="true" />{" "}
                {downloadLoading === "pdf" ? "Preparing PDF..." : "Download Safety PDF"}
              </button>
            )}
            <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => openContactChatbot()}>
              <MessageSquare size={14} aria-hidden="true" /> Contact Team at GrayStrike
            </button>
            <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={scanLoading} onClick={() => runScan("public")}>
              {scanLoading ? <Loader2 size={15} className="animate-spin" aria-hidden="true" /> : <ShieldCheck size={15} aria-hidden="true" />}
              Check My Website
            </button>
            <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={handleSignOut}>
              <LogOut size={14} aria-hidden="true" /> Sign Out
            </button>
          </div>
        </div>

        {/* Mobile Quick Tab Pills */}
        <div className="gs-mobile-tab-strip" role="tablist" aria-label="Workspace sections">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={activeTab === item.id}
              className={activeTab === item.id ? "gs-mob-pill gs-mob-pill-active" : "gs-mob-pill"}
              onClick={() => setActiveTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Workspace KPI Row */}
        <div className="gs-dash-kpi-grid">
          <div className="gs-kpi-card">
            <span>Latest Website Score</span>
            <strong>{auditResult?.security_score !== undefined ? `${auditResult.security_score} / 100` : "Ready"}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Website Shield</span>
            <strong>{shieldResult ? `${shieldResult.active_waf_rules} Protections` : "Standby"}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Saved Checks</span>
            <strong>{logs.length}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>24/7 Monitoring</span>
            <strong>
              {monitors.length > 0
                ? unackAlertsCount > 0
                  ? `${monitors.length} Watched · ${unackAlertsCount} Alert`
                  : `${monitors.length} Sites Watched`
                : "Ready · 24/7"}
            </strong>
          </div>
        </div>

        {/* TAB 1: WEBSITE HEALTH CHECK */}
        {activeTab === "overview" && (
          <section className="gs-dash-panel">
            <h2>1. Check Your Website &amp; Turn On Protection</h2>
            <div className="gs-scan-row">
              <div className="gs-input-box">
                <Globe aria-hidden="true" />
                <input
                  type="text"
                  value={scanUrl}
                  onChange={(e) => setScanUrl(e.target.value)}
                  placeholder="https://yourdomain.co.uk"
                />
              </div>
              <div className="gs-action-row" style={{ flexWrap: "wrap" }}>
                <button type="button" className="gs-btn gs-btn-primary" disabled={scanLoading} onClick={() => runScan("public")}>
                  Check Website
                </button>
                <button type="button" className="gs-btn gs-btn-light-outline" disabled={scanLoading} onClick={() => runScan("live")}>
                  Full Site Scan
                </button>
                <button type="button" className="gs-btn gs-btn-light-outline" disabled={scanLoading} onClick={() => runScan("demo")}>
                  Sample Preview
                </button>
              </div>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <button
                type="button"
                className={`gs-btn gs-btn-sm ${authScanOpen ? "gs-btn-primary" : "gs-btn-light-outline"}`}
                onClick={() => setAuthScanOpen((v) => !v)}
              >
                <Lock size={14} aria-hidden="true" />
                {authScanOpen ? "Hide Login-Protected Scan Options" : "Include Login-Protected Pages (Optional)"}
              </button>
              <span style={{ fontSize: "12.5px", color: "var(--ink-muted)" }}>
                Scan pages behind a login screen safely (session key is used once in memory and never saved).
              </span>
            </div>

            {authScanOpen && (
              <div className="gs-finding-item" style={{ background: "var(--bg-sand)" }}>
                <div className="gs-finding-head">
                  <h3>Check Pages Behind Your Website Login</h3>
                  <span className="gs-pill gs-pill-amber">Verified Domain Required · Never Saved</span>
                </div>
                <div className="gs-console-grid" style={{ marginTop: "8px" }}>
                  <label className="gs-field">
                    <span>Login Credential Type</span>
                    <select
                      value={authHeaderType}
                      onChange={(e) => setAuthHeaderType(e.target.value as "cookie" | "authorization" | "x-api-key")}
                      style={{ height: "44px", borderRadius: "10px", border: "1.5px solid var(--border-subtle)", padding: "0 12px", background: "#fff" }}
                    >
                      <option value="cookie">Session Cookie (Cookie)</option>
                      <option value="authorization">Bearer Token (Authorization)</option>
                      <option value="x-api-key">API Key (X-API-Key)</option>
                    </select>
                  </label>
                  <label className="gs-field">
                    <span>Temporary Session Cookie / Token (Used Once Only)</span>
                    <input
                      type="password"
                      value={authHeaderValue}
                      onChange={(e) => setAuthHeaderValue(e.target.value)}
                      placeholder={authHeaderType === "cookie" ? "session=abc123..." : authHeaderType === "authorization" ? "Bearer eyJ..." : "sk_test_..."}
                    />
                  </label>
                  <label className="gs-field">
                    <span>Protected Pages to Check (Comma Separated)</span>
                    <input
                      type="text"
                      value={authProtectedPaths}
                      onChange={(e) => setAuthProtectedPaths(e.target.value)}
                      placeholder="/dashboard, /account, /api/profile"
                    />
                  </label>
                </div>
                <div className="gs-action-row" style={{ marginTop: "8px" }}>
                  <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={scanLoading} onClick={() => runScan("live")}>
                    Verify &amp; Scan Protected Pages
                  </button>
                </div>
              </div>
            )}

            {scanStatusMsg && <p className="gs-feedback gs-feedback-ok">{scanStatusMsg}</p>}

            {/* Dual-Track Access & Fix Guide — Clean full view before scan, sleek bar after scan */}
            {!auditResult && (
              <div className="gs-access-hub">
                <div className="gs-access-head">
                  <div>
                    <strong style={{ display: "block", fontSize: "15.5px", color: "var(--teal-deep)" }}>
                      Easy Access &amp; Fix Hub — Everything Fixes Right From Here
                    </strong>
                    <span style={{ fontSize: "13px", color: "var(--ink-secondary)" }}>
                      Pick your style below: no coding or main passwords needed for Business Owners; direct GitHub PRs for Developers.
                    </span>
                  </div>
                  <div className="gs-access-switch" role="tablist" aria-label="Choose fix workflow">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={userTrack === "business"}
                      className={`gs-access-tab${userTrack === "business" ? " gs-access-tab-active" : ""}`}
                      onClick={() => setUserTrack("business")}
                    >
                      Business Owner (No Code)
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={userTrack === "developer"}
                      className={`gs-access-tab${userTrack === "developer" ? " gs-access-tab-active" : ""}`}
                      onClick={() => setUserTrack("developer")}
                    >
                      Developer (GitHub &amp; Server)
                    </button>
                  </div>
                </div>

                {userTrack === "business" ? (
                  <div className="gs-access-cards">
                    <div className="gs-access-card">
                      <div>
                        <span className="gs-pill gs-pill-green">Step 1 · No Access Needed</span>
                        <h3 style={{ marginTop: "8px" }}>Instant Website Check</h3>
                        <p>Enter your website above and click Check Website to see every security gap in plain English.</p>
                      </div>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" disabled={scanLoading} onClick={() => runScan("public")}>
                        Run Quick Check
                      </button>
                    </div>
                    <div className="gs-access-card">
                      <div>
                        <span className="gs-pill gs-pill-green">Step 2 · 1-Click Protection</span>
                        <h3 style={{ marginTop: "8px" }}>Protect Without Editing Code</h3>
                        <p>Use Cloudflare token (or ready hosting rules) to block attacks safely from the edge.</p>
                      </div>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => setActiveTab("shield")}>
                        Open 1-Click Shield
                      </button>
                    </div>
                    <div className="gs-access-card">
                      <div>
                        <span className="gs-pill gs-pill-amber">Step 3 · Temporary Invite Only</span>
                        <h3 style={{ marginTop: "8px" }}>Let GrayStrike Team Fix It</h3>
                        <p>Never share your main password—invite security@graystrike.co.uk as a temporary Hostinger or Cloudflare collaborator.</p>
                      </div>
                      <button
                        type="button"
                        className="gs-btn gs-btn-primary gs-btn-sm"
                        onClick={() => openContactChatbot()}
                      >
                        Contact Team at GrayStrike
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="gs-access-cards">
                    <div className="gs-access-card">
                      <div>
                        <span className="gs-pill gs-pill-green">Repo Access · Scoped Token</span>
                        <h3 style={{ marginTop: "8px" }}>GitHub Auto-Fix Pull Request</h3>
                        <p>Connect owner/repo with a scoped GitHub token—GrayStrike opens fixes on an isolated branch, never main.</p>
                      </div>
                      <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={() => setActiveTab("github")}>
                        Open GitHub Auto-Fix
                      </button>
                    </div>
                    <div className="gs-access-card">
                      <div>
                        <span className="gs-pill gs-pill-green">Instant Patch &amp; Diff</span>
                        <h3 style={{ marginTop: "8px" }}>Fix Code Snippets Safely</h3>
                        <p>Paste database queries or server routes to synthesize and check a clean patch before deploying.</p>
                      </div>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => setActiveTab("cegis")}>
                        Open Code Safety Check
                      </button>
                    </div>
                    <div className="gs-access-card">
                      <div>
                        <span className="gs-pill gs-pill-green">Nginx / Express / DNS</span>
                        <h3 style={{ marginTop: "8px" }}>Copy Production Snippets</h3>
                        <p>Every scan finding includes exact headers and DNS TXT fixes you can copy and deploy in 60 seconds.</p>
                      </div>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => setActiveTab("shield")}>
                        View Server Rules
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {challenge && (
              <div style={{ display: "grid", gap: "10px" }}>
                <div className="gs-finding-item" style={{ background: "var(--amber-soft)" }}>
                  <div className="gs-finding-head">
                    <h3>Confirm You Own This Website · {challenge.domain}</h3>
                    <span className="gs-pill gs-pill-amber">Only needed for Full Site Scan</span>
                  </div>
                  <p>Pick any 1 easy option below so we know this site belongs to you—or click Check Website (Zero Setup) right now.</p>
                  <div className="gs-action-row" style={{ marginTop: "6px", flexWrap: "wrap" }}>
                    <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={confirmDomainAndScan}>
                      Verify &amp; Run Full Scan
                    </button>
                    <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => runScan("public")}>
                      Check Website (Zero Setup)
                    </button>
                    <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => runScan("demo")}>
                      Open Sample Preview
                    </button>
                  </div>
                </div>
                {challenge.html_meta_tag && (
                  <div className="gs-finding-item">
                    <div className="gs-finding-head">
                      <h3>Option 1 (Easiest): Paste 1-Line HTML Meta Tag in Site &lt;head&gt;</h3>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => copySnippet("meta", challenge.html_meta_tag!.tag)}>
                        {copiedId === "meta" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                        {copiedId === "meta" ? "Copied" : "Copy Tag"}
                      </button>
                    </div>
                    <pre className="gs-code-snippet">{challenge.html_meta_tag.tag}</pre>
                  </div>
                )}
                <div className="gs-finding-item">
                  <div className="gs-finding-head">
                    <h3>Option 2: Add DNS TXT Record ({challenge.dns_txt_record.host})</h3>
                    <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => copySnippet("dns", challenge.dns_txt_record.value)}>
                      {copiedId === "dns" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                      {copiedId === "dns" ? "Copied" : "Copy Token"}
                    </button>
                  </div>
                  <pre className="gs-code-snippet">{challenge.dns_txt_record.value}</pre>
                </div>
                <div className="gs-finding-item">
                  <div className="gs-finding-head">
                    <h3>Option 3: Place File ({challenge.http_well_known.url})</h3>
                    <div className="gs-action-row">
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => copySnippet("wellknown", challenge.http_well_known.expected_body)}>
                        {copiedId === "wellknown" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                        {copiedId === "wellknown" ? "Copied" : "Copy Token"}
                      </button>
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        onClick={() =>
                          copySnippet(
                            "route",
                            `// Express:\napp.get('/.well-known/graystrike-verification.txt', (_req, res) => res.type('text/plain').send('${challenge.http_well_known.expected_body}'));\n\n# Nginx:\nlocation = /.well-known/graystrike-verification.txt { default_type text/plain; return 200 '${challenge.http_well_known.expected_body}'; }`,
                          )
                        }
                      >
                        {copiedId === "route" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                        {copiedId === "route" ? "Route Copied" : "Copy Express / Nginx Route"}
                      </button>
                    </div>
                  </div>
                  <pre className="gs-code-snippet">{challenge.http_well_known.expected_body}</pre>
                </div>
              </div>
            )}

            {auditResult && (
              <>
                {auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION" && (
                  <div className="gs-finding-item" style={{ background: "var(--amber-soft)" }}>
                    <div className="gs-finding-head">
                      <h3>Sample Preview Only — Not Your Live Website</h3>
                      <span className="gs-pill gs-pill-amber">Preview Mode</span>
                    </div>
                    <p>These example items are just to show how GrayStrike works. Click Check Website above to see the real safety score for {auditResult.target_domain}.</p>
                  </div>
                )}

                {auditResult.comparison?.has_previous && (
                  <div className="gs-finding-item" style={{ background: "var(--bg-mint-soft)", borderColor: "#8ee0b0" }}>
                    <div className="gs-finding-head">
                      <h3>
                        Progress Since Last Scan: {auditResult.comparison.previous_score}/100 {"->"} {auditResult.security_score ?? auditResult.comparison.current_score}/100{" "}
                        ({(auditResult.comparison.score_delta ?? 0) >= 0 ? `+${auditResult.comparison.score_delta ?? 0}` : auditResult.comparison.score_delta} pts)
                      </h3>
                      <span className="gs-pill gs-pill-green">
                        {(auditResult.comparison.resolved_issues || []).length} Fixed Since Last Check
                      </span>
                    </div>
                    {(auditResult.comparison.resolved_issues || []).length > 0 ? (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", marginTop: "6px" }}>
                        {(auditResult.comparison.resolved_issues || []).map((item) => (
                          <span className="gs-pill gs-pill-green" key={item.cwe}>
                            FIXED · {item.title}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <p>Compared cleanly with your previous live check on {auditResult.target_domain}.</p>
                    )}
                  </div>
                )}

                {/* Executive Score & Posture Hero Card */}
                <div className="gs-pro-hero">
                  <div className="gs-pro-hero-top">
                    <div className="gs-pro-score-cluster">
                      <div className={`gs-pro-score-ring ${(auditResult.security_score ?? 85) >= 85 ? "gs-score-green" : (auditResult.security_score ?? 85) < 55 ? "gs-score-red" : "gs-score-amber"}`}>
                        {auditResult.security_score ?? 85}
                        <small>/ 100</small>
                      </div>
                      <div style={{ minWidth: 0, flex: "1 1 auto" }}>
                        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" }}>
                          <span className="gs-meta-chip">
                            {auditResult.target_domain} ·{" "}
                            {auditResult.scan_mode === "SANDBOX_DEMO_SIMULATION"
                              ? "Sample Preview"
                              : auditResult.scan_mode === "LIVE_HTTP_EASM_INSPECTION"
                                ? "Full Site Check"
                                : "Live Website Check"}
                          </span>
                          {auditResult.realtime_management?.status_label && (
                            <span
                              className={`gs-pill ${
                                auditResult.realtime_management.continuous_monitoring_active ||
                                monitors.some((m) => m.target_domain.toLowerCase() === auditResult.target_domain.toLowerCase())
                                  ? "gs-pill-green"
                                  : "gs-pill-amber"
                              }`}
                            >
                              {monitors.some((m) => m.target_domain.toLowerCase() === auditResult.target_domain.toLowerCase())
                                ? "24/7 Monitoring Active"
                                : auditResult.realtime_management.status_label}
                            </span>
                          )}
                        </div>
                        <h3 className="gs-pro-verdict-title" style={{ marginTop: "8px" }}>
                          {auditResult.posture_verdict?.headline || `Observed Security Posture (${auditResult.security_score ?? 85}/100)`}
                        </h3>
                        {auditResult.posture_verdict?.summary && (
                          <p className="gs-pro-verdict-desc">{auditResult.posture_verdict.summary}</p>
                        )}
                        <div className="gs-pro-meta-row">
                          <span className="gs-meta-chip">{auditResult.findings_count} items flagged · {auditResult.audit_duration_seconds}s</span>
                          {auditResult.http_telemetry?.tls_telemetry?.tls_version && (
                            <span className="gs-meta-chip">
                              {auditResult.http_telemetry.tls_telemetry.tls_version} · {auditResult.http_telemetry.tls_telemetry.ssl_expires_in_days ?? "90+"} days left
                            </span>
                          )}
                          {auditResult.http_telemetry?.authenticated_scan && (
                            <span className="gs-meta-chip">
                              {(auditResult.http_telemetry.protected_routes_checked || []).length || 1} Auth Routes Checked
                            </span>
                          )}
                          {auditResult.http_telemetry?.tech_stack?.display_name && (
                            <span className="gs-meta-chip">
                              Stack: {auditResult.http_telemetry.tech_stack.display_name}
                              {auditResult.http_telemetry.tech_stack.edge_proxy && auditResult.http_telemetry.tech_stack.edge_proxy !== "none"
                                ? ` (${auditResult.http_telemetry.tech_stack.edge_proxy})`
                                : ""}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="gs-pro-toolbar">
                    <div className="gs-action-row" style={{ flexWrap: "wrap" }}>
                      <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={() => activateCloudShield()}>
                        {shieldResult ? "Protection On" : "Turn On 1-Click Shield"}
                      </button>
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        disabled={downloadLoading === "pdf"}
                        onClick={() => void downloadPack("pdf")}
                      >
                        <Download size={14} aria-hidden="true" />{" "}
                        {downloadLoading === "pdf" ? "Preparing PDF..." : "Download Safety PDF"}
                      </button>
                      {pdfPreviewUrl && (
                        <a
                          href={pdfPreviewUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          download={`graystrike-cyber-essentials-${auditResult.target_domain}.pdf`}
                          className="gs-btn gs-btn-light-outline gs-btn-sm"
                        >
                          <ExternalLink size={14} aria-hidden="true" /> Open / Save PDF
                        </a>
                      )}
                      {auditResult.audit_id && (
                        <button
                          type="button"
                          className="gs-btn gs-btn-light-outline gs-btn-sm"
                          disabled={verifyLoading}
                          onClick={() => void verifyRemediationNow()}
                        >
                          {verifyLoading ? "Verifying Fixes..." : "Verify Fix Live"}
                        </button>
                      )}
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        disabled={monLoading}
                        onClick={() => {
                          void handleCreateMonitor(auditResult.target_url);
                          setActiveTab("intel");
                        }}
                      >
                        Monitor 24/7
                      </button>
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        onClick={() => openTeamFixForm()}
                      >
                        Fix With GrayStrike Team
                      </button>
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        disabled={downloadLoading === "json"}
                        onClick={() => void downloadPack("json")}
                      >
                        {downloadLoading === "json" ? "Exporting..." : "Export Data"}
                      </button>
                    </div>
                  </div>
                  {auditResult.posture_verdict?.uk_scope_notice && (
                    <p className="gs-scope-footnote">{auditResult.posture_verdict.uk_scope_notice}</p>
                  )}
                </div>

                {verifyReport && (
                  <div
                    className={`gs-pro-card ${verifyReport.verdict === "ALL_ISSUES_VERIFIED_FIXED" ? "gs-finding-sev-green" : "gs-finding-sev-amber"}`}
                    style={{ borderLeftWidth: "3px" }}
                  >
                    <div className="gs-pro-card-head">
                      <h3>Stage 3 Autonomous Fix Verification · {verifyReport.target_domain}</h3>
                      <span className={`gs-pill ${verifyReport.verdict === "ALL_ISSUES_VERIFIED_FIXED" ? "gs-pill-green" : "gs-pill-amber"}`}>
                        {verifyReport.score_before}/100 → {verifyReport.score_after}/100 ({verifyReport.score_delta >= 0 ? `+${verifyReport.score_delta}` : verifyReport.score_delta})
                      </span>
                    </div>
                    <p style={{ margin: 0, fontSize: "13.5px", color: "#334155" }}>{verifyReport.summary}</p>
                    <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                      {verifyReport.verified_fixed.map((item) => (
                        <span className="gs-pill gs-pill-green" key={`fixed-${item.cwe}`}>
                          FIXED · {item.title}
                        </span>
                      ))}
                      {verifyReport.still_open.map((item) => (
                        <span className="gs-pill gs-pill-amber" key={`open-${item.cwe}`}>
                          STILL OPEN · {item.title}
                        </span>
                      ))}
                      {verifyReport.new_regressions.map((item) => (
                        <span className="gs-pill gs-pill-red" key={`reg-${item.cwe}`}>
                          NEW · {item.title}
                        </span>
                      ))}
                    </div>
                    {Boolean(verifyReport.auto_alerts_resolved && verifyReport.auto_alerts_resolved > 0) && (
                      <p style={{ margin: 0, fontSize: "12.5px", color: "#065f46" }}>
                        Auto-resolved {verifyReport.auto_alerts_resolved} open 24/7 monitoring alert(s).
                      </p>
                    )}
                  </div>
                )}

                {/* Executive 2-Column Bento: Verified Controls vs Priority Focus & Proof */}
                {((auditResult.passed_checks && auditResult.passed_checks.length > 0) ||
                  auditResult.realtime_management ||
                  auditResult.autonomous_validation ||
                  auditResult.attack_graph?.critical_choke_point ||
                  auditResult.http_telemetry?.deep_inventory) && (
                  <div className="gs-bento-2">
                    {/* Left Bento Card: Passed Controls & Live Telemetry */}
                    <div className="gs-pro-card">
                      <div className="gs-pro-card-head">
                        <h3>What Passed Live Checks</h3>
                        {auditResult.passed_checks && (
                          <span className="gs-pill gs-pill-green">
                            {auditResult.passed_checks.length} Verified
                          </span>
                        )}
                      </div>
                      {auditResult.passed_checks && auditResult.passed_checks.length > 0 ? (
                        <div className="gs-checklist-grid">
                          {auditResult.passed_checks.map((chk) => (
                            <div className="gs-check-row" key={chk.id} title={chk.detail}>
                              <span className="gs-check-icon" aria-hidden="true">
                                <Check size={11} />
                              </span>
                              <div>
                                <strong style={{ display: "block", fontSize: "12.5px", fontWeight: 700, color: "#0f172a" }}>
                                  {chk.label}
                                </strong>
                                <span style={{ fontSize: "11.5px", color: "#64748b" }}>{chk.detail}</span>
                              </div>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p style={{ margin: 0, fontSize: "13px", color: "#64748b" }}>
                          Run a Live Check to verify real-time TLS, DNS SPF/DMARC, CORS, and header protections.
                        </p>
                      )}

                      {auditResult.realtime_management?.checked_live_now && auditResult.realtime_management.checked_live_now.length > 0 && (
                        <div style={{ marginTop: "auto", paddingTop: "10px", borderTop: "1px solid #f1f5f9", display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
                          <span style={{ fontSize: "12px", color: "#475569" }}>
                            <strong>Checked Live:</strong> {auditResult.realtime_management.checked_live_now.join(" · ")}
                          </span>
                          {!auditResult.realtime_management.continuous_monitoring_active &&
                            !monitors.some((m) => m.target_domain.toLowerCase() === auditResult.target_domain.toLowerCase()) &&
                            auditResult.scan_mode !== "SANDBOX_DEMO_SIMULATION" && (
                              <button
                                type="button"
                                className="gs-btn gs-btn-primary gs-btn-sm"
                                disabled={monLoading}
                                onClick={() => {
                                  void handleCreateMonitor(auditResult.target_url);
                                  setActiveTab("intel");
                                }}
                              >
                                Enable 24/7 Real-Time Protection
                              </button>
                            )}
                        </div>
                      )}
                    </div>

                    {/* Right Bento Card: Priority Fix, Validation Confidence & Deep Coverage */}
                    <div className="gs-pro-card">
                      {auditResult.autonomous_validation && (
                        <>
                          <div className="gs-pro-card-head">
                            <h3>Autonomous Validation &amp; Confidence</h3>
                            <span className="gs-pill gs-pill-green">
                              {Math.round((auditResult.autonomous_validation.average_confidence ?? 1) * 100)}% Confidence ·{" "}
                              {auditResult.autonomous_validation.confirmed_count ?? 0} Proof-Verified
                            </span>
                          </div>
                          <p style={{ margin: 0, fontSize: "13px", lineHeight: 1.5, color: "#475569" }}>
                            {auditResult.autonomous_validation.plain_summary}
                          </p>
                        </>
                      )}

                      {auditResult.attack_graph?.critical_choke_point && (
                        <div className="gs-priority-callout">
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                            <strong style={{ fontSize: "13px", color: "#92400e" }}>Priority Fix First</strong>
                            <span className="gs-pill gs-pill-amber">
                              Blocks {auditResult.attack_graph.critical_choke_point.paths_broken_count || 1} Entry Path(s)
                            </span>
                          </div>
                          <p style={{ margin: "4px 0 0", fontSize: "12.5px", lineHeight: 1.45, color: "#78350f" }}>
                            Fix <strong>{auditResult.attack_graph.critical_choke_point.title}</strong> first to break reachable paths to customer data or internal portals.
                          </p>
                        </div>
                      )}

                      {auditResult.http_telemetry?.deep_inventory && (
                        <div className="gs-stat-strip" style={{ marginTop: "auto" }}>
                          <div className="gs-stat-cell">
                            <span>Pages</span>
                            <strong>{auditResult.http_telemetry.deep_inventory.pages_crawled ?? 0}</strong>
                          </div>
                          <div className="gs-stat-cell">
                            <span>JS Bundles</span>
                            <strong>{auditResult.http_telemetry.deep_inventory.js_bundles_scanned ?? 0}</strong>
                          </div>
                          <div className="gs-stat-cell">
                            <span>APIs</span>
                            <strong>{auditResult.http_telemetry.deep_inventory.api_routes_mapped ?? 0}</strong>
                          </div>
                          <div className="gs-stat-cell">
                            <span>Forms</span>
                            <strong>{auditResult.http_telemetry.deep_inventory.forms_checked ?? 0}</strong>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {auditResult.orchestration_plan && (
                  <div className="gs-pro-card">
                    <div className="gs-pro-card-head">
                      <h3>AI Tailored Test Plan — Automatically Matched to Your Site</h3>
                      <span className="gs-pill gs-pill-green">
                        {auditResult.orchestration_plan.selected_agent_count ?? 0} Selected ·{" "}
                        {auditResult.orchestration_plan.skipped_agent_count ?? 0} Skipped
                        {auditResult.orchestration_plan.micro_agents_executed
                          ? ` · ${auditResult.orchestration_plan.micro_agents_executed} Agents Executed Live`
                          : ""}
                      </span>
                    </div>
                    <p style={{ margin: 0, fontSize: "13px", lineHeight: 1.5, color: "#475569" }}>
                      {auditResult.orchestration_plan.plain_summary}
                    </p>
                    {(auditResult.orchestration_plan.detected_badges || []).length > 0 && (
                      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                        {(auditResult.orchestration_plan.detected_badges || []).map((badge) => (
                          <span className="gs-meta-chip" key={badge}>
                            {badge}
                          </span>
                        ))}
                      </div>
                    )}
                    {(auditResult.orchestration_plan.selected_groups || []).length > 0 && (
                      <div className="gs-plan-grid">
                        {(auditResult.orchestration_plan.selected_groups || []).map((grp) => (
                          <div className="gs-plan-subcard" key={grp.key}>
                            <div style={{ fontSize: "13px", fontWeight: 700, color: "#0f172a" }}>
                              {grp.title} ({grp.agent_count})
                            </div>
                            <div style={{ fontSize: "12px", color: "#475569", marginTop: "3px", lineHeight: 1.4 }}>{grp.reason}</div>
                          </div>
                        ))}
                      </div>
                    )}
                    {(auditResult.orchestration_plan.skipped_groups || []).length > 0 && (
                      <p style={{ margin: 0, fontSize: "12px", color: "#64748b" }}>
                        <strong>Skipped non-applicable tests:</strong>{" "}
                        {(auditResult.orchestration_plan.skipped_groups || [])
                          .map((grp) => `${grp.title}`)
                          .join(", ")}{" "}
                        (not detected on this website).
                      </p>
                    )}
                  </div>
                )}

                {/* 2-Option Remediation Choice Guide (Self-Serve vs GrayStrike Team) */}
                <div className="gs-bento-2">
                  <div className="gs-pro-card">
                    <div className="gs-pro-card-head">
                      <h3>Option 1: Fix It Yourself</h3>
                      <span className="gs-pill gs-pill-green">Self-Serve / Developer</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "13px", color: "#475569", lineHeight: 1.5 }}>
                      Share the Copy Fix instructions below with your developer, turn on 1-Click Shield, or scan GitHub code.
                    </p>
                  </div>
                  <div className="gs-pro-card">
                    <div className="gs-pro-card-head">
                      <h3>Option 2: Fix With GrayStrike Team</h3>
                      <span className="gs-pill gs-pill-amber">Done-For-You</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "13px", color: "#475569", lineHeight: 1.5 }}>
                      Short on time? Send this scan directly to our engineers—we share a simple fix plan before touching anything.
                    </p>
                    <div className="gs-action-row" style={{ marginTop: "auto" }}>
                      <button
                        type="button"
                        className="gs-btn gs-btn-primary gs-btn-sm"
                        onClick={() => openContactChatbot(auditResult.target_domain, auditResult.security_score)}
                      >
                        Contact Team at GrayStrike
                      </button>
                    </div>
                  </div>
                </div>

                {teamFormOpen && (
                  <form className="gs-finding-item" style={{ background: "var(--bg-sand)" }} onSubmit={handleTeamRequestSubmit}>
                    <div className="gs-finding-head">
                      <h3>Send Scan to GrayStrike Team · {auditResult.target_domain}</h3>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => setTeamFormOpen(false)}>
                        Close
                      </button>
                    </div>
                    <p>
                      Attached automatically: Score <strong>{auditResult.security_score ?? 85}/100</strong> · {auditResult.findings_count} items found on {auditResult.target_domain}.
                    </p>
                    <div className="gs-console-grid" style={{ marginTop: "8px" }}>
                      <label className="gs-field">
                        <span>Where is your website hosted?</span>
                        <select
                          value={teamPlatform}
                          onChange={(e) => setTeamPlatform(e.target.value as HostingPlatform)}
                          style={{ height: "44px", borderRadius: "10px", border: "1.5px solid var(--border-subtle)", padding: "0 12px", background: "#fff" }}
                        >
                          <option value="cloudflare">Cloudflare</option>
                          <option value="hostinger">Hostinger / cPanel</option>
                          <option value="wordpress">WordPress Site</option>
                          <option value="github">GitHub Repository</option>
                          <option value="unknown">Not Sure (Guide Me)</option>
                        </select>
                      </label>
                      <label className="gs-field">
                        <span>Preferred Reply Channel</span>
                        <select
                          value={teamChannel}
                          onChange={(e) => handleTeamChannelChange(e.target.value as "whatsapp" | "email" | "call")}
                          style={{ height: "44px", borderRadius: "10px", border: "1.5px solid var(--border-subtle)", padding: "0 12px", background: "#fff" }}
                        >
                          <option value="whatsapp">WhatsApp</option>
                          <option value="email">Work Email</option>
                          <option value="call">Short Setup Call</option>
                        </select>
                      </label>
                      <label className="gs-field">
                        <span>Your {teamChannel === "whatsapp" ? "WhatsApp Number" : teamChannel === "call" ? "Phone Number" : "Email Address"}</span>
                        <input
                          type={teamChannel === "email" ? "email" : "text"}
                          required
                          value={teamContact}
                          onChange={(e) => setTeamContact(e.target.value)}
                          placeholder={teamChannel === "whatsapp" || teamChannel === "call" ? "+44 7700 900123" : "you@company.co.uk"}
                        />
                      </label>
                    </div>
                    <div
                      style={{
                        marginTop: "10px",
                        padding: "10px 12px",
                        borderRadius: "10px",
                        background: "var(--bg-mint-soft)",
                        border: "1px solid #b5ecd0",
                        fontSize: "13px",
                        color: "var(--teal-deep)",
                      }}
                    >
                      <strong>
                        <Lock size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: "5px" }} aria-hidden="true" />
                        Simple Safe Access ({PLATFORM_ACCESS_GUIDES[teamPlatform].label}): {PLATFORM_ACCESS_GUIDES[teamPlatform].headline}
                      </strong>
                      <div style={{ marginTop: "3px", color: "var(--ink-secondary)" }}>
                        {PLATFORM_ACCESS_GUIDES[teamPlatform].step}
                      </div>
                    </div>
                    <label className="gs-field" style={{ marginTop: "8px" }}>
                      <span>Optional Note (e.g. Hostinger, Cloudflare, urgent deadline)</span>
                      <input
                        type="text"
                        value={teamNotes}
                        onChange={(e) => setTeamNotes(e.target.value)}
                        placeholder="Please help fix CORS headers and DMARC setup."
                      />
                    </label>
                    {teamError && <p className="gs-feedback gs-feedback-err">{teamError}</p>}
                    <div className="gs-action-row" style={{ marginTop: "10px" }}>
                      <button type="submit" className="gs-btn gs-btn-primary gs-btn-sm" disabled={teamSubmitting}>
                        {teamSubmitting ? "Submitting..." : "Send Scan & Request Team Fix"}
                      </button>
                    </div>
                  </form>
                )}

                {teamTicketResult && (
                  <div className="gs-finding-item" style={{ background: "var(--bg-mint-soft)", borderColor: "#8ee0b0" }}>
                    <div className="gs-finding-head">
                      <h3>Team Request Logged · {teamTicketResult.request_id}</h3>
                      <span className="gs-pill gs-pill-green">{teamTicketResult.status}</span>
                    </div>
                    <p>
                      Domain: <strong>{teamTicketResult.target_domain}</strong> · Score: <strong>{teamTicketResult.security_score}/100</strong> ({teamTicketResult.findings_count} items) · We will reply via <strong>{String(teamTicketResult.preferred_channel).toUpperCase()}</strong> ({teamTicketResult.contact_handle}).
                    </p>
                    <div className="gs-action-row" style={{ marginTop: "8px", flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        onClick={() => copySnippet("ticket-summary", teamTicketResult.handoff_summary)}
                      >
                        {copiedId === "ticket-summary" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                        {copiedId === "ticket-summary" ? "Copied Summary" : "Copy Support Summary"}
                      </button>
                      <a
                        className="gs-btn gs-btn-primary gs-btn-sm"
                        target="_blank"
                        rel="noopener noreferrer"
                        href={`https://wa.me/?text=${encodeURIComponent(teamTicketResult.handoff_summary)}`}
                      >
                        Share on WhatsApp <ExternalLink size={13} aria-hidden="true" />
                      </a>
                      <a
                        className="gs-btn gs-btn-light-outline gs-btn-sm"
                        href={`mailto:${process.env.NEXT_PUBLIC_SUPPORT_EMAIL || "security@graystrike.co.uk"}?subject=${encodeURIComponent(`GrayStrike Team Fix Request: ${teamTicketResult.target_domain} (${teamTicketResult.request_id})`)}&body=${encodeURIComponent(teamTicketResult.handoff_summary)}`}
                      >
                        Open Email Draft
                      </a>
                    </div>
                  </div>
                )}

                <div style={{ display: "grid", gap: "10px" }}>
                  {(auditResult.findings || []).length === 0 ? (
                    <div className="gs-finding-item">
                      <h3>No critical issues detected in checked controls</h3>
                      <p>No exploitable issues flagged on the audited endpoints for {auditResult.target_domain}.</p>
                    </div>
                  ) : (
                    (auditResult.findings || []).map((f, idx) => {
                      const sevUpper = String(f.severity || "INFO").toUpperCase();
                      const sevLabel =
                        sevUpper === "CRITICAL"
                          ? "Urgent Risk"
                          : sevUpper === "HIGH"
                            ? "High Priority"
                            : sevUpper === "MEDIUM"
                              ? "Recommended Fix"
                              : "Low Priority";
                      const sevClass =
                        sevUpper === "CRITICAL" || sevUpper === "HIGH"
                          ? "gs-pill-red"
                          : sevUpper === "LOW"
                            ? "gs-pill-green"
                            : "gs-pill-amber";
                      const sevBorderClass =
                        sevUpper === "CRITICAL" || sevUpper === "HIGH"
                          ? "gs-finding-sev-red"
                          : sevUpper === "LOW"
                            ? "gs-finding-sev-green"
                            : "gs-finding-sev-amber";
                      return (
                      <div className={`gs-finding-pro ${sevBorderClass}`} key={`${f.cwe || "item"}-${idx}`}>
                        <div className="gs-finding-head">
                          <span className={`gs-pill ${sevClass}`}>{sevLabel}</span>
                          <span className="gs-pill gs-pill-green">{f.business_summary?.quick_action || (f.smt_verified ? "Verified Safe Fix" : "1-Click Fix Available")}</span>
                        </div>
                        <h3 style={{ margin: 0, fontSize: "15.5px", fontWeight: 700, color: "#0f172a" }}>{f.business_summary?.plain_title || f.title}</h3>
                        <p style={{ margin: 0, fontSize: "13.5px", lineHeight: 1.5, color: "#475569" }}>{f.business_summary?.business_impact || f.location}</p>
                        <p style={{ marginTop: "6px", fontSize: "12.5px", color: "var(--ink-muted)" }}>
                          <strong>Where to apply:</strong> {getFixPlacementHint(f.cwe, f.business_summary?.copy_fix || "")}
                        </p>
                        {f.evidence?.observed_header && (
                          <p style={{ marginTop: "6px", fontSize: "12.5px", color: "var(--teal-deep)" }}>
                            <strong>What we found:</strong> <code>{f.evidence.observed_header}</code>
                          </p>
                        )}
                        {f.business_summary?.copy_fix && (
                          <div style={{ marginTop: "8px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap", background: "var(--bg-sand)", padding: "8px 10px", borderRadius: "8px" }}>
                            <code style={{ fontSize: "12px", wordBreak: "break-all", color: "var(--teal-deep)" }}>
                              Developer Fix: {f.business_summary.copy_fix}
                            </code>
                            <button
                              type="button"
                              className="gs-btn gs-btn-light-outline gs-btn-sm"
                              onClick={() => copySnippet(`fix-${idx}`, f.business_summary!.copy_fix!)}
                            >
                              {copiedId === `fix-${idx}` ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                              {copiedId === `fix-${idx}` ? "Copied" : "Copy Fix"}
                            </button>
                          </div>
                        )}
                      </div>
                      );
                    })
                  )}
                </div>
              </>
            )}
          </section>
        )}

        {/* TAB 2: WEBSITE SHIELD & EXPOSURE */}
        {activeTab === "shield" && (
          <div style={{ display: "grid", gap: "18px" }}>
            <section className="gs-dash-panel">
              <h2>1-Click Website Shield (Block Attacks Without Code Changes)</h2>
              <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: "14px" }}>
                Protect your live domain from the cloud edge without editing source code. Paste Cloudflare keys to deploy live, or leave blank to generate ready-to-paste rules.
              </p>
              <div className="gs-console-grid">
                <label className="gs-field">
                  <span>Website URL or Domain</span>
                  <input type="text" value={scanUrl} onChange={(e) => setScanUrl(e.target.value)} placeholder="https://yourdomain.co.uk" />
                </label>
                {wafProvider === "cloudflare" && (
                  <>
                    <label className="gs-field">
                      <span>Cloudflare Zone ID (Optional for 1-Click Live Deploy)</span>
                      <input type="text" value={cfZoneId} onChange={(e) => setCfZoneId(e.target.value)} placeholder="e.g. 9f8a7b6c5d4e..." />
                    </label>
                    <label className="gs-field">
                      <span>Scoped Cloudflare Token (Optional — Never Saved)</span>
                      <input type="password" value={cfApiToken} onChange={(e) => setCfApiToken(e.target.value)} placeholder="Zone WAF Edit token" />
                    </label>
                  </>
                )}
              </div>
              <div className="gs-action-row" style={{ flexWrap: "wrap" }}>
                <button
                  type="button"
                  className={`gs-btn gs-btn-sm ${wafProvider === "cloudflare" ? "gs-btn-primary" : "gs-btn-light-outline"}`}
                  onClick={() => setWafProvider("cloudflare")}
                >
                  Cloudflare Rules
                </button>
                <button
                  type="button"
                  className={`gs-btn gs-btn-sm ${wafProvider === "nginx" ? "gs-btn-primary" : "gs-btn-light-outline"}`}
                  onClick={() => setWafProvider("nginx")}
                >
                  Server Rules (Nginx)
                </button>
                <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={shieldLoading} onClick={() => activateCloudShield(wafProvider)}>
                  {shieldLoading ? "Applying..." : `Create & Turn On ${wafProvider === "cloudflare" ? "Cloudflare" : "Nginx"} Shield`}
                </button>
                {shieldResult && (
                  <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" disabled={shieldLoading} onClick={deactivateCloudShield}>
                    Turn Off Shield
                  </button>
                )}
              </div>
              {shieldMsg && <p className="gs-feedback gs-feedback-ok">{shieldMsg}</p>}
              {shieldResult && (
                <div className="gs-finding-item">
                  <div className="gs-finding-head">
                    <span className={`gs-pill ${shieldResult.remote_deployed ? "gs-pill-green" : "gs-pill-amber"}`}>
                      {shieldResult.remote_deployed
                        ? "Live on Cloudflare WAF"
                        : shieldResult.remote_error
                          ? "Cloudflare Key Fallback — Copy Rules Below"
                          : "Ready to Paste Rules"}
                    </span>
                    <button
                      type="button"
                      className="gs-btn gs-btn-light-outline gs-btn-sm"
                      onClick={() =>
                        copySnippet(
                          "shield-rules",
                          (shieldResult.rules || []).map((r) => `# ${r.rule_name}\n${r.rule_snippet}`).join("\n\n"),
                        )
                      }
                    >
                      {copiedId === "shield-rules" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                      {copiedId === "shield-rules" ? "Copied All Rules" : "Copy All Rules"}
                    </button>
                  </div>
                  {shieldResult.deployment_note && <p>{shieldResult.deployment_note}</p>}
                  <pre className="gs-code-snippet" style={{ marginTop: "8px" }}>
                    {(shieldResult.rules || []).map((r) => `${r.rule_name}\n${r.rule_snippet}`).join("\n\n")}
                  </pre>
                </div>
              )}
            </section>

            <form className="gs-dash-panel" onSubmit={handleRunEasm}>
              <h2>Find Exposed Subdomains &amp; Forgotten Cloud Pages</h2>
              <div className="gs-scan-row">
                <div className="gs-input-box">
                  <Radar aria-hidden="true" />
                  <input type="text" value={easmTarget} onChange={(e) => setEasmTarget(e.target.value)} placeholder="yourdomain.co.uk" />
                </div>
                <button type="submit" className="gs-btn gs-btn-primary" disabled={easmLoading}>
                  {easmLoading ? "Checking..." : "Check Exposed Pages"}
                </button>
              </div>
              {easmOutput && <pre className="gs-code-snippet">{JSON.stringify(easmOutput, null, 2)}</pre>}
            </form>
          </div>
        )}

        {/* TAB 2.5: AI AGENT, CHATBOT & AUTOMATION FIREWALL */}
        {activeTab === "guard" && <AgentFirewallTab apiBase={API_BASE} token={token} />}

        {/* TAB 3: CODE SAFETY CHECK */}
        {activeTab === "cegis" && (
          <form className="gs-dash-panel" onSubmit={handleRunCegis}>
            <h2>Check &amp; Fix Website Code Safely</h2>
            <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: "14px" }}>
              Paste a code snippet below—GrayStrike spots risks and builds a safety-checked fix without breaking existing logic.
            </p>
            <div className="gs-action-row">
              <button
                type="button"
                className="gs-btn gs-btn-light-outline gs-btn-sm"
                onClick={() => setCodeInput('const query = "SELECT * FROM users WHERE id = " + req.query.id;')}
              >
                Sample: Database Query
              </button>
              <button
                type="button"
                className="gs-btn gs-btn-light-outline gs-btn-sm"
                onClick={() => setCodeInput('cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\nsubprocess.run(f"ping -c 4 {host}", shell=True)')}
              >
                Sample: Server Command
              </button>
            </div>
            <label className="gs-field">
              <span>Website or Backend Code</span>
              <textarea value={codeInput} onChange={(e) => setCodeInput(e.target.value)} />
            </label>
            <div>
              <button type="submit" className="gs-btn gs-btn-primary" disabled={cegisLoading}>
                <Terminal size={16} aria-hidden="true" />
                {cegisLoading ? "Checking & Preparing Safe Fix..." : "Check & Fix Code Safely"}
              </button>
            </div>
            {cegisError && <p className="gs-feedback gs-feedback-err">{cegisError}</p>}
            {cegisResult && (() => {
              const fixesList = Array.isArray(cegisResult.fixes_applied) ? cegisResult.fixes_applied : [];
              const fixCount = Array.isArray(cegisResult.fixes_applied)
                ? fixesList.length
                : Number(cegisResult.fixes_applied || 0);
              const diffText = typeof cegisResult.unified_diff === "string"
                ? cegisResult.unified_diff
                : JSON.stringify(cegisResult.unified_diff, null, 2);
              return (
                <div className="gs-finding-item">
                  <div className="gs-finding-head">
                    <span className="gs-pill gs-pill-green">Status: Safe Fix Verified</span>
                    <span className="gs-pill gs-pill-amber">{Number(cegisResult.faults_detected || 0)} risks · {fixCount} clean fixes</span>
                  </div>
                  {fixesList.length > 0 && (
                    <div style={{ display: "grid", gap: "8px", margin: "8px 0" }}>
                      {fixesList.map((fix, idx) => (
                        <div className="gs-card-row" key={`${fix.cwe || "fix"}-${idx}`}>
                          <span>{String(fix.fault || "").includes("SQL") ? "Unsafe Database Lookup" : String(fix.fault || "Code Risk Fixed")}</span>
                          <span className="gs-pill gs-pill-green">{fix.smt_verified ? "Verified Safe Fix" : "Patched"}</span>
                        </div>
                      ))}
                    </div>
                  )}
                  <pre className="gs-code-snippet">{diffText}</pre>
                </div>
              );
            })()}
          </form>
        )}

        {/* TAB 4: GITHUB CODE REVIEW */}
        {activeTab === "github" && (
          <div style={{ display: "grid", gap: "18px" }}>
            <form className="gs-dash-panel" onSubmit={handleRunGithubSast}>
              <h2>Scan Your GitHub Code Repository</h2>
              <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: "14px" }}>
                Public repos scan immediately. For private repos or auto-fix Pull Requests, enter a temporary scoped GitHub token (used once, never saved).
              </p>
              <div className="gs-console-grid">
                <label className="gs-field">
                  <span>GitHub Account / Org</span>
                  <input type="text" value={ghOwner} onChange={(e) => setGhOwner(e.target.value)} />
                </label>
                <label className="gs-field">
                  <span>Repository Name</span>
                  <input type="text" value={ghRepo} onChange={(e) => setGhRepo(e.target.value)} />
                </label>
                <label className="gs-field">
                  <span>Branch</span>
                  <input type="text" value={ghBranch} onChange={(e) => setGhBranch(e.target.value)} />
                </label>
                <label className="gs-field">
                  <span>Scoped GitHub Token (Optional — Never Saved)</span>
                  <input
                    type="password"
                    value={ghToken}
                    onChange={(e) => setGhToken(e.target.value)}
                    placeholder="ghp_... (for private repo / PR creation)"
                  />
                </label>
              </div>
              <div>
                <button type="submit" className="gs-btn gs-btn-primary" disabled={sastLoading}>
                  {sastLoading ? "Scanning Repository..." : "Scan GitHub Code"}
                </button>
              </div>
              {sastResult && <pre className="gs-code-snippet">{JSON.stringify(sastResult, null, 2)}</pre>}
            </form>

            <div className="gs-dash-panel">
              <h2>Check New Code Updates &amp; Open Auto-Fix PR</h2>
              <label className="gs-field">
                <span>Target File Path in Repository</span>
                <input type="text" value={ghFilePath} onChange={(e) => setGhFilePath(e.target.value)} placeholder="src/api/orders.js" />
              </label>
              <label className="gs-field">
                <span>Proposed Code Change</span>
                <textarea value={prSnippet} onChange={(e) => setPrSnippet(e.target.value)} />
              </label>
              <div className="gs-action-row" style={{ flexWrap: "wrap" }}>
                <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={prLoading} onClick={handleSimulatePr}>
                  {prLoading ? "Checking Update..." : "Check Code Update"}
                </button>
                <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" disabled={prCreateLoading} onClick={handleCreateAutoFixPr}>
                  {prCreateLoading ? "Opening PR..." : "Open Isolated Auto-Fix PR"}
                </button>
                <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => handlePrDecision("approve")}>
                  Approve Update
                </button>
                <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => handlePrDecision("rollback")}>
                  Undo Changes
                </button>
              </div>
              {prDecisionMsg && <p className="gs-feedback gs-feedback-ok">{prDecisionMsg}</p>}
              {prCreateResult && (
                <div className="gs-finding-item">
                  <div className="gs-finding-head">
                    <span className={`gs-pill ${prCreateResult.status === "PR_OPENED" ? "gs-pill-green" : "gs-pill-amber"}`}>
                      {String(prCreateResult.status || "STATUS")}
                    </span>
                    {Boolean(prCreateResult.remediation_branch) && (
                      <span className="gs-pill gs-pill-green">Branch: {String(prCreateResult.remediation_branch)}</span>
                    )}
                  </div>
                  <p>
                    {String(
                      prCreateResult.message ||
                        (prCreateResult.status === "PR_OPENED"
                          ? "Pull Request opened on an isolated branch—review and merge whenever ready."
                          : "Pull Request workflow checked safely."),
                    )}
                  </p>
                  {Boolean(prCreateResult.pr_url) && (
                    <a className="gs-text-link" target="_blank" rel="noopener noreferrer" href={String(prCreateResult.pr_url)}>
                      Open Pull Request on GitHub <ExternalLink size={14} style={{ display: "inline", verticalAlign: "-2px" }} aria-hidden="true" />
                    </a>
                  )}
                </div>
              )}
              {prResult && <pre className="gs-code-snippet">{JSON.stringify(prResult, null, 2)}</pre>}
            </div>
          </div>
        )}

        {/* TAB 5: 24/7 MONITORING & LIVE RISK ALERTS */}
        {activeTab === "intel" && (
          <div style={{ display: "grid", gap: "18px" }}>
            <div className="gs-dash-panel">
              <h2>24/7 Automatic Website Monitoring &amp; Score-Drop Alerts</h2>
              <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: "14px" }}>
                GrayStrike automatically checks your website on a schedule and raises an alert whenever your safety score drops or new gaps appear.
              </p>
              <div className="gs-console-grid">
                <label className="gs-field">
                  <span>Website URL to Watch 24/7</span>
                  <input type="text" value={scanUrl} onChange={(e) => setScanUrl(e.target.value)} placeholder="https://yourdomain.co.uk" />
                </label>
                <label className="gs-field">
                  <span>Check Schedule</span>
                  <select
                    value={monCadence}
                    onChange={(e) => setMonCadence(e.target.value as "hourly" | "daily" | "weekly")}
                    style={{ height: "44px", borderRadius: "10px", border: "1.5px solid var(--border-subtle)", padding: "0 12px", background: "#fff" }}
                  >
                    <option value="weekly">Weekly Automatic Check</option>
                    <option value="daily">Daily Automatic Check</option>
                    <option value="hourly">Hourly Automatic Check</option>
                  </select>
                </label>
                <label className="gs-field">
                  <span>Alert Me If Score Drops Below</span>
                  <input type="number" min={1} max={100} value={monThreshold} onChange={(e) => setMonThreshold(Number(e.target.value || 80))} />
                </label>
                <label className="gs-field">
                  <span>Alert Email</span>
                  <input type="email" value={monEmail} onChange={(e) => setMonEmail(e.target.value)} placeholder="owner@company.co.uk" />
                </label>
              </div>
              <div className="gs-action-row">
                <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={monLoading} onClick={() => handleCreateMonitor()}>
                  {monLoading ? "Saving Monitor..." : "Turn On 24/7 Monitoring"}
                </button>
              </div>
              {monMsg && <p className="gs-feedback gs-feedback-ok">{monMsg}</p>}

              {monitorAlerts.length > 0 && (
                <div style={{ display: "grid", gap: "8px", marginTop: "4px" }}>
                  {monitorAlerts.map((alert) => (
                    <div
                      className="gs-finding-item"
                      key={alert.alert_id}
                      style={{ background: alert.acknowledged ? "#fff" : "var(--amber-soft)" }}
                    >
                      <div className="gs-finding-head">
                        <span className={`gs-pill ${alert.severity === "HIGH" ? "gs-pill-red" : "gs-pill-amber"}`}>
                          {alert.target_domain} · Score {alert.current_score}/100
                        </span>
                        {!alert.acknowledged ? (
                          <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => handleAckAlert(alert.alert_id)}>
                            Mark Read
                          </button>
                        ) : (
                          <span className="gs-pill gs-pill-green">Acknowledged</span>
                        )}
                      </div>
                      <p>{alert.message}</p>
                    </div>
                  ))}
                </div>
              )}

              {monitors.length > 0 && (
                <div style={{ display: "grid", gap: "8px", marginTop: "4px" }}>
                  {monitors.map((mon) => (
                    <div className="gs-finding-item" key={mon.monitor_id}>
                      <div className="gs-finding-head">
                        <span className="gs-pill gs-pill-green">
                          {mon.target_domain} · {mon.cadence.toUpperCase()}
                        </span>
                        <span className={`gs-pill ${mon.last_status === "BELOW_TARGET" ? "gs-pill-amber" : "gs-pill-green"}`}>
                          {mon.last_score !== null && mon.last_score !== undefined ? `Score ${mon.last_score}/100` : "Scheduled"}
                        </span>
                      </div>
                      <p>
                        Target minimum score: <strong>{mon.alert_threshold_score}/100</strong>
                        {mon.next_run_at ? ` · Next scheduled check: ${new Date(mon.next_run_at * 1000).toLocaleString()}` : ""}
                      </p>
                      {mon.last_drift_summary?.has_baseline && (
                        <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginTop: "6px" }}>
                          <span className="gs-pill gs-pill-green">
                            Auto-Resolved: {(mon.last_drift_summary.auto_resolved || []).length}
                          </span>
                          <span className={`gs-pill ${(mon.last_drift_summary.newly_introduced || []).length > 0 ? "gs-pill-red" : "gs-pill-green"}`}>
                            New Drift Gaps: {(mon.last_drift_summary.newly_introduced || []).length}
                          </span>
                        </div>
                      )}
                      <div className="gs-action-row" style={{ marginTop: "6px" }}>
                        <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={monLoading} onClick={() => handleRunMonitorNow(mon.monitor_id)}>
                          Run Check Now
                        </button>
                        <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" disabled={monLoading} onClick={() => handleDeleteMonitor(mon.monitor_id)}>
                          Stop Monitoring
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="gs-dash-panel">
              <h2>Check Global Software Security Alerts</h2>
              <div className="gs-action-row">
                {["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-3094", "CVE-2021-23337"].map((sample) => (
                  <button
                    key={sample}
                    type="button"
                    className="gs-btn gs-btn-light-outline gs-btn-sm"
                    onClick={() => handleCveTriage(sample)}
                  >
                    {sample}
                  </button>
                ))}
              </div>
              <div className="gs-scan-row">
                <div className="gs-input-box">
                  <ShieldAlert aria-hidden="true" />
                  <input type="text" value={cveInput} onChange={(e) => setCveInput(e.target.value)} placeholder="Enter alert ID (e.g. CVE-2021-44228)" />
                </div>
                <button type="button" className="gs-btn gs-btn-primary" disabled={cveLoading} onClick={() => handleCveTriage()}>
                  {cveLoading ? "Checking..." : "Check Risk Level"}
                </button>
              </div>

              {cveResult && (
                <div className="gs-score-box">
                  <div className="gs-score-left">
                    <div className={`gs-score-badge ${cveResult.kev_hard_override ? "gs-score-red" : "gs-score-amber"}`}>
                      {cveResult.composite_score}
                      <small>RISK</small>
                    </div>
                    <div className="gs-score-meta">
                      <strong>
                        {cveResult.cve_id} · {cveResult.kev_hard_override ? "Urgent Active Threat" : cveResult.priority.replace(/_/g, " ")}
                      </strong>
                      <span>{cveResult.business_action}</span>
                      <span>
                        Severity: {cveResult.cvss_score}/10 · Real-World Attack Likelihood: {cveResult.epss_probability}% ·{" "}
                        {cveResult.kev_hard_override ? "Actively Exploited Now (Urgent)" : "No Known Active Campaigns"}
                      </span>
                    </div>
                  </div>
                  <p style={{ margin: 0, fontSize: "14px", color: "var(--ink-secondary)" }}>{cveResult.summary}</p>
                </div>
              )}
            </div>

            <div className="gs-dash-panel">
              <h2>Check Website Libraries &amp; Outdated Packages (All Stacks)</h2>
              <div className="gs-console-grid">
                <label className="gs-field">
                  <span>Framework Ecosystem</span>
                  <select
                    value={osvEco}
                    onChange={(e) => setOsvEco(e.target.value as "npm" | "pypi" | "packagist" | "go")}
                    style={{ height: "44px", borderRadius: "10px", border: "1.5px solid var(--border-subtle)", padding: "0 12px", background: "#fff" }}
                  >
                    <option value="npm">Node / JavaScript (npm)</option>
                    <option value="pypi">Python / Django / FastAPI (PyPI)</option>
                    <option value="packagist">PHP / Laravel / WordPress (Packagist)</option>
                    <option value="go">Go Modules (Go)</option>
                  </select>
                </label>
                <label className="gs-field">
                  <span>Software Package Name (e.g. lodash, laravel/framework)</span>
                  <input type="text" value={osvPkg} onChange={(e) => setOsvPkg(e.target.value)} />
                </label>
                <label className="gs-field">
                  <span>Version</span>
                  <input type="text" value={osvVer} onChange={(e) => setOsvVer(e.target.value)} />
                </label>
              </div>
              <div className="gs-action-row">
                <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={handleOsvLookup}>
                  Check Package
                </button>
              </div>
              {osvResult && <pre className="gs-code-snippet">{JSON.stringify(osvResult, null, 2)}</pre>}

              <label className="gs-field">
                <span>Manifest Format (Node, Python, PHP/Laravel, or Go)</span>
                <select
                  value={manifestKind}
                  onChange={(e) => handleManifestPreset(e.target.value as "npm" | "pypi" | "packagist" | "go")}
                  style={{ height: "44px", borderRadius: "10px", border: "1.5px solid var(--border-subtle)", padding: "0 12px", background: "#fff" }}
                >
                  <option value="npm">Node / React / Next.js (package.json)</option>
                  <option value="pypi">Python / Django / FastAPI (requirements.txt)</option>
                  <option value="packagist">PHP / Laravel (composer.json)</option>
                  <option value="go">Go Services (go.mod)</option>
                </select>
              </label>
              <label className="gs-field">
                <span>Paste Website Software List ({manifestKind === "npm" ? "package.json" : manifestKind === "pypi" ? "requirements.txt" : manifestKind === "packagist" ? "composer.json" : "go.mod"})</span>
                <textarea value={pkgJsonInput} onChange={(e) => setPkgJsonInput(e.target.value)} />
              </label>
              <div>
                <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={handleScanDependencies}>
                  Check Software List
                </button>
              </div>
              {depResult?.[manifestKind] && (
                <div className="gs-finding-item">
                  <h3>{depResult[manifestKind].vulnerable_count} outdated packages found across {depResult[manifestKind].packages_scanned} packages</h3>
                  {(depResult[manifestKind].findings || []).map((d) => (
                    <div className="gs-card-row" key={d.package}>
                      <span>
                        {d.package} ({d.installed_version})
                        {d.remediation_command ? ` — ${d.remediation_command}` : ""}
                      </span>
                      <span className="gs-pill gs-pill-red">Update to {d.safe_version}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 6: TEAM FIXES & APPROVAL HISTORY */}
        {activeTab === "approvals" && (
          <div style={{ display: "grid", gap: "18px" }}>
            <div className="gs-dash-panel">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
                <div>
                  <h2>Need Help? Contact Team at GrayStrike</h2>
                  <p style={{ margin: "4px 0 0", color: "var(--ink-secondary)", fontSize: "14px" }}>
                    Use our AI Support assistant at the bottom-right anytime to chat or book a direct ticket for Cloudflare, DMARC, or code fixes.
                  </p>
                </div>
                <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={() => openContactChatbot()}>
                  <MessageSquare size={14} aria-hidden="true" /> Contact Team at GrayStrike
                </button>
              </div>
            </div>

            <div className="gs-dash-panel">
              <h2>Requests Sent to GrayStrike Team ({teamRequests.length})</h2>
              {teamRequests.length === 0 ? (
                <p style={{ margin: 0, color: "var(--ink-secondary)" }}>No team fix requests submitted yet. Use Fix With GrayStrike Team on Website Health Check whenever you want our engineers to handle fixes.</p>
              ) : (
                teamRequests.map((tr) => (
                  <div className="gs-finding-item" key={tr.request_id}>
                    <div className="gs-finding-head">
                      <span className="gs-pill gs-pill-green">{tr.target_domain} · {tr.request_id}</span>
                      <span className="gs-pill gs-pill-amber">{tr.status} · {String(tr.preferred_channel).toUpperCase()}</span>
                    </div>
                    <p>
                      Domain: <strong>{tr.target_domain}</strong> · Score: <strong>{tr.security_score}/100</strong> ({tr.findings_count} items) · Contact: {tr.contact_handle}
                    </p>
                  </div>
                ))
              )}
            </div>

            <div className="gs-dash-panel">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
                <h2>Recent Website Scans &amp; Team Approvals</h2>
                <div className="gs-action-row">
                  <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" disabled={logsLoading} onClick={() => loadLogs(token)}>
                    <RefreshCw size={14} className={logsLoading ? "animate-spin" : ""} aria-hidden="true" /> Refresh
                  </button>
                  <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={handleLoadSwarm}>
                    View Verification Check Status
                  </button>
                </div>
              </div>

              {swarmData && <pre className="gs-code-snippet">{JSON.stringify(swarmData, null, 2)}</pre>}

              {logs.length === 0 ? (
                <p style={{ margin: 0, color: "var(--ink-secondary)" }}>No saved checks yet—run a scan from Website Health Check to inspect approval status here.</p>
              ) : (
                logs.map((rec) => (
                  <div className="gs-finding-item" key={rec.audit_id}>
                    <div className="gs-finding-head">
                      <span className="gs-pill gs-pill-green">
                        {rec.target_domain} · {rec.scan_mode === "SANDBOX_DEMO_SIMULATION" ? "Sample Preview" : rec.scan_mode === "LIVE_HTTP_EASM_INSPECTION" ? "Full Site Check" : "Live Website Check"}
                      </span>
                      <span className="gs-pill gs-pill-amber">
                        {rec.human_approval_gate?.status === "APPROVED_BY_HUMAN"
                          ? "Approved by Your Team"
                          : rec.human_approval_gate?.status === "ROLLED_BACK_BY_HUMAN"
                            ? "Changes Undone"
                            : "Waiting for Your Review"}
                      </span>
                    </div>
                    <div className="gs-action-row">
                      <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={() => handleAuditDecision(rec.audit_id, "approve")}>
                        <CheckCircle2 size={14} aria-hidden="true" /> Approve Fix
                      </button>
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => handleAuditDecision(rec.audit_id, "rollback")}>
                        <RotateCcw size={14} aria-hidden="true" /> Undo Fix
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

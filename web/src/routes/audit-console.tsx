import { useCallback, useEffect, useState, type FormEvent } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowLeft,
  CheckCircle2,
  LockKeyhole,
  LogOut,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";

import { Button } from "@/components/ui/button";

const API_BASE = (import.meta.env["VITE_API_BASE_URL"] || "").replace(/\/$/, "");

type Z3VerdictItem = {
  cwe: string;
  z3_verdict: string;
  smt_verified: boolean;
};

type AgentAuditEntry = {
  cwe: string;
  proposal_id: string;
  votes: Record<string, string>;
  quorum_decision: string;
  timestamp: number;
};

type AuditLogRecord = {
  audit_id: string;
  timestamp: number;
  scan_mode: string;
  target_domain: string;
  status: string;
  findings_count: number;
  z3_verdicts: Z3VerdictItem[];
  agent_audit_log: AgentAuditEntry[];
  human_approval_gate: {
    status: string;
    reviewer?: string;
    requires_human_approval?: boolean;
    direct_merge_to_main_blocked?: boolean;
  };
};

type AuthenticatedUser = {
  id: string;
  email: string;
  full_name?: string;
  org_id?: string;
  org_name?: string;
  role?: string;
};

const TOKEN_STORAGE_KEY = "gs_access_token";
const USER_STORAGE_KEY = "gs_auth_user";

export const Route = createFileRoute("/audit-console")({
  head: () => ({
    meta: [
      { title: "GrayStrike — Authorized Agent Audit & Proof Console" },
      {
        name: "description",
        content:
          "Inspect evidence-based deterministic quorum votes, Z3 subset verification verdicts, and human approval gates.",
      },
    ],
  }),
  component: AuditConsolePage,
});

function AuditConsolePage() {
  const [token, setToken] = useState<string>(() => {
    if (typeof window === "undefined") return "";
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  });
  const [authUser, setAuthUser] = useState<AuthenticatedUser | null>(() => {
    if (typeof window === "undefined") return null;
    try {
      const raw = window.sessionStorage.getItem(USER_STORAGE_KEY);
      return raw ? (JSON.parse(raw) as AuthenticatedUser) : null;
    } catch {
      return null;
    }
  });
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [emailInput, setEmailInput] = useState("");
  const [passwordInput, setPasswordInput] = useState("");
  const [fullNameInput, setFullNameInput] = useState("");
  const [orgNameInput, setOrgNameInput] = useState("");
  const [authSubmitting, setAuthSubmitting] = useState(false);

  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const handleSignOut = useCallback(() => {
    setToken("");
    setAuthUser(null);
    setLogs([]);
    if (typeof window !== "undefined") {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      window.sessionStorage.removeItem(USER_STORAGE_KEY);
    }
  }, []);

  const fetchLogs = useCallback(async () => {
    if (!token) {
      setLogs([]);
      return;
    }
    setLoading(true);
    setErrorMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/logs?limit=20`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        handleSignOut();
        setErrorMsg("Session expired or unauthorized. Please sign in to access audit telemetry.");
        return;
      }
      if (!res.ok) {
        throw new Error(`Audit log endpoint returned status ${res.status}`);
      }
      const data = await res.json();
      setLogs(Array.isArray(data.logs) ? data.logs : []);
    } catch {
      setErrorMsg("Unable to fetch audit logs. Ensure the GrayStrike backend API is running.");
    } finally {
      setLoading(false);
    }
  }, [handleSignOut, token]);

  useEffect(() => {
    if (token) {
      fetchLogs();
    }
  }, [fetchLogs, token]);

  async function handleAuthSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAuthSubmitting(true);
    setErrorMsg("");
    try {
      let res: Response;
      if (authMode === "login") {
        const body = new URLSearchParams();
        body.set("username", emailInput.trim());
        body.set("password", passwordInput);
        res = await fetch(`${API_BASE}/api/v1/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: body.toString(),
        });
      } else {
        res = await fetch(`${API_BASE}/api/v1/auth/register`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: emailInput.trim(),
            password: passwordInput,
            full_name: fullNameInput.trim() || "Security Lead",
            org_name: orgNameInput.trim() || "Workspace Team",
          }),
        });
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.access_token) {
        setErrorMsg(typeof data?.detail === "string" ? data.detail : "Authentication failed.");
        return;
      }
      setToken(data.access_token);
      setAuthUser(data.user || null);
      if (typeof window !== "undefined") {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
        if (data.user) {
          window.sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data.user));
        }
      }
    } catch {
      setErrorMsg("Could not reach the authentication server.");
    } finally {
      setAuthSubmitting(false);
    }
  }

  async function submitDecision(auditId: string, decision: "approve" | "rollback") {
    if (!token) return;
    setUpdatingId(auditId);
    setErrorMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/${auditId}/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ decision, reviewer: authUser?.email || "authenticated.reviewer" }),
      });
      if (res.status === 401) {
        handleSignOut();
        setErrorMsg("Session expired. Sign in again to approve or roll back patches.");
        return;
      }
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setErrorMsg(typeof err?.detail === "string" ? err.detail : `Action denied (status ${res.status}).`);
        return;
      }
      const updated = await res.json();
      setLogs((prev) => prev.map((item) => (item.audit_id === auditId ? updated : item)));
    } finally {
      setUpdatingId(null);
    }
  }

  return (
    <main id="audit-console-root" className="audit-console-page">
      <header className="site-header">
        <div className="site-header-inner">
          <Link className="brand" to="/" aria-label="GrayStrike home">
            <span className="brand-mark"><Shield aria-hidden="true" /></span>
            <span>Gray<span className="brand-name-accent">Strike</span></span>
          </Link>

          <nav className="desktop-nav" aria-label="Console navigation">
            <Link to="/">Executive Overview</Link>
            <a href="#audit-records">Audit Telemetry</a>
          </nav>

          <div className="header-cta">
            <Button asChild variant="outline" size="sm" className="header-start">
              <Link to="/">
                <ArrowLeft aria-hidden="true" /> Back to home
              </Link>
            </Button>
          </div>
        </div>
      </header>

      <section className="section-pad console-section" id="audit-records">
        <div className="page-width">
          <div className="console-header">
            <div>
              <span className="section-kicker"><span /> AUTHORIZED TECHNICAL CONSOLE</span>
              <h1>Agent Audit Logs &amp; Verification Evidence</h1>
              <p className="console-subtitle">
                Inspect scan modes, Z3 subset verification verdicts, evidence-based evaluator quorum votes, and human approval gates.
              </p>
            </div>
            <div className="console-controls">
              {token ? (
                <>
                  <div className="reviewer-field">
                    <span>Signed-In Reviewer ({authUser?.role || "member"})</span>
                    <input type="text" value={authUser?.email || "Authenticated"} readOnly />
                  </div>
                  <Button type="button" onClick={fetchLogs} className="button-blue" disabled={loading}>
                    <RefreshCw className={loading ? "animate-spin" : ""} aria-hidden="true" />
                    Refresh Logs
                  </Button>
                  <Button type="button" variant="outline" onClick={handleSignOut}>
                    <LogOut aria-hidden="true" /> Sign out
                  </Button>
                </>
              ) : (
                <span className="severity-pill severity-medium">
                  <LockKeyhole aria-hidden="true" /> Sign in required
                </span>
              )}
            </div>
          </div>

          {errorMsg && <p className="scan-feedback">{errorMsg}</p>}

          {!token && (
            <form className="console-record-card" onSubmit={handleAuthSubmit}>
              <div className="console-record-top">
                <div>
                  <span className="section-kicker"><span /> TENANT ACCESS CONTROL</span>
                  <h2>{authMode === "login" ? "Sign in to Audit Console" : "Create Workspace Reviewer Account"}</h2>
                  <p className="finding-location">
                    Audit logs and patch approval gates are tenant-isolated and require an authorized JWT session.
                  </p>
                </div>
                <div className="console-decision-actions">
                  <Button
                    type="button"
                    size="sm"
                    variant={authMode === "login" ? "default" : "outline"}
                    onClick={() => setAuthMode("login")}
                  >
                    Sign in
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant={authMode === "register" ? "default" : "outline"}
                    onClick={() => setAuthMode("register")}
                  >
                    Register workspace
                  </Button>
                </div>
              </div>
              <div className="console-panels-grid">
                <label className="reviewer-field">
                  <span>Work Email</span>
                  <input
                    type="email"
                    required
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    placeholder="security@company.com"
                  />
                </label>
                <label className="reviewer-field">
                  <span>Password (min 8 chars)</span>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="••••••••"
                  />
                </label>
                {authMode === "register" && (
                  <>
                    <label className="reviewer-field">
                      <span>Full Name</span>
                      <input
                        type="text"
                        required
                        value={fullNameInput}
                        onChange={(e) => setFullNameInput(e.target.value)}
                        placeholder="Anas Raja"
                      />
                    </label>
                    <label className="reviewer-field">
                      <span>Organization Name</span>
                      <input
                        type="text"
                        required
                        value={orgNameInput}
                        onChange={(e) => setOrgNameInput(e.target.value)}
                        placeholder="Anas Technology"
                      />
                    </label>
                  </>
                )}
              </div>
              <div>
                <Button type="submit" className="button-blue" disabled={authSubmitting}>
                  {authSubmitting ? "Authenticating..." : authMode === "login" ? "Unlock Audit Console" : "Create & Sign In"}
                </Button>
              </div>
            </form>
          )}

          {token && !loading && logs.length === 0 && !errorMsg && (
            <div className="console-empty-card">
              <ShieldCheck aria-hidden="true" />
              <h2>No audit telemetry recorded yet</h2>
              <p>
                Run a URL scan from the <Link to="/">landing page</Link> to inspect live Z3 verdicts,
                multi-agent voting consensus, and human-approval gates here.
              </p>
            </div>
          )}

          <div className="console-records-list">
            {logs.map((record) => {
              const gateStatus = record.human_approval_gate?.status || "AWAITING_HUMAN_APPROVAL";
              return (
                <article className="console-record-card" key={record.audit_id}>
                  <div className="console-record-top">
                    <div>
                      <div className="console-badges">
                        <span className="finding-cwe">{record.audit_id}</span>
                        <span className="severity-pill severity-low">{record.scan_mode}</span>
                        <span
                          className={`severity-pill ${
                            gateStatus === "APPROVED_BY_HUMAN"
                              ? "severity-low"
                              : gateStatus === "ROLLED_BACK_BY_HUMAN"
                                ? "severity-critical"
                                : "severity-medium"
                          }`}
                        >
                          {gateStatus}
                        </span>
                      </div>
                      <h2>{record.target_domain || "Unknown Target"}</h2>
                      <p className="finding-location">
                        {new Date(record.timestamp * 1000).toLocaleString()} · {record.findings_count} findings · Status:{" "}
                        {record.status}
                      </p>
                    </div>

                    <div className="console-decision-actions">
                      <Button
                        type="button"
                        size="sm"
                        className="button-blue"
                        disabled={updatingId === record.audit_id}
                        onClick={() => submitDecision(record.audit_id, "approve")}
                      >
                        <CheckCircle2 aria-hidden="true" /> Approve Fix
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={updatingId === record.audit_id}
                        onClick={() => submitDecision(record.audit_id, "rollback")}
                      >
                        <RotateCcw aria-hidden="true" /> Rollback
                      </Button>
                    </div>
                  </div>

                  <div className="console-panels-grid">
                    <div className="console-subpanel">
                      <h3>
                        <ShieldAlert aria-hidden="true" /> Z3 Subset Verification Verdicts
                      </h3>
                      {record.z3_verdicts.length === 0 ? (
                        <p className="finding-location">No findings evaluated.</p>
                      ) : (
                        <ul className="console-list">
                          {record.z3_verdicts.map((zv, idx) => (
                            <li key={`${zv.cwe}-${idx}`}>
                              <span className="finding-cwe">{zv.cwe}</span>
                              <span className={zv.smt_verified ? "finding-verified" : "finding-cwe"}>
                                {zv.z3_verdict}
                              </span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="console-subpanel">
                      <h3>
                        <Users aria-hidden="true" /> Deterministic Evaluator Quorum Votes
                      </h3>
                      {record.agent_audit_log.length === 0 ? (
                        <p className="finding-location">No agent deliberation entries.</p>
                      ) : (
                        <ul className="console-list">
                          {record.agent_audit_log.map((entry, idx) => (
                            <li key={`${entry.proposal_id}-${idx}`}>
                              <div>
                                <strong>{entry.cwe}</strong> · {entry.quorum_decision}
                                <div className="finding-location">
                                  {Object.entries(entry.votes)
                                    .map(([agent, vote]) => `${agent}: ${vote}`)
                                    .join(" | ")}
                                </div>
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        </div>
      </section>
    </main>
  );
}

"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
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

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");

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

export default function AuditConsolePage() {
  const [token, setToken] = useState<string>("");
  const [authUser, setAuthUser] = useState<AuthenticatedUser | null>(null);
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

  useEffect(() => {
    if (typeof window === "undefined") return;
    const savedToken = window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
    if (savedToken) setToken(savedToken);
    try {
      const rawUser = window.sessionStorage.getItem(USER_STORAGE_KEY);
      if (rawUser) setAuthUser(JSON.parse(rawUser) as AuthenticatedUser);
    } catch {
      // ignore corrupted session entry
    }
  }, []);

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
        setErrorMsg("Session expired. Sign in again to access team approvals.");
        return;
      }
      if (!res.ok) {
        throw new Error(`Audit log endpoint returned ${res.status}`);
      }
      const data = await res.json();
      setLogs(Array.isArray(data.logs) ? data.logs : []);
    } catch {
      setErrorMsg("Unable to load audit logs. Ensure the GrayStrike backend API is running.");
    } finally {
      setLoading(false);
    }
  }, [handleSignOut, token]);

  useEffect(() => {
    if (token) fetchLogs();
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
    <main>
      <header className="gs-header-wrap">
        <div className="gs-container">
          <nav className="gs-nav" aria-label="Console navigation">
            <Link className="gs-brand" href="/">
              <span className="gs-brand-mark">
                <Shield size={18} aria-hidden="true" />
              </span>
              <span>GrayStrike · Team Approvals</span>
            </Link>

            <div className="gs-nav-actions">
              <Link href="/" className="gs-btn gs-btn-dark-outline gs-btn-sm">
                <ArrowLeft size={15} aria-hidden="true" /> Back to Home
              </Link>
            </div>
          </nav>
        </div>
      </header>

      <section className="gs-console-shell">
        <div className="gs-container">
          <div className="gs-score-box" style={{ marginBottom: "20px" }}>
            <div>
              <span className="gs-kicker-dark">AUTHORIZED REVIEW CONSOLE</span>
              <h1 style={{ margin: "4px 0", fontSize: "28px", fontWeight: 800, color: "var(--teal-deep)" }}>
                Team Approval &amp; Audit History
              </h1>
              <p style={{ margin: 0, fontSize: "15.5px", color: "var(--ink-secondary)" }}>
                Review proposed security fixes, evaluator votes, and approve or roll back updates safely.
              </p>
            </div>

            <div className="gs-action-row">
              {token ? (
                <>
                  <span className="gs-pill gs-pill-green">
                    Signed in: {authUser?.email || "Reviewer"} ({authUser?.role || "member"})
                  </span>
                  <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={loading} onClick={fetchLogs}>
                    <RefreshCw size={15} className={loading ? "animate-spin" : ""} aria-hidden="true" /> Refresh Logs
                  </button>
                  <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={handleSignOut}>
                    <LogOut size={15} aria-hidden="true" /> Sign out
                  </button>
                </>
              ) : (
                <span className="gs-pill gs-pill-amber">
                  <LockKeyhole size={14} aria-hidden="true" /> Sign in required
                </span>
              )}
            </div>
          </div>

          {errorMsg && <p className="gs-feedback" style={{ marginBottom: "14px" }}>{errorMsg}</p>}

          {!token && (
            <form className="gs-console-panel" onSubmit={handleAuthSubmit}>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 800 }}>
                    {authMode === "login" ? "Sign in to review changes" : "Create workspace reviewer account"}
                  </h2>
                  <p style={{ margin: "4px 0 0", fontSize: "14.5px", color: "var(--ink-secondary)" }}>
                    Approvals and rollbacks are isolated to your organization session.
                  </p>
                </div>
                <div className="gs-action-row">
                  <button
                    type="button"
                    className={`gs-btn gs-btn-sm ${authMode === "login" ? "gs-btn-primary" : "gs-btn-light-outline"}`}
                    onClick={() => setAuthMode("login")}
                  >
                    Sign in
                  </button>
                  <button
                    type="button"
                    className={`gs-btn gs-btn-sm ${authMode === "register" ? "gs-btn-primary" : "gs-btn-light-outline"}`}
                    onClick={() => setAuthMode("register")}
                  >
                    Register workspace
                  </button>
                </div>
              </div>

              <div className="gs-console-grid">
                <label className="gs-field">
                  <span>Work Email</span>
                  <input
                    type="email"
                    required
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    placeholder="security@company.com"
                  />
                </label>
                <label className="gs-field">
                  <span>Password (min 8 characters)</span>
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
                    <label className="gs-field">
                      <span>Full Name</span>
                      <input
                        type="text"
                        required
                        value={fullNameInput}
                        onChange={(e) => setFullNameInput(e.target.value)}
                        placeholder="Anas Raja"
                      />
                    </label>
                    <label className="gs-field">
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
                <button type="submit" className="gs-btn gs-btn-primary" disabled={authSubmitting}>
                  {authSubmitting ? "Authenticating..." : authMode === "login" ? "Sign in to Console" : "Create Account & Sign In"}
                </button>
              </div>
            </form>
          )}

          {token && !loading && logs.length === 0 && !errorMsg && (
            <div className="gs-console-panel" style={{ textAlign: "center", alignItems: "center", padding: "48px 24px" }}>
              <ShieldCheck size={32} color="var(--emerald-text)" aria-hidden="true" />
              <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 800 }}>No audit telemetry recorded yet</h2>
              <p style={{ margin: 0, fontSize: "15px", color: "var(--ink-secondary)" }}>
                Run a website check from the <Link href="/" className="gs-text-link">homepage</Link> to inspect approvals here.
              </p>
            </div>
          )}

          {logs.map((record) => {
            const gateStatus = record.human_approval_gate?.status || "AWAITING_HUMAN_APPROVAL";
            const gatePill =
              gateStatus === "APPROVED_BY_HUMAN"
                ? "gs-pill-green"
                : gateStatus === "ROLLED_BACK_BY_HUMAN"
                  ? "gs-pill-red"
                  : "gs-pill-amber";

            return (
              <article className="gs-console-panel" key={record.audit_id}>
                <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                  <div>
                    <div className="gs-action-row" style={{ marginBottom: "6px" }}>
                      <span className="gs-pill gs-pill-green">{record.scan_mode}</span>
                      <span className={`gs-pill ${gatePill}`}>{gateStatus}</span>
                    </div>
                    <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 800 }}>
                      {record.target_domain || "Target Domain"}
                    </h2>
                    <p style={{ margin: "2px 0 0", fontSize: "14px", color: "var(--ink-muted)" }}>
                      {new Date(record.timestamp * 1000).toLocaleString()} · {record.findings_count} items · Status: {record.status}
                    </p>
                  </div>

                  <div className="gs-action-row">
                    <button
                      type="button"
                      className="gs-btn gs-btn-primary gs-btn-sm"
                      disabled={updatingId === record.audit_id}
                      onClick={() => submitDecision(record.audit_id, "approve")}
                    >
                      <CheckCircle2 size={15} aria-hidden="true" /> Approve Fix
                    </button>
                    <button
                      type="button"
                      className="gs-btn gs-btn-light-outline gs-btn-sm"
                      disabled={updatingId === record.audit_id}
                      onClick={() => submitDecision(record.audit_id, "rollback")}
                    >
                      <RotateCcw size={15} aria-hidden="true" /> Rollback
                    </button>
                  </div>
                </div>

                <div className="gs-console-grid">
                  <div className="gs-finding-item" style={{ background: "var(--bg-sand)" }}>
                    <h3 style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <ShieldAlert size={16} aria-hidden="true" /> Verification Checks
                    </h3>
                    {record.z3_verdicts.length === 0 ? (
                      <p>No items recorded.</p>
                    ) : (
                      record.z3_verdicts.map((zv, idx) => (
                        <div className="gs-card-row" key={`${zv.cwe}-${idx}`}>
                          <span>{zv.cwe}</span>
                          <span className={`gs-pill ${zv.smt_verified ? "gs-pill-green" : "gs-pill-amber"}`}>
                            {zv.z3_verdict}
                          </span>
                        </div>
                      ))
                    )}
                  </div>

                  <div className="gs-finding-item" style={{ background: "var(--bg-sand)" }}>
                    <h3 style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <Users size={16} aria-hidden="true" /> Evaluator Quorum Votes
                    </h3>
                    {record.agent_audit_log.length === 0 ? (
                      <p>No agent deliberation entries.</p>
                    ) : (
                      record.agent_audit_log.map((entry, idx) => (
                        <div className="gs-card-row" key={`${entry.proposal_id}-${idx}`}>
                          <span>
                            <strong>{entry.cwe}</strong> · {entry.quorum_decision}
                          </span>
                          <span style={{ fontSize: "12.5px", color: "var(--ink-muted)" }}>
                            {Object.entries(entry.votes)
                              .map(([a, v]) => `${a}: ${v}`)
                              .join(" | ")}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </section>
    </main>
  );
}

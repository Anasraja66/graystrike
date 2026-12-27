"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  CheckCircle2,
  Loader2,
  LogOut,
  RefreshCw,
  Shield,
  ShieldAlert,
  Ticket,
  Users,
} from "lucide-react";

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_KEY = "gs_access_token";
const USER_KEY = "gs_auth_user";

type AdminOverview = {
  total_users: number;
  verified_users: number;
  active_users: number;
  total_audits: number;
  total_tickets: number;
  open_tickets: number;
  issued_guard_keys: number;
  active_monitors: number;
  guard_firewall_telemetry?: {
    total_evaluated: number;
    total_blocked: number;
    avg_latency_ms: number;
  };
};

type AdminUserItem = {
  id: string;
  email: string;
  full_name?: string;
  org_name?: string;
  role?: string;
  is_active: boolean;
  is_verified: boolean;
  is_superadmin: boolean;
  created_at?: string;
};

type AdminTicketItem = {
  request_id: string;
  requester_email: string;
  target_domain: string;
  subject?: string;
  notes?: string;
  admin_note?: string;
  security_score?: number;
  preferred_channel: string;
  contact_handle: string;
  status: string;
  created_at: number;
};

type AdminActivityPayload = {
  audits: Array<{
    audit_id: string;
    timestamp: number;
    target_domain: string;
    scan_mode: string;
    security_score?: number;
    findings_count: number;
    status: string;
  }>;
  guard_keys: Array<{
    key_id: string;
    label: string;
    key_prefix: string;
    revoked: boolean;
    created_by?: string;
  }>;
};

export default function AdminConsoleView() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [ownerEmail, setOwnerEmail] = useState("");
  const [hydrated, setHydrated] = useState(false);
  const [loading, setLoading] = useState(false);
  const [accessDenied, setAccessDenied] = useState("");

  const [tab, setTab] = useState<"tickets" | "users" | "activity">("tickets");
  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [tickets, setTickets] = useState<AdminTicketItem[]>([]);
  const [activity, setActivity] = useState<AdminActivityPayload | null>(null);

  // Book ticket form
  const [tktEmail, setTktEmail] = useState("");
  const [tktDomain, setTktDomain] = useState("");
  const [tktSubject, setTktSubject] = useState("");
  const [tktChannel, setTktChannel] = useState<"email" | "whatsapp" | "call">("email");
  const [tktNotes, setTktNotes] = useState("");
  const [tktSaving, setTktSaving] = useState(false);
  const [tktMsg, setTktMsg] = useState("");

  const loadAllAdminData = useCallback(async (authTok: string) => {
    setLoading(true);
    setAccessDenied("");
    try {
      const hdrs = { Authorization: `Bearer ${authTok}` };
      const [ovRes, usrRes, tktRes, actRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/admin/overview`, { headers: hdrs }),
        fetch(`${API_BASE}/api/v1/admin/users`, { headers: hdrs }),
        fetch(`${API_BASE}/api/v1/admin/tickets`, { headers: hdrs }),
        fetch(`${API_BASE}/api/v1/admin/activity`, { headers: hdrs }),
      ]);
      if (ovRes.status === 401 || ovRes.status === 403) {
        setAccessDenied("Owner Admin privileges required. Sign in with the verified platform owner email.");
        return;
      }
      if (ovRes.ok) setOverview(await ovRes.json());
      if (usrRes.ok) {
        const uData = await usrRes.json();
        setUsers(uData.users || []);
      }
      if (tktRes.ok) {
        const tData = await tktRes.json();
        setTickets(tData.tickets || []);
      }
      if (actRes.ok) setActivity(await actRes.json());
    } catch {
      setAccessDenied("Could not reach the GrayStrike Admin API.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const savedTok = window.sessionStorage.getItem(TOKEN_KEY) || "";
    const savedUsrRaw = window.sessionStorage.getItem(USER_KEY) || "";
    if (savedUsrRaw) {
      try {
        const parsed = JSON.parse(savedUsrRaw) as { email?: string };
        setOwnerEmail(parsed.email || "");
      } catch {
        // ignore
      }
    }
    setToken(savedTok);
    setHydrated(true);
    if (savedTok) {
      void loadAllAdminData(savedTok);
    }
  }, [loadAllAdminData]);

  const handleBookTicket = async (e: FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setTktSaving(true);
    setTktMsg("");
    try {
      const resp = await fetch(`${API_BASE}/api/v1/admin/tickets`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          requester_email: tktEmail.trim(),
          target_domain: tktDomain.trim() || "platform",
          subject: tktSubject.trim(),
          preferred_channel: tktChannel,
          notes: tktNotes.trim(),
        }),
      });
      if (resp.ok) {
        setTktMsg("Ticket booked cleanly.");
        setTktEmail("");
        setTktDomain("");
        setTktSubject("");
        setTktNotes("");
        await loadAllAdminData(token);
      } else {
        setTktMsg(`Could not book ticket (HTTP ${resp.status}).`);
      }
    } finally {
      setTktSaving(false);
    }
  };

  const handleUpdateTicketStatus = async (requestId: string, nextStatus: "REQUESTED" | "IN_PROGRESS" | "RESOLVED") => {
    if (!token) return;
    const resp = await fetch(`${API_BASE}/api/v1/admin/tickets/${requestId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ status: nextStatus }),
    });
    if (resp.ok) {
      await loadAllAdminData(token);
    }
  };

  const handleToggleUser = async (userId: string, nextActive: boolean) => {
    if (!token) return;
    const resp = await fetch(`${API_BASE}/api/v1/admin/users/${userId}/status`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ is_active: nextActive }),
    });
    if (resp.ok) {
      await loadAllAdminData(token);
    }
  };

  const handleSignOut = () => {
    if (typeof window !== "undefined") {
      window.sessionStorage.removeItem(TOKEN_KEY);
      window.sessionStorage.removeItem(USER_KEY);
    }
    router.push("/login");
  };

  if (!hydrated) {
    return (
      <main className="gs-console-shell">
        <div className="gs-container">
          <div className="gs-console-panel">
            <h1>Loading Owner Admin Console...</h1>
          </div>
        </div>
      </main>
    );
  }

  if (!token || accessDenied) {
    return (
      <main className="gs-console-shell">
        <div className="gs-container">
          <div className="gs-console-panel">
            <h1>Sign in as Platform Owner to open Admin Console</h1>
            <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
              {accessDenied || "Verify your owner account with Email OTP to manage registered users, booked support tickets, and platform-wide activity."}
            </p>
            <div className="gs-action-row">
              <Link href="/login" className="gs-btn gs-btn-primary">
                Sign In With Email Code
              </Link>
              <Link href="/dashboard" className="gs-btn gs-btn-light-outline">
                Open User Dashboard
              </Link>
            </div>
          </div>
        </div>
      </main>
    );
  }

  return (
    <div className="gs-dash-shell">
      <aside className="gs-dash-sidebar" aria-label="Owner admin navigation">
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          <Link className="gs-brand" href="/">
            <Shield size={24} color="#00eb6e" aria-hidden="true" />
            <span>graystrike admin</span>
          </Link>

          <div className="gs-dash-org">
            <strong>Platform Owner HQ</strong>
            <span>{ownerEmail || "Owner Admin"}</span>
            <div style={{ marginTop: "8px" }}>
              <span className="gs-pill gs-pill-green">SUPERADMIN</span>
            </div>
          </div>

          <nav className="gs-dash-nav">
            <button type="button" className={`gs-dash-tab${tab === "tickets" ? " gs-dash-tab-active" : ""}`} onClick={() => setTab("tickets")}>
              <Ticket size={17} aria-hidden="true" />
              <span>Tickets &amp; Booking</span>
            </button>
            <button type="button" className={`gs-dash-tab${tab === "users" ? " gs-dash-tab-active" : ""}`} onClick={() => setTab("users")}>
              <Users size={17} aria-hidden="true" />
              <span>Users &amp; Accounts</span>
            </button>
            <button type="button" className={`gs-dash-tab${tab === "activity" ? " gs-dash-tab-active" : ""}`} onClick={() => setTab("activity")}>
              <Activity size={17} aria-hidden="true" />
              <span>Platform Activity</span>
            </button>
          </nav>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <Link href="/dashboard" className="gs-btn gs-btn-dark-outline gs-btn-sm">
            User Workspace
          </Link>
          <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={handleSignOut}>
            <LogOut size={15} aria-hidden="true" /> Sign Out
          </button>
        </div>
      </aside>

      <main className="gs-dash-main">
        <div className="gs-dash-topbar">
          <div>
            <h1>Owner Admin Control Center</h1>
            <p>Full visibility into customer accounts, booked support tickets, website scans, and AI firewall activity.</p>
          </div>
          <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={loading} onClick={() => loadAllAdminData(token)}>
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} aria-hidden="true" /> Refresh Platform Data
          </button>
        </div>

        <div className="gs-dash-kpi-grid">
          <div className="gs-kpi-card">
            <span>Registered Users</span>
            <strong>{overview?.total_users ?? 0} ({overview?.verified_users ?? 0} Verified)</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Support Tickets</span>
            <strong>{overview?.open_tickets ?? 0} Open / {overview?.total_tickets ?? 0}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Platform Audits Run</span>
            <strong>{overview?.total_audits ?? 0}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Guard Keys &amp; Monitors</span>
            <strong>{overview?.issued_guard_keys ?? 0} Keys · {overview?.active_monitors ?? 0} 24/7</strong>
          </div>
        </div>

        {tab === "tickets" && (
          <div style={{ display: "grid", gap: "18px" }}>
            <form className="gs-dash-panel" onSubmit={handleBookTicket}>
              <h2>Book Support or Remediation Ticket</h2>
              <div className="gs-grid-split">
                <label className="gs-field">
                  <span>Customer / Requester Email *</span>
                  <input type="email" required value={tktEmail} onChange={(e) => setTktEmail(e.target.value)} placeholder="client@company.co.uk" />
                </label>
                <label className="gs-field">
                  <span>Target Domain</span>
                  <input type="text" value={tktDomain} onChange={(e) => setTktDomain(e.target.value)} placeholder="elixlumi.com" />
                </label>
              </div>
              <div className="gs-grid-split">
                <label className="gs-field">
                  <span>Ticket Subject *</span>
                  <input type="text" required value={tktSubject} onChange={(e) => setTktSubject(e.target.value)} placeholder="Configure Cloudflare WAF & DMARC DNS" />
                </label>
                <label className="gs-field">
                  <span>Preferred Contact Channel</span>
                  <select value={tktChannel} onChange={(e) => setTktChannel(e.target.value as "email" | "whatsapp" | "call")}>
                    <option value="email">Email</option>
                    <option value="whatsapp">WhatsApp</option>
                    <option value="call">Phone Call</option>
                  </select>
                </label>
              </div>
              <label className="gs-field">
                <span>Details / Client Notes</span>
                <textarea rows={3} value={tktNotes} onChange={(e) => setTktNotes(e.target.value)} placeholder="Describe issue, hosting access, or deadline..." />
              </label>
              <div className="gs-action-row" style={{ alignItems: "center" }}>
                <button type="submit" className="gs-btn gs-btn-primary gs-btn-sm" disabled={tktSaving}>
                  {tktSaving ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Ticket size={14} aria-hidden="true" />}
                  Book Ticket
                </button>
                {tktMsg && <span style={{ fontSize: "13px", color: "#04783a", fontWeight: 600 }}>{tktMsg}</span>}
              </div>
            </form>

            <div className="gs-dash-panel">
              <h2>All Platform Tickets ({tickets.length})</h2>
              {tickets.length === 0 ? (
                <p style={{ margin: 0, color: "var(--ink-secondary)" }}>No tickets booked yet.</p>
              ) : (
                tickets.map((t) => (
                  <div className="gs-finding-item" key={t.request_id}>
                    <div className="gs-finding-head">
                      <span className="gs-pill gs-pill-green">{t.request_id} · {t.target_domain}</span>
                      <span className="gs-pill gs-pill-amber">{t.status} · {String(t.preferred_channel).toUpperCase()}</span>
                    </div>
                    <h3>{t.subject || `Website Fix Request for ${t.target_domain}`}</h3>
                    <p>
                      Requester: <strong>{t.requester_email}</strong> · Contact: {t.contact_handle} {t.notes ? `· ${t.notes}` : ""}
                    </p>
                    <div className="gs-action-row">
                      <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => handleUpdateTicketStatus(t.request_id, "IN_PROGRESS")}>
                        Mark In Progress
                      </button>
                      <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={() => handleUpdateTicketStatus(t.request_id, "RESOLVED")}>
                        <CheckCircle2 size={14} aria-hidden="true" /> Mark Resolved
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {tab === "users" && (
          <div className="gs-dash-panel">
            <h2>Registered Users &amp; Organizations ({users.length})</h2>
            {users.map((u) => (
              <div className="gs-finding-item" key={u.id}>
                <div className="gs-finding-head">
                  <span>
                    <strong>{u.email}</strong> {u.org_name ? `(${u.org_name})` : ""}
                  </span>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                    <span className={`gs-pill ${u.is_verified ? "gs-pill-green" : "gs-pill-amber"}`}>
                      {u.is_verified ? "Email OTP Verified" : "Pending OTP"}
                    </span>
                    <span className={`gs-pill ${u.is_active ? "gs-pill-green" : "gs-pill-red"}`}>
                      {u.is_active ? "Active" : "Suspended"}
                    </span>
                    {u.is_superadmin && <span className="gs-pill gs-pill-green">OWNER</span>}
                  </div>
                </div>
                {!u.is_superadmin && (
                  <div className="gs-action-row">
                    <button
                      type="button"
                      className="gs-btn gs-btn-light-outline gs-btn-sm"
                      onClick={() => handleToggleUser(u.id, !u.is_active)}
                    >
                      {u.is_active ? <ShieldAlert size={14} aria-hidden="true" /> : <CheckCircle2 size={14} aria-hidden="true" />}
                      {u.is_active ? "Suspend Account" : "Activate Account"}
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {tab === "activity" && (
          <div style={{ display: "grid", gap: "18px" }}>
            <div className="gs-dash-panel">
              <h2>Recent Platform Website Audits ({activity?.audits?.length ?? 0})</h2>
              {(activity?.audits || []).map((a) => (
                <div className="gs-finding-item" key={a.audit_id}>
                  <div className="gs-finding-head">
                    <span className="gs-pill gs-pill-green">{a.target_domain} · {a.scan_mode}</span>
                    <span className="gs-pill gs-pill-amber">Score: {a.security_score ?? 0}/100 · {a.findings_count} findings</span>
                  </div>
                  <p>Status: <strong>{a.status}</strong> · Org: {a.audit_id}</p>
                </div>
              ))}
            </div>

            <div className="gs-dash-panel">
              <h2>Issued Guard API Keys ({activity?.guard_keys?.length ?? 0})</h2>
              {(activity?.guard_keys || []).map((k) => (
                <div className="gs-finding-item" key={k.key_id}>
                  <div className="gs-finding-head">
                    <span><strong>{k.label}</strong> · <code>{k.key_prefix}</code></span>
                    <span className={`gs-pill ${k.revoked ? "gs-pill-red" : "gs-pill-green"}`}>
                      {k.revoked ? "Revoked" : "Active"}
                    </span>
                  </div>
                  <p>Issued by: {k.created_by || "workspace member"}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

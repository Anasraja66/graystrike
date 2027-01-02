"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  CheckCircle2,
  LogOut,
  Menu,
  RefreshCw,
  ShieldAlert,
  Ticket,
  Users,
  X,
} from "lucide-react";
import BrandLogo from "@/components/BrandLogo";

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
  auth_provider?: string;
  marketing_opt_in?: boolean;
  unsubscribed?: boolean;
  welcome_email_sent?: boolean;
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
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [tab, setTab] = useState<"tickets" | "users" | "activity">("tickets");
  const [ticketFilter, setTicketFilter] = useState<"ALL" | "OPEN" | "RESOLVED">("ALL");
  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [tickets, setTickets] = useState<AdminTicketItem[]>([]);
  const [activity, setActivity] = useState<AdminActivityPayload | null>(null);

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
        setAccessDenied("Owner Admin privileges required. Sign in with the platform owner account.");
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
    function exportMarketingCsv() {
    const eligible = users.filter((u) => u.marketing_opt_in && !u.unsubscribed);
    const rows = [
      ["Email", "Name", "Organization", "Auth Provider", "Welcome Email Sent", "Marketing Opt-In"],
      ...eligible.map((u) => [
        u.email,
        u.full_name || "",
        u.org_name || "",
        u.auth_provider || "email",
        u.welcome_email_sent ? "yes" : "no",
        "yes",
      ]),
    ];
    const csv = rows
      .map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(","))
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "graystrike-marketing-contacts.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
      <main className="gs-console-shell">
        <div className="gs-container">
          <div className="gs-console-panel">
            <h1>Loading Owner Admin CRM...</h1>
          </div>
        </div>
      </main>
    );
  }

  if (!token || accessDenied) {
    function exportMarketingCsv() {
    const eligible = users.filter((u) => u.marketing_opt_in && !u.unsubscribed);
    const rows = [
      ["Email", "Name", "Organization", "Auth Provider", "Welcome Email Sent", "Marketing Opt-In"],
      ...eligible.map((u) => [
        u.email,
        u.full_name || "",
        u.org_name || "",
        u.auth_provider || "email",
        u.welcome_email_sent ? "yes" : "no",
        "yes",
      ]),
    ];
    const csv = rows
      .map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(","))
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "graystrike-marketing-contacts.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
      <main className="gs-console-shell">
        <div className="gs-container">
          <div className="gs-console-panel">
            <h1>Sign in as Platform Owner to open Admin CRM</h1>
            <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
              {accessDenied || "Sign in with your verified owner account to manage customer accounts, support tickets, and platform activity."}
            </p>
            <div className="gs-action-row">
              <Link href="/login" className="gs-btn gs-btn-primary">
                Owner Sign In
              </Link>
              <Link href="/" className="gs-btn gs-btn-light-outline">
                Back to Website
              </Link>
            </div>
          </div>
        </div>
      </main>
    );
  }

  const visibleTickets = tickets.filter((t) => {
    if (ticketFilter === "RESOLVED") return t.status === "RESOLVED";
    if (ticketFilter === "OPEN") return t.status !== "RESOLVED";
    return true;
  });

  const selectTab = (next: "tickets" | "users" | "activity") => {
    setTab(next);
    setMobileMenuOpen(false);
  };

  function exportMarketingCsv() {
    const eligible = users.filter((u) => u.marketing_opt_in && !u.unsubscribed);
    const rows = [
      ["Email", "Name", "Organization", "Auth Provider", "Welcome Email Sent", "Marketing Opt-In"],
      ...eligible.map((u) => [
        u.email,
        u.full_name || "",
        u.org_name || "",
        u.auth_provider || "email",
        u.welcome_email_sent ? "yes" : "no",
        "yes",
      ]),
    ];
    const csv = rows
      .map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(","))
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "graystrike-marketing-contacts.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="gs-dash-shell gs-crm-shell">
      {/* Mobile Compact Header */}
      <div className="gs-mobile-bar">
        <Link className="gs-brand" href="/admin" style={{ fontSize: "17px" }}>
          <BrandLogo label="graystrike crm" size={20} darkSurface />
        </Link>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <span className="gs-pill gs-pill-green">OWNER</span>
          <button
            type="button"
            className="gs-mobile-menu-btn"
            aria-label="Toggle CRM menu"
            onClick={() => setMobileMenuOpen((v) => !v)}
          >
            {mobileMenuOpen ? <X size={19} /> : <Menu size={19} />}
          </button>
        </div>
      </div>

      {/* Dedicated Owner CRM Sidebar (Drawer on mobile) */}
      <aside
        className={`gs-dash-sidebar gs-crm-sidebar${mobileMenuOpen ? " gs-sidebar-open" : ""}`}
        aria-label="Owner CRM navigation"
      >
        <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <Link className="gs-brand gs-desktop-brand" href="/admin">
            <BrandLogo label="graystrike crm" size={24} darkSurface />
          </Link>

          <div className="gs-dash-org">
            <strong>Owner CRM HQ</strong>
            <span>{ownerEmail || "Platform Owner"}</span>
            <div style={{ marginTop: "8px" }}>
              <span className="gs-pill gs-pill-green">ADMIN ONLY</span>
            </div>
          </div>

          <nav className="gs-dash-nav">
            <button type="button" className={`gs-dash-tab${tab === "tickets" ? " gs-dash-tab-active" : ""}`} onClick={() => selectTab("tickets")}>
              <Ticket size={17} aria-hidden="true" />
              <span>Booked Tickets ({tickets.length})</span>
            </button>
            <button type="button" className={`gs-dash-tab${tab === "users" ? " gs-dash-tab-active" : ""}`} onClick={() => selectTab("users")}>
              <Users size={17} aria-hidden="true" />
              <span>Customer Accounts ({users.length})</span>
            </button>
            <button type="button" className={`gs-dash-tab${tab === "activity" ? " gs-dash-tab-active" : ""}`} onClick={() => selectTab("activity")}>
              <Activity size={17} aria-hidden="true" />
              <span>Scans &amp; Firewall Logs</span>
            </button>
          </nav>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={handleSignOut}>
            <LogOut size={15} aria-hidden="true" /> Sign Out
          </button>
        </div>
      </aside>

      <main className="gs-dash-main">
        <div className="gs-dash-topbar">
          <div>
            <h1>Owner Admin Control Center</h1>
            <p>Manage incoming customer tickets booked via AI Support, user accounts, and platform scan activity.</p>
          </div>
          <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" disabled={loading} onClick={() => loadAllAdminData(token)}>
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} aria-hidden="true" /> Refresh CRM
          </button>
        </div>

        {/* Mobile Quick Switch Tabs (always easy to tap without opening drawer) */}
        <div className="gs-mobile-tab-strip" role="tablist" aria-label="CRM views">
          <button type="button" role="tab" aria-selected={tab === "tickets"} className={tab === "tickets" ? "gs-mob-pill gs-mob-pill-active" : "gs-mob-pill"} onClick={() => selectTab("tickets")}>
            Tickets ({tickets.length})
          </button>
          <button type="button" role="tab" aria-selected={tab === "users"} className={tab === "users" ? "gs-mob-pill gs-mob-pill-active" : "gs-mob-pill"} onClick={() => selectTab("users")}>
            Users ({users.length})
          </button>
          <button type="button" role="tab" aria-selected={tab === "activity"} className={tab === "activity" ? "gs-mob-pill gs-mob-pill-active" : "gs-mob-pill"} onClick={() => selectTab("activity")}>
            Activity
          </button>
        </div>

        <div className="gs-dash-kpi-grid">
          <div className="gs-kpi-card">
            <span>Customers</span>
            <strong>{overview?.total_users ?? 0}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Open Tickets</span>
            <strong>{overview?.open_tickets ?? 0} / {overview?.total_tickets ?? 0}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Website Audits</span>
            <strong>{overview?.total_audits ?? 0}</strong>
          </div>
          <div className="gs-kpi-card">
            <span>Guard Keys · 24/7</span>
            <strong>{overview?.issued_guard_keys ?? 0} · {overview?.active_monitors ?? 0}</strong>
          </div>
        </div>

        {tab === "tickets" && (
          <div className="gs-dash-panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <h2>Customer Support Tickets ({visibleTickets.length})</h2>
              <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                {(["ALL", "OPEN", "RESOLVED"] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    className={ticketFilter === f ? "gs-btn gs-btn-primary gs-btn-sm" : "gs-btn gs-btn-light-outline gs-btn-sm"}
                    onClick={() => setTicketFilter(f)}
                  >
                    {f === "ALL" ? "All" : f === "OPEN" ? "Open" : "Resolved"}
                  </button>
                ))}
              </div>
            </div>

            {visibleTickets.length === 0 ? (
              <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
                No tickets here yet. Customer tickets booked via the floating AI Support Chatbot appear here immediately.
              </p>
            ) : (
              visibleTickets.map((t) => (
                <div className="gs-finding-item" key={t.request_id}>
                  <div className="gs-finding-head">
                    <span className="gs-pill gs-pill-green">{t.target_domain} · {t.request_id}</span>
                    <span className={`gs-pill ${t.status === "RESOLVED" ? "gs-pill-green" : "gs-pill-amber"}`}>
                      {t.status} · {String(t.preferred_channel).toUpperCase()}
                    </span>
                  </div>
                  <h3>{t.subject || `Website Fix Request for ${t.target_domain}`}</h3>
                  <p>
                    Customer: <strong>{t.requester_email}</strong> · Reply to: <strong>{t.contact_handle}</strong>
                    {t.notes ? ` — ${t.notes}` : ""}
                  </p>
                  <div className="gs-action-row">
                    <button type="button" className="gs-btn gs-btn-light-outline gs-btn-sm" onClick={() => handleUpdateTicketStatus(t.request_id, "IN_PROGRESS")}>
                      In Progress
                    </button>
                    <button type="button" className="gs-btn gs-btn-primary gs-btn-sm" onClick={() => handleUpdateTicketStatus(t.request_id, "RESOLVED")}>
                      <CheckCircle2 size={14} aria-hidden="true" /> Resolve
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {tab === "users" && (
          <div className="gs-dash-panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <h2>Registered Customers ({users.length})</h2>
              <button
                type="button"
                className="gs-btn gs-btn-primary gs-btn-sm"
                onClick={exportMarketingCsv}
                disabled={users.filter((u) => u.marketing_opt_in && !u.unsubscribed).length === 0}
              >
                Export Opted-In Emails CSV ({users.filter((u) => u.marketing_opt_in && !u.unsubscribed).length})
              </button>
            </div>
            {users.map((u) => (
              <div className="gs-finding-item" key={u.id}>
                <div className="gs-finding-head">
                  <div style={{ minWidth: 0, wordBreak: "break-word" }}>
                    <strong>{u.email}</strong> {u.org_name ? `· ${u.org_name}` : ""}
                  </div>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                    <span className="gs-pill" style={{ background: "#f1f5f9", color: "#334155" }}>
                      {u.auth_provider === "google" ? "Google Sign-In" : "Email"}
                    </span>
                    <span className={`gs-pill ${u.welcome_email_sent ? "gs-pill-green" : "gs-pill-amber"}`}>
                      {u.welcome_email_sent ? "Welcome Sent" : "Welcome Queued"}
                    </span>
                    <span className={`gs-pill ${u.marketing_opt_in && !u.unsubscribed ? "gs-pill-green" : u.unsubscribed ? "gs-pill-red" : "gs-pill-amber"}`}>
                      {u.unsubscribed ? "Unsubscribed" : u.marketing_opt_in ? "Marketing Opt-In" : "No Marketing Consent"}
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
              <h2>Recent Website Audits ({activity?.audits?.length ?? 0})</h2>
              {(activity?.audits || []).length === 0 ? (
                <p style={{ margin: 0, color: "var(--ink-secondary)" }}>No customer audits logged yet.</p>
              ) : (
                (activity?.audits || []).map((a) => (
                  <div className="gs-finding-item" key={a.audit_id}>
                    <div className="gs-finding-head">
                      <span className="gs-pill gs-pill-green">{a.target_domain} · {a.scan_mode}</span>
                      <span className="gs-pill gs-pill-amber">Score: {a.security_score ?? 0}/100 · {a.findings_count} items</span>
                    </div>
                    <p>Status: <strong>{a.status}</strong></p>
                  </div>
                ))
              )}
            </div>

            <div className="gs-dash-panel">
              <h2>Issued Guard API Keys ({activity?.guard_keys?.length ?? 0})</h2>
              {(activity?.guard_keys || []).length === 0 ? (
                <p style={{ margin: 0, color: "var(--ink-secondary)" }}>No AI Firewall keys issued yet.</p>
              ) : (
                (activity?.guard_keys || []).map((k) => (
                  <div className="gs-finding-item" key={k.key_id}>
                    <div className="gs-finding-head">
                      <span><strong>{k.label}</strong> · <code>{k.key_prefix}</code></span>
                      <span className={`gs-pill ${k.revoked ? "gs-pill-red" : "gs-pill-green"}`}>
                        {k.revoked ? "Revoked" : "Active"}
                      </span>
                    </div>
                    <p>Issued by: {k.created_by || "workspace member"}</p>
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

import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import GrayStrikeLanding from "@/components/GrayStrikeLanding";
import AuthSplitView from "@/components/AuthSplitView";
import DashboardWorkspace from "@/components/DashboardWorkspace";
import AdminConsoleView from "@/components/AdminConsoleView";
import SupportChatbotWidget from "@/components/SupportChatbotWidget";
import AuditConsolePage from "@/app/audit-console/page";
import PricingView from "@/components/PricingView";
import PrivacyPage from "@/app/privacy/page";
import TermsPage from "@/app/terms/page";

const pushMock = vi.fn();
const routerMock = { push: pushMock };

const pathnameMock = vi.fn(() => "/dashboard");

vi.mock("next/navigation", () => ({
  useRouter: () => routerMock,
  usePathname: () => pathnameMock(),
}));

describe("GrayStrike Next.js App", () => {
  it("renders simple business-first headline, studio laptop image, dark-web defense photo, and 6 clean cards", () => {
    render(<GrayStrikeLanding />);

    expect(
      screen.getByRole("heading", { level: 1, name: /Keep your website safe/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check My Site/i })).toBeInTheDocument();
    expect(screen.getByAltText(/security score dashboard on laptop/i)).toBeInTheDocument();
    expect(screen.getByText(/Your Trusted Partner/i)).toBeInTheDocument();
    expect(screen.getByAltText(/Elix Lumi Perfume trusted partner logo/i)).toBeInTheDocument();
    expect(screen.getByAltText(/myinvestin Property Platform trusted partner logo/i)).toBeInTheDocument();
    expect(screen.getByAltText(/dark-web attack probes with GrayStrike protection/i)).toBeInTheDocument();
    expect(screen.getByText(/Complete Website Health Check/i)).toBeInTheDocument();
    expect(screen.getByText(/Cyber Essentials Audit Packs/i)).toBeInTheDocument();
    expect(screen.getByText(/Before & After Proof/i)).toBeInTheDocument();
    expect(screen.getByText(/Fix Yourself or Connect Our Team/i)).toBeInTheDocument();
    expect(screen.getByText(/AI Chatbot & Automation Firewall/i)).toBeInTheDocument();
    expect(screen.getByText(/Safe Claude & Cursor MCP Shield/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Built for modern websites and AI automations/i })).toBeInTheDocument();
    expect(screen.queryByText(/Confirm Ownership/i)).not.toBeInTheDocument();
  });

  it("redirects landing Check My Site submissions to login before running dashboard scans", () => {
    pushMock.mockReset();
    window.sessionStorage.clear();
    render(<GrayStrikeLanding />);

    const input = screen.getByLabelText(/Website URL/i);
    fireEvent.change(input, { target: { value: "elixlumi.com" } });
    fireEvent.click(screen.getByRole("button", { name: /Check My Site/i }));

    expect(window.sessionStorage.getItem("gs_pending_scan_url")).toBe("https://elixlumi.com");
    expect(pushMock).toHaveBeenCalledWith("/login");
    expect(screen.queryByText(/Confirm Ownership/i)).not.toBeInTheDocument();
  });

  it("renders Pennylane split-screen signup with manual password + confirm password validation", async () => {
    pushMock.mockReset();
    window.sessionStorage.clear();

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 201,
      json: async () => ({
        access_token: "test-jwt-token",
        user: {
          id: "user-1",
          email: "founder@company.co.uk",
          full_name: "Anas",
          org_name: "GrayStrike",
          is_superadmin: false,
        },
      }),
    } as Response);
    vi.stubGlobal("fetch", fetchMock);

    render(<AuthSplitView initialMode="signup" />);
    expect(screen.getByRole("heading", { name: /Create your account/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Continue with Google/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Create my account/i })).toBeInTheDocument();
    expect(screen.getByText(/Encrypted Auth/i)).toBeInTheDocument();
    const optInBox = screen.getByRole("checkbox", { name: /Send me security alerts, product updates/i });
    expect(optInBox).not.toBeChecked();
    fireEvent.click(optInBox);
    expect(optInBox).toBeChecked();

    fireEvent.change(screen.getByPlaceholderText(/Alex Morgan/i), { target: { value: "Alex" } });
    fireEvent.change(screen.getByPlaceholderText(/Acme Security Ltd/i), { target: { value: "GrayStrike" } });
    fireEvent.change(screen.getByPlaceholderText(/name@company\.co\.uk/i), { target: { value: "founder@company.co.uk" } });
    fireEvent.change(screen.getByPlaceholderText(/••••••••/), { target: { value: "StrongPass123!" } });
    fireEvent.change(screen.getByPlaceholderText(/Re-enter password/i), { target: { value: "DifferentPass123!" } });
    fireEvent.click(screen.getByRole("button", { name: /Create my account/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/Passwords do not match/i);
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.change(screen.getByPlaceholderText(/Re-enter password/i), { target: { value: "StrongPass123!" } });
    fireEvent.click(screen.getByRole("button", { name: /Create my account/i }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(pushMock).toHaveBeenCalledWith("/dashboard");
  });

  it("renders Owner Admin Console tickets, users, and platform overview cleanly", async () => {
    window.sessionStorage.setItem("gs_access_token", "owner-token");
    window.sessionStorage.setItem(
      "gs_auth_user",
      JSON.stringify({ id: "owner-1", email: "anasraja868@gmail.com", is_superadmin: true }),
    );
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        total_users: 4,
        verified_users: 4,
        active_users: 4,
        total_audits: 7,
        total_tickets: 1,
        open_tickets: 1,
        issued_guard_keys: 2,
        active_monitors: 1,
        users: [],
        tickets: [],
        audits: [],
        guard_keys: [],
      }),
    } as Response);
    vi.stubGlobal("fetch", fetchMock);

    render(<AdminConsoleView />);
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /Owner Admin Control Center/i })).toBeInTheDocument(),
    );
    expect(screen.getByRole("heading", { name: /Customer Support Tickets/i })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /User Workspace/i })).not.toBeInTheDocument();
  });

  afterEach(() => {
    cleanup();
    window.sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  it("renders Dashboard auth prompt when unauthenticated cleanly", () => {
    render(<DashboardWorkspace />);
    expect(screen.getByRole("heading", { name: /Sign in to open your GrayStrike Dashboard/i })).toBeInTheDocument();
  });

  it("renders dual-track Business Owner and Developer access hub when signed in", async () => {
    window.sessionStorage.setItem("gs_access_token", "test-token");
    window.sessionStorage.setItem(
      "gs_auth_user",
      JSON.stringify({ id: "u1", email: "owner@company.co.uk", org_name: "Test Co", role: "owner" }),
    );
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        logs: [],
        requests: [],
        monitors: [],
        alerts: [],
        unacknowledged_count: 0,
        email: "owner@company.co.uk",
        org_name: "Test Co",
        role: "owner",
      }),
    } as Response);
    vi.stubGlobal("fetch", fetchMock);

    render(<DashboardWorkspace />);
    expect(screen.getByRole("tab", { name: /Business Owner \(No Code\)/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Include Login-Protected Pages/i })).toBeInTheDocument();
    const devTab = screen.getByRole("tab", { name: /Developer \(GitHub & Server\)/i });
    expect(devTab).toBeInTheDocument();
    fireEvent.click(devTab);
    expect(screen.getByText(/GitHub Auto-Fix Pull Request/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Live Risk Alerts/i }));
    expect(screen.getByRole("heading", { name: /24\/7 Automatic Website Monitoring/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Check Website Libraries & Outdated Packages \(All Stacks\)/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /AI Agent & Bot Firewall/i }));
    expect(screen.getByRole("heading", { name: /Protect Your Chatbots, AI Agents & n8n\/Zapier Workflows/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Live AI Chatbot Endpoint Scanner/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Generate Key/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /GrayStrike Safe MCP Server \(Claude \/ Cursor\)/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Audit Third-Party MCP Servers \(Tool Poisoning Check\)/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check Safety Now/i })).toBeInTheDocument();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
  });

  it("renders Team Approval Console sign-in gate cleanly", () => {
    render(<AuditConsolePage />);
    expect(screen.getByRole("heading", { name: /Team Approval & Audit History/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sign in to Console/i })).toBeInTheDocument();
  });

  it("renders Pricing, Privacy Policy, and Terms of Service pages cleanly", () => {
    render(<PricingView />);
    expect(screen.getByRole("heading", { name: /Website protection built for business clarity/i })).toBeInTheDocument();
    expect(screen.getByText(/Business Growth/i)).toBeInTheDocument();
    cleanup();

    render(<PrivacyPage />);
    expect(screen.getByRole("heading", { name: /Privacy & Temporary Credential Safety Policy/i })).toBeInTheDocument();
    cleanup();

    render(<TermsPage />);
    expect(screen.getByRole("heading", { name: /Terms of Service & Authorized Security Scope/i })).toBeInTheDocument();
  });

  it("opens bottom-right AI Support Chatbot and books tickets cleanly", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        request_id: "tkt_chat123",
        target_domain: "elixlumi.com",
      }),
    } as Response);
    vi.stubGlobal("fetch", fetchMock);

    render(<SupportChatbotWidget />);
    const launcher = screen.getByRole("button", { name: /Contact GrayStrike/i });
    fireEvent.click(launcher);
    expect(screen.getByText(/^GrayStrike AI Support$/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Book Ticket/i }));
    fireEvent.change(screen.getByPlaceholderText(/Your Email \*/i), { target: { value: "buyer@elixlumi.com" } });
    fireEvent.change(screen.getByPlaceholderText(/How can our team help\? \*/i), { target: { value: "Help with DMARC" } });
    fireEvent.click(screen.getByRole("button", { name: /Book Support Ticket/i }));

    await waitFor(() => expect(screen.getByText(/Ticket tkt_chat123 confirmed/i)).toBeInTheDocument());
  });

  it("renders Stage 2 AI Tailored Test Plan card after dashboard audit response", async () => {
    window.sessionStorage.setItem("gs_access_token", "test-token");
    window.sessionStorage.setItem(
      "gs_auth_user",
      JSON.stringify({ id: "u1", email: "owner@company.co.uk", org_name: "Test Co", role: "owner" }),
    );
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/v1/audit/run-url-audit")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            audit_id: "aud-stage2",
            status: "AUDIT_COMPLETE_REMEDIATED",
            scan_mode: "PUBLIC_QUICK_HEALTH_CHECK",
            target_url: "https://example.co.uk",
            target_domain: "example.co.uk",
            audit_duration_seconds: 0.4,
            findings_count: 1,
            security_score: 88,
            risk_band: "PROTECTED",
            orchestration_plan: {
              orchestrator_stage: "STAGE_2_CONTEXT_AWARE_AI",
              site_profile: "Next.js Web App",
              detected_badges: ["Stack: Next.js Web App", "AI / Chatbot Signals"],
              selected_agent_count: 19,
              skipped_agent_count: 8,
              plain_summary: "GrayStrike profiled Next.js Web App and automatically prioritized 19 relevant checks.",
              selected_groups: [
                {
                  key: "ai_and_chatbot_guard",
                  title: "AI Chatbot & Prompt-Injection Guard",
                  reason: "Detected AI assistant, chatbot, or LLM API endpoints.",
                  agent_count: 1,
                },
              ],
              skipped_groups: [
                {
                  key: "graphql_audit",
                  title: "GraphQL Introspection Guard",
                  reason: "Skipped GraphQL introspection check.",
                  agent_count: 1,
                },
              ],
            },
            findings: [],
          }),
        } as Response;
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          logs: [],
          requests: [],
          monitors: [],
          alerts: [],
          unacknowledged_count: 0,
          email: "owner@company.co.uk",
          org_name: "Test Co",
          role: "owner",
        }),
      } as Response;
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<DashboardWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: /^Check Website$/i }));

    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /AI Tailored Test Plan — Automatically Matched to Your Site/i })).toBeInTheDocument(),
    );
    expect(screen.getByText(/19 Selected · 8 Skipped/i)).toBeInTheDocument();
    expect(screen.getByText(/AI Chatbot & Prompt-Injection Guard \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Skipped non-applicable tests:/i)).toBeInTheDocument();
  });

  it("runs Stage 3 Verify Fix Live and renders Before vs After remediation proof", async () => {
    window.sessionStorage.setItem("gs_access_token", "test-token");
    window.sessionStorage.setItem(
      "gs_auth_user",
      JSON.stringify({ id: "u1", email: "owner@company.co.uk", org_name: "Test Co", role: "owner" }),
    );
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/v1/audit/run-url-audit")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            audit_id: "aud-initial-1",
            status: "AUDIT_COMPLETE_WITH_UNVERIFIED_ITEMS",
            scan_mode: "PUBLIC_QUICK_HEALTH_CHECK",
            target_url: "https://example.co.uk",
            target_domain: "example.co.uk",
            audit_duration_seconds: 0.3,
            findings_count: 1,
            security_score: 70,
            risk_band: "SOME_RISKS_FOUND",
            posture_verdict: {
              headline: "Solid Baseline Controls (70/100) — Moderate Hardening Needed",
              summary: "Core external protections appear healthy against common commodity exploits.",
              uk_scope_notice: "Reflects observed external/passive checks at scan time only — not an absolute guarantee.",
            },
            passed_checks: [
              { id: "https_tls", label: "HTTPS / TLS Transport Encryption", detail: "Active (TLSv1.3)", status: "PASSED" },
              { id: "email_spoofing", label: "Email Spoofing Defense (SPF & DMARC)", detail: "Active", status: "PASSED" },
            ],
            realtime_management: {
              continuous_monitoring_active: false,
              status_label: "Live Check Complete (24/7 Monitoring Not Yet Enabled)",
              checked_live_now: ["HTTPS / TLS Certificate", "DNS SPF & DMARC Records"],
            },
            autonomous_validation: {
              stage: "STAGE_3_AUTONOMOUS_VALIDATION",
              confirmed_count: 1,
              average_confidence: 0.93,
              plain_summary: "Autonomously validated 1/1 issue(s) with direct live or Z3 proof (average confidence 93%).",
            },
            findings: [],
          }),
        } as Response;
      }
      if (url.includes("/verify-remediation")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            verdict: "ALL_ISSUES_VERIFIED_FIXED",
            target_domain: "example.co.uk",
            score_before: 70,
            score_after: 100,
            score_delta: 30,
            resolution_rate_pct: 100,
            verified_fixed_count: 1,
            still_open_count: 0,
            new_regressions_count: 0,
            auto_alerts_resolved: 1,
            summary: "All 1 previous issue(s) are verified fixed live! Score improved 70/100 -> 100/100 (+30).",
            verified_fixed: [{ cwe: "CWE-693", title: "Missing browser script-blocking shield", severity: "MEDIUM" }],
            still_open: [],
            new_regressions: [],
            new_audit: {
              audit_id: "aud-after-2",
              status: "AUDIT_COMPLETE_REMEDIATED",
              scan_mode: "PUBLIC_QUICK_HEALTH_CHECK",
              target_url: "https://example.co.uk",
              target_domain: "example.co.uk",
              audit_duration_seconds: 0.2,
              findings_count: 0,
              security_score: 100,
              risk_band: "PROTECTED",
              autonomous_validation: {
                stage: "STAGE_3_AUTONOMOUS_VALIDATION",
                confirmed_count: 0,
                average_confidence: 1,
                plain_summary: "Zero active gaps confirmed—every check passed live autonomous validation.",
              },
              findings: [],
            },
          }),
        } as Response;
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          logs: [],
          requests: [],
          monitors: [],
          alerts: [],
          unacknowledged_count: 0,
          email: "owner@company.co.uk",
          org_name: "Test Co",
          role: "owner",
        }),
      } as Response;
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<DashboardWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: /^Check Website$/i }));
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /Autonomous Validation & Confidence/i })).toBeInTheDocument(),
    );
    expect(screen.getByText(/Solid Baseline Controls \(70\/100\)/i)).toBeInTheDocument();
    expect(screen.getByText(/HTTPS \/ TLS Transport Encryption/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Enable 24\/7 Real-Time Protection/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Verify Fix Live/i }));
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /Stage 3 Autonomous Fix Verification · example\.co\.uk/i })).toBeInTheDocument(),
    );
    expect(screen.getByText(/70\/100 → 100\/100 \(\+30\)/i)).toBeInTheDocument();
    expect(screen.getByText(/FIXED · Missing browser script-blocking shield/i)).toBeInTheDocument();
    expect(screen.getByText(/Auto-resolved 1 open 24\/7 monitoring alert\(s\)\./i)).toBeInTheDocument();
  });
});

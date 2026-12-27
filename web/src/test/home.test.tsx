import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import GrayStrikeLanding from "@/components/GrayStrikeLanding";
import AuthSplitView from "@/components/AuthSplitView";
import DashboardWorkspace from "@/components/DashboardWorkspace";
import AuditConsolePage from "@/app/audit-console/page";
import PricingView from "@/components/PricingView";
import PrivacyPage from "@/app/privacy/page";
import TermsPage from "@/app/terms/page";

const pushMock = vi.fn();
const routerMock = { push: pushMock };

vi.mock("next/navigation", () => ({
  useRouter: () => routerMock,
}));

describe("GrayStrike Next.js App", () => {
  it("renders simple business-first headline, studio laptop image, dark-web defense photo, and 6 clean cards", () => {
    render(<GrayStrikeLanding />);

    expect(
      screen.getByRole("heading", { level: 1, name: /Keep your website safe/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check My Site/i })).toBeInTheDocument();
    expect(screen.getByAltText(/security score dashboard on laptop/i)).toBeInTheDocument();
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

  it("renders Pennylane split-screen signup & login forms", () => {
    render(<AuthSplitView initialMode="signup" />);
    expect(screen.getByRole("heading", { name: /Create your account/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Create my account/i })).toBeInTheDocument();
    expect(screen.getByText(/Live Risk Alerts/i)).toBeInTheDocument();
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
});

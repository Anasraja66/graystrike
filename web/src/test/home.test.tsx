import "@testing-library/jest-dom/vitest";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import GrayStrikeLanding from "@/components/GrayStrikeLanding";
import AuthSplitView from "@/components/AuthSplitView";
import DashboardWorkspace from "@/components/DashboardWorkspace";
import AuditConsolePage from "@/app/audit-console/page";

const pushMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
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
    expect(screen.getByText(/CISA KEV \+ EPSS/i)).toBeInTheDocument();
  });

  it("renders Dashboard auth prompt when unauthenticated cleanly", () => {
    render(<DashboardWorkspace />);
    expect(screen.getByRole("heading", { name: /Sign in to open your GrayStrike Dashboard/i })).toBeInTheDocument();
  });

  it("renders Team Approval Console sign-in gate cleanly", () => {
    render(<AuditConsolePage />);
    expect(screen.getByRole("heading", { name: /Team Approval & Audit History/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sign in to Console/i })).toBeInTheDocument();
  });
});

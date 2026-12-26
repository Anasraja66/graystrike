import "@testing-library/jest-dom/vitest";
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import GrayStrikeLanding from "@/components/GrayStrikeLanding";
import AuditConsolePage from "@/app/audit-console/page";

describe("GrayStrike Next.js App", () => {
  it("renders simple business-first headline, studio laptop image, defense visual, and 6 clean cards", () => {
    render(<GrayStrikeLanding />);

    expect(
      screen.getByRole("heading", { level: 1, name: /Keep your website safe/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check My Site/i })).toBeInTheDocument();
    expect(screen.getByAltText(/security score dashboard on laptop/i)).toBeInTheDocument();
    expect(screen.getByAltText(/dark-web attack probes with GrayStrike protection/i)).toBeInTheDocument();
    expect(screen.getByText(/Complete Website Health Check/i)).toBeInTheDocument();
    expect(screen.getByText(/Cyber Essentials Audit Packs/i)).toBeInTheDocument();
  });

  it("renders Team Approval Console sign-in gate cleanly", () => {
    render(<AuditConsolePage />);
    expect(screen.getByRole("heading", { name: /Team Approval & Audit History/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sign in to Console/i })).toBeInTheDocument();
  });
});

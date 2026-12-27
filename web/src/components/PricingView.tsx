"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Check, Sparkles } from "lucide-react";
import PublicPageChrome from "@/components/PublicPageChrome";

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_KEY = "gs_access_token";

type PlanTier = {
  id: "free" | "pro" | "enterprise";
  name: string;
  price: string;
  period: string;
  tagline: string;
  popular?: boolean;
  ctaLabel: string;
  features: string[];
};

const PLANS: PlanTier[] = [
  {
    id: "free",
    name: "Starter Free",
    price: "$0",
    period: "/ month",
    tagline: "Check your website safety score and download instant PDF evidence.",
    ctaLabel: "Start Free",
    features: [
      "Up to 3 websites · 10 checks/month",
      "Instant Zero-Setup Website Health Check",
      "Copy-Paste Developer Fixes for every issue",
      "Downloadable UK Cyber Essentials PDF & JSON pack",
    ],
  },
  {
    id: "pro",
    name: "Business Growth",
    price: "$99",
    period: "/ month",
    tagline: "Automated protection, login-page checks, and 24/7 monitoring for growing teams.",
    popular: true,
    ctaLabel: "Upgrade to Growth",
    features: [
      "Up to 15 websites · 100 checks/month",
      "1-Click Cloud Shield (Cloudflare & Nginx)",
      "24/7 Weekly & Daily Monitoring with Score-Drop Alerts",
      "Login-Protected Page Checks (ephemeral session support)",
      "GitHub Auto-Fix Pull Requests & Slack/Discord alerts",
    ],
  },
  {
    id: "enterprise",
    name: "Enterprise Team",
    price: "$299",
    period: "/ month",
    tagline: "High-frequency monitoring, multi-site governance, and direct engineer escalation.",
    ctaLabel: "Upgrade to Enterprise",
    features: [
      "Up to 50 websites · 500 checks/month",
      "Hourly 24/7 Website Monitoring & Alerting",
      "Priority Done-For-You Team Remediation Requests",
      "Before/After Improvement Tracking & Signed Audit Trails",
      "Dedicated onboarding for Cloudflare, Hostinger & GitHub teams",
    ],
  },
];

export default function PricingView() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [currentPlan, setCurrentPlan] = useState<string>("");
  const [busyPlan, setBusyPlan] = useState<string>("");
  const [statusMsg, setStatusMsg] = useState("");
  const [errorMsg, setErrorMsg] = useState("");

  useEffect(() => {
    if (typeof window === "undefined") return;
    const saved = window.sessionStorage.getItem(TOKEN_KEY) || "";
    setToken(saved);
    if (!saved) return;

    fetch(`${API_BASE}/api/v1/billing/status`, {
      headers: { Authorization: `Bearer ${saved}` },
    })
      .then(async (r) => {
        if (!r.ok) return;
        const data = await r.json();
        setCurrentPlan(String(data.current_plan || "").toLowerCase());
      })
      .catch(() => {
        // stay silent on network skip
      });
  }, []);

  async function handleChoosePlan(planId: "free" | "pro" | "enterprise") {
    if (!token) {
      router.push(planId === "free" ? "/signup" : `/signup?plan=${planId}`);
      return;
    }
    setBusyPlan(planId);
    setStatusMsg("");
    setErrorMsg("");
    try {
      const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:3000";
      const res = await fetch(`${API_BASE}/api/v1/billing/upgrade`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          target_plan: planId,
          success_url: `${origin}/dashboard?billing=success`,
          cancel_url: `${origin}/pricing?billing=cancel`,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorMsg(typeof data?.detail === "string" ? data.detail : "Could not update subscription plan.");
        return;
      }
      if (data.checkout_url) {
        window.location.href = String(data.checkout_url);
        return;
      }
      const nextPlan = String(data.new_plan || planId).toLowerCase();
      setCurrentPlan(nextPlan);
      setStatusMsg(String(data.message || `Workspace updated to ${nextPlan.toUpperCase()} plan cleanly.`));
    } finally {
      setBusyPlan("");
    }
  }

  return (
    <PublicPageChrome>
      <div style={{ maxWidth: "740px" }}>
        <div className="gs-eyebrow-pill">
          <Sparkles aria-hidden="true" />
          <span>Simple Plans · Cancel Anytime</span>
        </div>
        <h1 style={{ margin: "16px 0 10px", fontSize: "clamp(30px, 4vw, 44px)", lineHeight: 1.12, fontWeight: 800, color: "var(--teal-deep)" }}>
          Website protection built for business clarity.
        </h1>
        <p style={{ margin: 0, fontSize: "17px", color: "var(--ink-secondary)" }}>
          Start free with a plain-English security check, then add 24/7 monitoring, 1-click cloud protection, or Done-For-You team support as you grow.
        </p>
      </div>

      {statusMsg && (
        <div className="gs-finding-item" style={{ marginTop: "20px", background: "var(--bg-mint-soft)", borderColor: "#8ee0b0" }}>
          <p className="gs-feedback gs-feedback-ok" style={{ margin: 0 }}>
            {statusMsg}{" "}
            <Link href="/dashboard" className="gs-text-link" style={{ marginLeft: "10px" }}>
              Return to Dashboard
            </Link>
          </p>
        </div>
      )}
      {errorMsg && <p className="gs-feedback gs-feedback-err" style={{ marginTop: "16px" }}>{errorMsg}</p>}

      <div className="gs-pricing-grid">
        {PLANS.map((plan) => {
          const isCurrent =
            (plan.id === "pro" && (currentPlan === "pro" || currentPlan === "professional")) ||
            currentPlan === plan.id;
          return (
            <section
              key={plan.id}
              className={`gs-pricing-card${plan.popular ? " gs-pricing-popular" : ""}`}
            >
              <div style={{ display: "grid", gap: "14px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
                  <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 800, color: "var(--teal-deep)" }}>{plan.name}</h2>
                  {plan.popular && <span className="gs-pill gs-pill-green">Most Popular</span>}
                  {isCurrent && <span className="gs-pill gs-pill-amber">Current Plan</span>}
                </div>
                <div className="gs-pricing-price">
                  {plan.price} <small>{plan.period}</small>
                </div>
                <p style={{ margin: 0, fontSize: "14px", color: "var(--ink-secondary)" }}>{plan.tagline}</p>
                <ul className="gs-pricing-list">
                  {plan.features.map((feat) => (
                    <li key={feat}>
                      <Check size={16} color="var(--emerald-text)" style={{ flexShrink: 0, marginTop: "2px" }} aria-hidden="true" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                type="button"
                className={`gs-btn ${plan.popular ? "gs-btn-primary" : "gs-btn-light-outline"}`}
                disabled={busyPlan === plan.id || isCurrent}
                onClick={() => handleChoosePlan(plan.id)}
              >
                {isCurrent
                  ? "Active Plan"
                  : busyPlan === plan.id
                    ? "Updating Plan..."
                    : token
                      ? plan.ctaLabel
                      : plan.id === "free"
                        ? "Create Free Account"
                        : "Get Started"}
              </button>
            </section>
          );
        })}
      </div>
    </PublicPageChrome>
  );
}

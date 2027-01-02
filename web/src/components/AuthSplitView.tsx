"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { getApp, getApps, initializeApp } from "@firebase/app";
import { GoogleAuthProvider, getAuth, signInWithPopup } from "@firebase/auth";
import { ArrowRight, Check, Loader2, LockKeyhole, Mail, ShieldCheck, User } from "lucide-react";
import BrandLogo from "@/components/BrandLogo";

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_STORAGE_KEY = "gs_access_token";
const USER_STORAGE_KEY = "gs_auth_user";

type AuthMode = "login" | "signup";

export default function AuthSplitView({ initialMode = "login" }: { initialMode?: AuthMode }) {
  const router = useRouter();
  const [mode, setMode] = useState<AuthMode>(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [googleSubmitting, setGoogleSubmitting] = useState(false);
  const [marketingOptIn, setMarketingOptIn] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [ssoNotice, setSsoNotice] = useState("");

  async function handleGoogleSignIn() {
    setErrorMsg("");
    setSsoNotice("");
    setGoogleSubmitting(true);
    try {
      const cfgRes = await fetch(`${API_BASE}/api/v1/auth/google/config`);
      const cfg = await cfgRes.json().catch(() => ({}));
      if (!cfgRes.ok || !cfg?.enabled || !cfg?.apiKey || !cfg?.projectId || !cfg?.appId) {
        setSsoNotice(
          "Firebase Google Sign-In is ready for graystrike-abe86—add your Firebase Web API Key & App ID in server config to activate 1-click Google login, or use Email & Password below.",
        );
        return;
      }

      const firebaseApp = getApps().length
        ? getApp()
        : initializeApp({
            apiKey: cfg.apiKey,
            authDomain: cfg.authDomain || `${cfg.projectId}.firebaseapp.com`,
            projectId: cfg.projectId,
            appId: cfg.appId,
          });
      const auth = getAuth(firebaseApp);
      const provider = new GoogleAuthProvider();
      provider.setCustomParameters({ prompt: "select_account" });

      const cred = await signInWithPopup(auth, provider);
      const idToken = await cred.user.getIdToken();
      const loginRes = await fetch(`${API_BASE}/api/v1/auth/google`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id_token: idToken, marketing_opt_in: marketingOptIn }),
      });
      const data = await loginRes.json().catch(() => ({}));
      if (!loginRes.ok || !data?.access_token) {
        setErrorMsg(typeof data?.detail === "string" ? data.detail : "Google sign-in could not be verified.");
        return;
      }
      if (typeof window !== "undefined") {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
        if (data.user) {
          window.sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data.user));
        }
      }
      router.push(data.user?.is_superadmin ? "/admin" : "/dashboard");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("popup-closed-by-user")) {
        setSsoNotice("Google sign-in window was closed before completing login.");
      } else {
        setErrorMsg("Unable to complete Google Sign-In right now. Check authorized domains or use Email & Password.");
      }
    } finally {
      setGoogleSubmitting(false);
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMsg("");

    const cleanEmail = email.trim();
    if (mode === "signup" && password !== confirmPassword) {
      setErrorMsg("Passwords do not match. Please enter the same password in both fields.");
      return;
    }

    setSubmitting(true);
    try {
      const res =
        mode === "login"
          ? await fetch(`${API_BASE}/api/v1/auth/login`, {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded" },
              body: new URLSearchParams({
                username: cleanEmail,
                password,
              }),
            })
          : await fetch(`${API_BASE}/api/v1/auth/register`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                email: cleanEmail,
                password,
                full_name: fullName.trim() || "Security Owner",
                org_name: orgName.trim() || "My Company",
                marketing_opt_in: marketingOptIn,
              }),
            });

      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.access_token) {
        setErrorMsg(
          typeof data?.detail === "string"
            ? data.detail
            : Array.isArray(data?.detail) && data.detail[0]?.msg
              ? String(data.detail[0].msg)
              : "Could not complete authentication. Check email and password (min 8 chars).",
        );
        return;
      }

      if (typeof window !== "undefined") {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
        if (data.user) {
          window.sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data.user));
        }
      }
      router.push(data.user?.is_superadmin ? "/admin" : "/dashboard");
    } catch {
      setErrorMsg("Unable to reach the GrayStrike API server. Confirm the backend service is running.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="gs-auth-shell">
      {/* Left 50%: Pennylane Clean White Auth Panel */}
      <div className="gs-auth-left">
        <div className="gs-auth-inner">
          <div className="gs-auth-topbar">
            <Link className="gs-brand" href="/" style={{ color: "var(--teal-deep)" }}>
              <BrandLogo size={26} darkSurface={false} />
            </Link>

            <button
              type="button"
              className="gs-text-link"
              style={{ background: "transparent", borderTop: 0, borderLeft: 0, borderRight: 0, cursor: "pointer" }}
              onClick={() => {
                setMode(mode === "login" ? "signup" : "login");
                setErrorMsg("");
                setConfirmPassword("");
              }}
            >
              {mode === "login" ? "Create account" : "Sign in instead"}
            </button>
          </div>

          <div className="gs-auth-heading">
            <h1>{mode === "signup" ? "Create your account" : "Sign in to GrayStrike"}</h1>
            <p>
              {mode === "signup"
                ? "Launch your security workspace in seconds—check sites you own, turn on 1-click protection, and download Cyber Essentials proof."
                : "Check your website safety score, turn on 1-click protection, review code updates, or ask our team to fix issues."}
            </p>
          </div>

          <button
            type="button"
            className="gs-google-btn"
            disabled={googleSubmitting}
            onClick={handleGoogleSignIn}
          >
            <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
              <path fill="#4285F4" d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844c-.209 1.125-.843 2.078-1.796 2.717v2.258h2.908c1.702-1.567 2.684-3.874 2.684-6.615z" />
              <path fill="#34A853" d="M9 18c2.43 0 4.467-.806 5.956-2.18l-2.908-2.259c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332A8.997 8.997 0 0 0 9 18z" />
              <path fill="#FBBC05" d="M3.964 10.71A5.41 5.41 0 0 1 3.682 9c0-.593.102-1.17.282-1.71V4.958H.957A8.996 8.996 0 0 0 0 9c0 1.452.348 2.827.957 4.042l3.007-2.332z" />
              <path fill="#EA4335" d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0A8.997 8.997 0 0 0 .957 4.958L3.964 7.29C4.672 5.163 6.656 3.58 9 3.58z" />
            </svg>
            <span>{googleSubmitting ? "Connecting Google..." : "Continue with Google"}</span>
          </button>

          {ssoNotice && <p className="gs-auth-sso-note">{ssoNotice}</p>}

          <div className="gs-auth-divider">
            <span>or</span>
          </div>

          <form className="gs-auth-form" onSubmit={handleSubmit}>
            {mode === "signup" && (
              <div className="gs-auth-two-col">
                <label className="gs-field">
                  <span>Your Name</span>
                  <div className="gs-input-box">
                    <User aria-hidden="true" />
                    <input
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Alex Morgan"
                    />
                  </div>
                </label>

                <label className="gs-field">
                  <span>Company Name</span>
                  <div className="gs-input-box">
                    <ShieldCheck aria-hidden="true" />
                    <input
                      type="text"
                      required
                      value={orgName}
                      onChange={(e) => setOrgName(e.target.value)}
                      placeholder="Acme Security Ltd"
                    />
                  </div>
                </label>
              </div>
            )}

            <label className="gs-field">
              <span>Email *</span>
              <div className="gs-input-box">
                <Mail aria-hidden="true" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.co.uk"
                />
              </div>
            </label>

            <label className="gs-field">
              <span>Password * (min 8 chars)</span>
              <div className="gs-input-box">
                <LockKeyhole aria-hidden="true" />
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                />
              </div>
            </label>

            {mode === "signup" && (
              <label className="gs-field">
                <span>Confirm Password *</span>
                <div className="gs-input-box">
                  <LockKeyhole aria-hidden="true" />
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                  />
                </div>
              </label>
            )}

            {errorMsg && <p className="gs-feedback" role="alert">{errorMsg}</p>}

            <button type="submit" className="gs-btn gs-btn-primary gs-auth-submit" disabled={submitting}>
              {submitting ? (
                <>
                  <span>{mode === "signup" ? "Creating account..." : "Signing in..."}</span>
                  <Loader2 size={17} className="animate-spin" aria-hidden="true" />
                </>
              ) : (
                <>
                  <span>{mode === "signup" ? "Create my account" : "Sign in to Dashboard"}</span>
                  <ArrowRight size={17} aria-hidden="true" />
                </>
              )}
            </button>

            <div className="gs-auth-perks">
              <Check size={16} color="var(--emerald-text)" aria-hidden="true" />
              <span>Rate-limited login &amp; encrypted password protection</span>
            </div>

            <label
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: "8px",
                marginTop: "10px",
                fontSize: "12.5px",
                lineHeight: 1.45,
                color: "var(--ink-secondary)",
                cursor: "pointer",
              }}
            >
              <input
                type="checkbox"
                checked={marketingOptIn}
                onChange={(e) => setMarketingOptIn(e.target.checked)}
                style={{ marginTop: "2px", accentColor: "var(--teal-deep)" }}
              />
              <span>Send me security alerts, product updates &amp; tips (optional — unsubscribe anytime)</span>
            </label>

            <p className="gs-auth-legal">
              GrayStrike runs safe checks without breaking your live site, and never changes code without your team&apos;s approval.
            </p>
          </form>
        </div>
      </div>

      {/* Right 50%: Pennylane Mint-Gradient Dashboard Showcase */}
      <div className="gs-auth-right">
        <div className="gs-auth-visual-stage">
          <div className="gs-auth-ring" aria-hidden="true" />
          <img
            src="/images/hero-dashboard-mockup.jpg"
            alt="GrayStrike Security Score 98/100 dashboard on laptop and mobile protection status"
            className="gs-auth-mockup-img"
          />
        </div>

        <div className="gs-auth-trust-bar">
          <span className="gs-auth-trust-label">Built For Business Owners &amp; Growing Teams</span>
          <div className="gs-auth-trust-logos">
            <span>UK Cyber Essentials</span>
            <span>Encrypted Auth</span>
            <span>1-Click Shield</span>
            <span>Owner Admin Console</span>
          </div>
        </div>
      </div>
    </div>
  );
}

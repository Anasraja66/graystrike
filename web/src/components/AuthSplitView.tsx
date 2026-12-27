"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, ArrowRight, Check, KeyRound, Loader2, LockKeyhole, Mail, ShieldCheck, User } from "lucide-react";

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_STORAGE_KEY = "gs_access_token";
const USER_STORAGE_KEY = "gs_auth_user";

type AuthMode = "login" | "signup";

export default function AuthSplitView({ initialMode = "login" }: { initialMode?: AuthMode }) {
  const router = useRouter();
  const [mode, setMode] = useState<AuthMode>(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [ssoNotice, setSsoNotice] = useState(false);

  // Email 6-digit OTP verification step
  const [otpPending, setOtpPending] = useState(false);
  const [otpPurpose, setOtpPurpose] = useState<"login" | "signup">("login");
  const [otpCode, setOtpCode] = useState("");
  const [otpNotice, setOtpNotice] = useState("");
  const [resending, setResending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setErrorMsg("");
    setOtpNotice("");
    try {
      const cleanEmail = email.trim();
      const res = await fetch(
        mode === "login" ? `${API_BASE}/api/v1/auth/otp/login-challenge` : `${API_BASE}/api/v1/auth/otp/register-challenge`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(
            mode === "login"
              ? { email: cleanEmail, password }
              : {
                  email: cleanEmail,
                  password,
                  full_name: fullName.trim() || "Security Owner",
                  org_name: orgName.trim() || "My Company",
                },
          ),
        },
      );

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorMsg(
          typeof data?.detail === "string"
            ? data.detail
            : Array.isArray(data?.detail) && data.detail[0]?.msg
              ? String(data.detail[0].msg)
              : "Could not complete authentication. Check email and password (min 8 chars).",
        );
        return;
      }

      if (data?.requires_otp) {
        setOtpPurpose(mode);
        setOtpPending(true);
        setOtpCode("");
        setOtpNotice(
          data.message || `A 6-digit login verification code was sent to ${cleanEmail}. Check your inbox.`,
        );
        return;
      }

      if (data?.access_token && typeof window !== "undefined") {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
        if (data.user) window.sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data.user));
        router.push(data.user?.is_superadmin ? "/admin" : "/dashboard");
      }
    } catch {
      setErrorMsg("Unable to reach the GrayStrike API server. Confirm the backend service is running.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyOtp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setErrorMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/auth/otp/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: email.trim(),
          otp_code: otpCode.trim(),
          purpose: otpPurpose,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.access_token) {
        setErrorMsg(typeof data?.detail === "string" ? data.detail : "Invalid or expired 6-digit code.");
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
      setErrorMsg("Unable to verify email code right now.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleResendOtp() {
    setResending(true);
    setErrorMsg("");
    try {
      const res = await fetch(`${API_BASE}/api/v1/auth/otp/resend`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email.trim(), purpose: otpPurpose }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorMsg(typeof data?.detail === "string" ? data.detail : "Could not resend code.");
      } else {
        setOtpNotice(data.message || "Fresh 6-digit code sent to your email.");
      }
    } catch {
      setErrorMsg("Could not resend email verification code.");
    } finally {
      setResending(false);
    }
  }

  return (
    <div className="gs-auth-shell">
      {/* Left 50%: Pennylane Clean White Auth Panel */}
      <div className="gs-auth-left">
        <div className="gs-auth-inner">
          <div className="gs-auth-topbar">
            <Link className="gs-brand" href="/" style={{ color: "var(--teal-deep)" }}>
              <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
                <circle cx="12" cy="14" r="9.5" stroke="#043933" strokeWidth="2.6" />
                <path d="M16 4.8A9.5 9.5 0 0 1 16 23.2" fill="#00eb6e" />
                <circle cx="16.5" cy="14" r="5" fill="#00eb6e" />
              </svg>
              <span>graystrike</span>
            </Link>

            {!otpPending && (
              <button
                type="button"
                className="gs-text-link"
                style={{ background: "transparent", borderTop: 0, borderLeft: 0, borderRight: 0, cursor: "pointer" }}
                onClick={() => {
                  setMode(mode === "login" ? "signup" : "login");
                  setErrorMsg("");
                }}
              >
                {mode === "login" ? "Create account" : "Sign in instead"}
              </button>
            )}
          </div>

          {otpPending ? (
            <>
              <div className="gs-auth-heading">
                <h1>Check your email for the 6-digit code</h1>
                <p>
                  For account protection, enter the 6-digit security code sent to <strong>{email.trim()}</strong>.
                </p>
              </div>

              {otpNotice && <p className="gs-auth-sso-note">{otpNotice}</p>}

              <form className="gs-auth-form" onSubmit={handleVerifyOtp}>
                <label className="gs-field">
                  <span>6-Digit Verification Code *</span>
                  <div className="gs-input-box">
                    <KeyRound aria-hidden="true" />
                    <input
                      type="text"
                      inputMode="numeric"
                      pattern="[0-9]{6}"
                      maxLength={6}
                      required
                      value={otpCode}
                      onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                      placeholder="123456"
                      style={{ letterSpacing: "0.25em", fontWeight: 700 }}
                    />
                  </div>
                </label>

                {errorMsg && <p className="gs-feedback" role="alert">{errorMsg}</p>}

                <button type="submit" className="gs-btn gs-btn-primary gs-auth-submit" disabled={submitting || otpCode.length !== 6}>
                  {submitting ? (
                    <>
                      <span>Verifying code...</span>
                      <Loader2 size={17} className="animate-spin" aria-hidden="true" />
                    </>
                  ) : (
                    <>
                      <span>Verify Code &amp; Sign In</span>
                      <ArrowRight size={17} aria-hidden="true" />
                    </>
                  )}
                </button>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="gs-btn gs-btn-light-outline gs-btn-sm"
                    onClick={() => {
                      setOtpPending(false);
                      setErrorMsg("");
                      setOtpNotice("");
                    }}
                  >
                    <ArrowLeft size={14} aria-hidden="true" /> Back
                  </button>
                  <button
                    type="button"
                    className="gs-btn gs-btn-light-outline gs-btn-sm"
                    disabled={resending}
                    onClick={handleResendOtp}
                  >
                    {resending ? "Sending..." : "Resend 6-digit code"}
                  </button>
                </div>
              </form>
            </>
          ) : (
            <>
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
                onClick={() => setSsoNotice((v) => !v)}
              >
                <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
                  <path fill="#4285F4" d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844c-.209 1.125-.843 2.078-1.796 2.717v2.258h2.908c1.702-1.567 2.684-3.874 2.684-6.615z" />
                  <path fill="#34A853" d="M9 18c2.43 0 4.467-.806 5.956-2.18l-2.908-2.259c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332A8.997 8.997 0 0 0 9 18z" />
                  <path fill="#FBBC05" d="M3.964 10.71A5.41 5.41 0 0 1 3.682 9c0-.593.102-1.17.282-1.71V4.958H.957A8.996 8.996 0 0 0 0 9c0 1.452.348 2.827.957 4.042l3.007-2.332z" />
                  <path fill="#EA4335" d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0A8.997 8.997 0 0 0 .957 4.958L3.964 7.29C4.672 5.163 6.656 3.58 9 3.58z" />
                </svg>
                <span>Continue with Google Workspace</span>
              </button>

              {ssoNotice && (
                <p className="gs-auth-sso-note">
                  Google OAuth is reserved for enterprise SSO configurations. Use Work Email &amp; Password below with 6-digit email verification.
                </p>
              )}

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
                          placeholder="Anas Raja"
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
                          placeholder="Anas Technology Ltd"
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

                {errorMsg && <p className="gs-feedback" role="alert">{errorMsg}</p>}

                <button type="submit" className="gs-btn gs-btn-primary gs-auth-submit" disabled={submitting}>
                  {submitting ? (
                    <>
                      <span>{mode === "signup" ? "Sending verification code..." : "Sending login code..."}</span>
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
                  <span>Protected by 6-digit email verification code</span>
                </div>

                <p className="gs-auth-legal">
                  GrayStrike runs safe checks without breaking your live site, and never changes code without your team&apos;s approval.
                </p>
              </form>
            </>
          )}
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
            <span>Email 2FA Login</span>
            <span>1-Click Shield</span>
            <span>Owner Admin Console</span>
          </div>
        </div>
      </div>
    </div>
  );
}

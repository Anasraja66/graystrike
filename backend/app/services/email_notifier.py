"""
Shared SMTP Email Notification Utility for GrayStrike.
Sends alerts for Team Fix tickets and 24/7 continuous monitoring drops
without blocking callers when SMTP alerts are disabled in dev/testing.
"""

from __future__ import annotations

from email.message import EmailMessage
import html
import logging
import os
import smtplib
from typing import Any, Dict, Optional

logger = logging.getLogger("graystrike.email")


def send_security_notification(
    recipient: str,
    subject: str,
    body: str,
    html_body: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Sends an email via SMTP when GRAYSTRIKE_ENABLE_SMTP_ALERTS=1 and credentials are configured.
    Returns structured delivery telemetry instead of raising on transient SMTP failures.
    """
    clean_recipient = (recipient or "").strip()
    if not clean_recipient:
        return {"sent": False, "reason": "No recipient email address supplied."}

    if os.getenv("GRAYSTRIKE_ENABLE_SMTP_ALERTS", "").strip() != "1":
        return {
            "sent": False,
            "reason": "Saved cleanly (set GRAYSTRIKE_ENABLE_SMTP_ALERTS=1 to send live SMTP emails).",
        }

    host = os.getenv("SMTP_HOST", "").strip()
    port = int(os.getenv("SMTP_PORT", "587") or 587)
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    if (
        not (host and user and password)
        or "your_" in user.lower()
        or "your_" in password.lower()
        or "change" in password.lower()
    ):
        return {
            "sent": False,
            "reason": "SMTP credentials are not configured cleanly.",
        }

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"GrayStrike Security <{user}>"
    msg["To"] = clean_recipient
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")

    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=6.0) as smtp:
                smtp.login(user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=6.0) as smtp:
                smtp.ehlo()
                smtp.starttls()
                smtp.ehlo()
                smtp.login(user, password)
                smtp.send_message(msg)
        return {"sent": True, "recipient": clean_recipient}
    except Exception as exc:
        logger.warning("SMTP notification failed for %s: %s", clean_recipient, exc)
        return {"sent": False, "reason": f"SMTP delivery error: {exc}"}


def send_auth_otp_email(recipient: str, otp_code: str, purpose: str = "login") -> Dict[str, Any]:
    """
    Sends a 6-digit login/signup verification code to the user's email inbox.
    Never logs or exposes the raw OTP in error payloads.
    """
    action_label = "create your workspace" if purpose == "signup" else "sign in to your account"
    subject = "[GrayStrike Security] Your 6-digit login verification code"
    body = (
        f"Hello,\n\n"
        f"Use this 6-digit verification code to {action_label} on GrayStrike:\n\n"
        f"    {otp_code}\n\n"
        f"This code expires in 10 minutes and can only be used once.\n"
        f"If you did not request this code, ignore this message and review your password immediately.\n\n"
        f"— GrayStrike Security"
    )
    return send_security_notification(recipient=recipient, subject=subject, body=body)


def send_welcome_email(
    recipient: str,
    full_name: str = "",
    auth_provider: str = "email",
    unsubscribe_url: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Sends a branded onboarding welcome email on signup or first login (Google or Email)
    with a UK-GDPR/PECR-compliant opt-out footer.
    """
    display_name = (full_name or "").strip() or "there"
    safe_name = html.escape(display_name)
    method_label = "Google Sign-In" if auth_provider == "google" else "Email"
    unsub_line_txt = (
        f"\nManage email preferences or unsubscribe from updates: {unsubscribe_url}\n"
        if unsubscribe_url
        else ""
    )
    unsub_html = (
        f'<p style="margin-top:16px;font-size:12px;color:#64748b;">'
        f'Want fewer updates? <a href="{html.escape(unsubscribe_url, quote=True)}" style="color:#0f766e;">Unsubscribe from GrayStrike product updates</a>.'
        f"</p>"
        if unsubscribe_url
        else ""
    )

    subject = "Welcome to GrayStrike — Your Website Security Workspace Is Ready"
    body = (
        f"Hi {display_name},\n\n"
        f"Welcome to GrayStrike! You signed in cleanly using {method_label}.\n\n"
        f"Here is what you can do right away in your workspace (https://graystrike.co.uk/dashboard):\n"
        f"1. Run a 30-Second Live Check on your website to see your real safety score & passed controls.\n"
        f"2. Download your plain-English UK Cyber Essentials Evidence PDF.\n"
        f"3. Turn on 24/7 Real-Time Monitoring or ask our team to deploy fixes for you.\n\n"
        f"Need help? Reply to this email or open Support right inside your dashboard.\n\n"
        f"— GrayStrike Security Team\n"
        f"https://graystrike.co.uk{unsub_line_txt}"
    )
    html_body = f"""
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;padding:24px;background:#f8fafc;color:#0f172a;">
      <div style="background:#003d3d;color:#ffffff;padding:20px 24px;border-radius:12px 12px 0 0;">
        <strong style="font-size:18px;letter-spacing:-0.01em;">GrayStrike Security</strong>
        <div style="font-size:12px;color:#a7f3d0;margin-top:4px;">Signed in via {html.escape(method_label)}</div>
      </div>
      <div style="background:#ffffff;padding:24px;border:1px solid #e2e8f0;border-top:0;border-radius:0 0 12px 12px;">
        <h2 style="margin:0 0 12px;font-size:20px;color:#0f172a;">Welcome to GrayStrike, {safe_name}!</h2>
        <p style="margin:0 0 14px;font-size:14px;line-height:1.6;color:#334155;">
          Your website security workspace is live and ready. Check your external posture, verify what already passes, and fix gaps without complex setup.
        </p>
        <ul style="padding-left:18px;margin:0 0 18px;font-size:14px;line-height:1.7;color:#334155;">
          <li><strong>30-Second Website Check:</strong> Spot missing headers, cookie flags, and DNS spoofing gaps.</li>
          <li><strong>Cyber Essentials PDF:</strong> Export a clean report showing passed controls &amp; fixes.</li>
          <li><strong>24/7 Monitoring &amp; Team Help:</strong> Watch for security drift or hand fixes straight to our team.</li>
        </ul>
        <a href="https://graystrike.co.uk/dashboard" style="display:inline-block;background:#00bd57;color:#052e16;font-weight:700;text-decoration:none;padding:11px 18px;border-radius:8px;font-size:14px;">
          Open Your Security Dashboard
        </a>
        {unsub_html}
      </div>
    </div>
    """
    return send_security_notification(
        recipient=recipient,
        subject=subject,
        body=body,
        html_body=html_body,
    )

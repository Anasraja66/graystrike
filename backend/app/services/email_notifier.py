"""
Shared SMTP Email Notification Utility for GrayStrike.
Sends alerts for Team Fix tickets and 24/7 continuous monitoring drops
without blocking callers when SMTP alerts are disabled in dev/testing.
"""

from __future__ import annotations

from email.message import EmailMessage
from email.utils import formatdate, make_msgid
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

    domain_part = user.split("@", 1)[1] if "@" in user else "graystrike.co.uk"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"GrayStrike Security <{user}>"
    msg["To"] = clean_recipient
    msg["Reply-To"] = user
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_part)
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
    Sends a clean, personal transactional onboarding email on signup or first login
    crafted to pass strict deliverability checks and land in Gmail Primary.
    """
    display_name = (full_name or "").strip() or "there"
    safe_name = html.escape(display_name)
    method_label = "Google Sign-In" if auth_provider == "google" else "Email"

    subject = "Your GrayStrike security workspace is ready"
    body = (
        f"Hi {display_name},\n\n"
        f"Your GrayStrike account is active via {method_label}.\n\n"
        f"You can open your workspace anytime here:\n"
        f"https://graystrike.co.uk/dashboard\n\n"
        f"From your dashboard you can:\n"
        f"- Run a 30-second live check on your website and view passed controls\n"
        f"- Download your plain-English UK Cyber Essentials PDF report\n"
        f"- Turn on 24/7 monitoring or message our engineers if you need hands-on help\n\n"
        f"Just reply to this email if you would like us to review a domain with you.\n\n"
        f"Best regards,\n"
        f"GrayStrike Security\n"
        f"security@graystrike.co.uk | https://graystrike.co.uk\n"
    )
    html_body = (
        "<div style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;"
        "max-width:580px;margin:0;padding:12px 4px;color:#0f172a;font-size:15px;line-height:1.6;\">"
        f"<p style=\"margin:0 0 14px;\">Hi {safe_name},</p>"
        f"<p style=\"margin:0 0 14px;\">Your GrayStrike account is now active via <strong>{html.escape(method_label)}</strong>.</p>"
        "<p style=\"margin:0 0 10px;\">Open your dashboard anytime at "
        "<a href=\"https://graystrike.co.uk/dashboard\" style=\"color:#0f766e;font-weight:600;\">graystrike.co.uk/dashboard</a> "
        "to:</p>"
        "<ul style=\"margin:0 0 16px;padding-left:20px;\">"
        "<li>Run a 30-second live check on your website and see verified passed controls</li>"
        "<li>Download your plain-English UK Cyber Essentials PDF report</li>"
        "<li>Enable 24/7 monitoring or request direct help from our engineers</li>"
        "</ul>"
        "<p style=\"margin:0 0 16px;\">Simply reply to this email if you want our team to check your site with you.</p>"
        "<p style=\"margin:0;color:#475569;font-size:13.5px;\">"
        "Best regards,<br>"
        "<strong style=\"color:#0f172a;\">GrayStrike Security</strong><br>"
        "security@graystrike.co.uk &middot; graystrike.co.uk"
        "</p>"
        "</div>"
    )
    return send_security_notification(
        recipient=recipient,
        subject=subject,
        body=body,
        html_body=html_body,
    )

"""
Shared SMTP Email Notification Utility for GrayStrike.
Sends alerts for Team Fix tickets and 24/7 continuous monitoring drops
without blocking callers when SMTP alerts are disabled in dev/testing.
"""

from __future__ import annotations

from email.message import EmailMessage
import logging
import os
import smtplib
from typing import Any, Dict

logger = logging.getLogger("graystrike.email")


def send_security_notification(
    recipient: str,
    subject: str,
    body: str,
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
    msg["From"] = user
    msg["To"] = clean_recipient
    msg.set_content(body)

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

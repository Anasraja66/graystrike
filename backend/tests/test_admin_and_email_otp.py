"""
Tests for GrayStrike Email 6-Digit OTP Login Protection, Security Headers Middleware,
Ticket Booking, and Owner Admin Console RBAC (/api/v1/admin).
"""

import os
import uuid
from unittest.mock import patch
from fastapi.testclient import TestClient

from backend.app.main import app


client = TestClient(app)


def test_security_headers_present_on_api_and_no_store_on_auth():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

    unauth_admin = client.get("/api/v1/admin/overview")
    assert unauth_admin.status_code == 401
    assert unauth_admin.headers.get("cache-control") == "no-store"


def test_email_otp_signup_login_lockout_and_success():
    unique_email = f"otpuser-{uuid.uuid4().hex[:8]}@company.co.uk"
    captured_codes = []

    def fake_send_otp(recipient: str, otp_code: str, purpose: str = "login"):
        captured_codes.append((recipient, otp_code, purpose))
        return {"sent": True, "recipient": recipient}

    with (
        patch("app.api.v1.auth.send_auth_otp_email", side_effect=fake_send_otp),
        patch("backend.app.api.v1.auth.send_auth_otp_email", side_effect=fake_send_otp),
    ):
        reg_res = client.post(
            "/api/v1/auth/otp/register-challenge",
            json={
                "email": unique_email,
                "password": "StrongPassword123!",
                "full_name": "Test Buyer",
                "org_name": "Buyer Ltd",
            },
        )
        assert reg_res.status_code == 200
        assert reg_res.json()["requires_otp"] is True
        assert reg_res.json()["email_sent"] is True
        assert len(captured_codes) == 1
        signup_otp = captured_codes[0][1]
        assert len(signup_otp) == 6 and signup_otp.isdigit()

        # 5 wrong attempts must lock out the active OTP
        for _ in range(5):
            bad_verify = client.post(
                "/api/v1/auth/otp/verify",
                json={"email": unique_email, "otp_code": "000000", "purpose": "signup"},
            )
            assert bad_verify.status_code == 401

        # Even original OTP is now invalidated after 5 failed attempts
        locked_verify = client.post(
            "/api/v1/auth/otp/verify",
            json={"email": unique_email, "otp_code": signup_otp, "purpose": "signup"},
        )
        assert locked_verify.status_code == 401

        # Resend issues fresh valid 6-digit OTP and verifies cleanly
        resend_res = client.post(
            "/api/v1/auth/otp/resend",
            json={"email": unique_email, "purpose": "signup"},
        )
        assert resend_res.status_code == 200
        fresh_otp = captured_codes[-1][1]

        ok_verify = client.post(
            "/api/v1/auth/otp/verify",
            json={"email": unique_email, "otp_code": fresh_otp, "purpose": "signup"},
        )
        assert ok_verify.status_code == 200
        tok_body = ok_verify.json()
        assert tok_body["access_token"]
        assert tok_body["user"]["is_superadmin"] is False

        # Login challenge requires valid password then emits login OTP
        bad_pw = client.post(
            "/api/v1/auth/otp/login-challenge",
            json={"email": unique_email, "password": "WrongPassword!"},
        )
        assert bad_pw.status_code == 401

        login_chal = client.post(
            "/api/v1/auth/otp/login-challenge",
            json={"email": unique_email, "password": "StrongPassword123!"},
        )
        assert login_chal.status_code == 200
        login_otp = captured_codes[-1][1]
        login_ok = client.post(
            "/api/v1/auth/otp/verify",
            json={"email": unique_email, "otp_code": login_otp, "purpose": "login"},
        )
        assert login_ok.status_code == 200
        assert login_ok.json()["access_token"]


def test_owner_admin_rbac_tickets_users_and_activity():
    # Regular user registers -> is_superadmin=False -> MUST get 403 on /api/v1/admin/*
    reg_email = f"regular-{uuid.uuid4().hex[:8]}@sme.co.uk"
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": reg_email,
            "password": "StrongPassword123!",
            "full_name": "Regular User",
            "org_name": "SME Client",
        },
    )
    assert reg_res.status_code == 201
    reg_tok = reg_res.json()["access_token"]
    reg_user_id = reg_res.json()["user"]["id"]

    assert client.get("/api/v1/admin/overview", headers={"Authorization": f"Bearer {reg_tok}"}).status_code == 403
    assert client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {reg_tok}"}).status_code == 403
    assert client.get("/api/v1/admin/tickets", headers={"Authorization": f"Bearer {reg_tok}"}).status_code == 403

    # Regular user books a support ticket via /api/v1/audit/tickets
    book_res = client.post(
        "/api/v1/audit/tickets",
        headers={"Authorization": f"Bearer {reg_tok}"},
        json={
            "subject": "Need Cloudflare Shield help",
            "target_domain": "sme-client.co.uk",
            "notes": "Please configure HSTS and DMARC",
            "preferred_channel": "whatsapp",
            "contact_handle": "+447700900123",
        },
    )
    assert book_res.status_code == 200
    ticket_id = book_res.json()["request_id"]

    # Bootstrap owner account via env inside TestClient lifespan
    owner_email = f"owner-{uuid.uuid4().hex[:6]}@graystrike.co.uk"
    owner_pw = "OwnerSecretPass123!"
    with patch.dict(
        os.environ,
        {"GRAYSTRIKE_OWNER_EMAIL": owner_email, "GRAYSTRIKE_OWNER_PASSWORD": owner_pw},
    ):
        with TestClient(app) as admin_client:
            login_res = admin_client.post(
                "/api/v1/auth/login",
                data={"username": owner_email, "password": owner_pw},
            )
            assert login_res.status_code == 200
            owner_tok = login_res.json()["access_token"]
            assert login_res.json()["user"]["is_superadmin"] is True

            ov = admin_client.get("/api/v1/admin/overview", headers={"Authorization": f"Bearer {owner_tok}"})
            assert ov.status_code == 200
            assert ov.json()["total_users"] >= 2

            tkt_list = admin_client.get("/api/v1/admin/tickets", headers={"Authorization": f"Bearer {owner_tok}"})
            assert tkt_list.status_code == 200
            ids = {t["request_id"] for t in tkt_list.json()["tickets"]}
            assert ticket_id in ids

            upd = admin_client.patch(
                f"/api/v1/admin/tickets/{ticket_id}",
                headers={"Authorization": f"Bearer {owner_tok}"},
                json={"status": "RESOLVED", "admin_note": "Configured Cloudflare and DMARC"},
            )
            assert upd.status_code == 200
            assert upd.json()["status"] == "RESOLVED"

            # Owner can suspend regular user
            susp = admin_client.patch(
                f"/api/v1/admin/users/{reg_user_id}/status",
                headers={"Authorization": f"Bearer {owner_tok}"},
                json={"is_active": False},
            )
            assert susp.status_code == 200
            assert susp.json()["is_active"] is False

            # Suspended user cannot request OTP login
            blocked_login = admin_client.post(
                "/api/v1/auth/otp/login-challenge",
                json={"email": reg_email, "password": "StrongPassword123!"},
            )
            assert blocked_login.status_code == 403


def test_firebase_google_auth_config_and_token_verification():
    cfg_res = client.get("/api/v1/auth/google/config")
    assert cfg_res.status_code == 200
    assert cfg_res.json()["projectId"]

    bad_res = client.post("/api/v1/auth/google", json={"id_token": "not-a-valid-jwt"})
    assert bad_res.status_code == 401

    google_email = f"guser-{uuid.uuid4().hex[:8]}@company.co.uk"

    async def fake_verify(id_token: str, expected_project_id=None):
        assert id_token == "valid-firebase-id-token"
        return {
            "uid": "firebase-uid-123",
            "email": google_email,
            "full_name": "Google Founder",
            "picture": None,
        }

    with (
        patch("app.api.v1.auth.verify_firebase_id_token", side_effect=fake_verify),
        patch("backend.app.api.v1.auth.verify_firebase_id_token", side_effect=fake_verify),
    ):
        g_res = client.post("/api/v1/auth/google", json={"id_token": "valid-firebase-id-token"})
        assert g_res.status_code == 200
        body = g_res.json()
        assert body["access_token"]
        assert body["user"]["email"] == google_email
        assert body["user"]["is_superadmin"] is False


def test_support_chatbot_and_public_ticket_booking():
    chat_res = client.post(
        "/api/v1/audit/support-chat",
        json={"message": "I want to contact team and book a ticket", "current_domain": "elixlumi.com"},
    )
    assert chat_res.status_code == 200
    assert chat_res.json()["suggest_booking"] is True
    assert "elixlumi.com" in chat_res.json()["reply"]

    tkt_res = client.post(
        "/api/v1/audit/public-ticket",
        json={
            "requester_email": "buyer@elixlumi.com",
            "subject": "Help setting up DMARC via chatbot",
            "target_domain": "elixlumi.com",
            "notes": "Contact on WhatsApp please",
            "preferred_channel": "whatsapp",
            "contact_handle": "+447700900999",
        },
    )
    assert tkt_res.status_code == 200
    assert tkt_res.json()["request_id"].startswith("tkt_")


def test_welcome_email_and_marketing_opt_in_on_signup_google_and_unsubscribe():
    sent_calls = []

    def fake_welcome(recipient: str, full_name: str = "", auth_provider: str = "email", unsubscribe_url=None):
        sent_calls.append({
            "recipient": recipient,
            "full_name": full_name,
            "auth_provider": auth_provider,
            "unsubscribe_url": unsubscribe_url,
        })
        return {"sent": True, "recipient": recipient}

    reg_email = f"welcome-{uuid.uuid4().hex[:8]}@company.co.uk"
    google_email = f"gwelcome-{uuid.uuid4().hex[:8]}@company.co.uk"

    async def fake_verify(id_token: str, expected_project_id=None):
        return {"uid": "g-uid-welcome", "email": google_email, "full_name": "Google Welcome", "picture": None}

    with (
        patch("app.api.v1.auth.send_welcome_email", side_effect=fake_welcome),
        patch("backend.app.api.v1.auth.send_welcome_email", side_effect=fake_welcome),
        patch("app.api.v1.auth.verify_firebase_id_token", side_effect=fake_verify),
        patch("backend.app.api.v1.auth.verify_firebase_id_token", side_effect=fake_verify),
    ):
        r1 = client.post(
            "/api/v1/auth/register",
            json={
                "email": reg_email,
                "password": "StrongPassword123!",
                "full_name": "Email Founder",
                "org_name": "Welcome Co",
                "marketing_opt_in": True,
            },
        )
        assert r1.status_code == 201

        r2 = client.post(
            "/api/v1/auth/google",
            json={"id_token": "valid-firebase-id-token", "marketing_opt_in": True},
        )
        assert r2.status_code == 200

        # Allow any background to_thread task to flush cleanly
        import time as _time
        for _ in range(20):
            if len(sent_calls) >= 2:
                break
            _time.sleep(0.05)

    assert len(sent_calls) == 2
    by_email = {c["recipient"]: c for c in sent_calls}
    assert by_email[reg_email]["auth_provider"] == "email"
    assert by_email[google_email]["auth_provider"] == "google"
    assert "unsubscribe" in (by_email[reg_email]["unsubscribe_url"] or "")

    from backend.app.services.persistence_store import persistence_store
    contacts = {c["email"]: c for c in persistence_store.list_marketing_contacts_admin(limit=500)}
    assert contacts[reg_email]["marketing_opt_in"] is True
    assert contacts[reg_email]["welcome_email_sent"] is True
    assert contacts[google_email]["auth_provider"] == "google"

    # One-click unsubscribe respects token verification
    unsub_bad = client.get(f"/api/v1/auth/marketing/unsubscribe?email={reg_email}&token=wrong")
    assert unsub_bad.status_code == 400
    unsub_ok = client.get(
        f"/api/v1/auth/marketing/unsubscribe?email={reg_email}&token={contacts[reg_email]['unsubscribe_token']}"
    )
    assert unsub_ok.status_code == 200
    updated = {c["email"]: c for c in persistence_store.list_marketing_contacts_admin(limit=500)}
    assert updated[reg_email]["unsubscribed"] is True
    assert updated[reg_email]["marketing_opt_in"] is False


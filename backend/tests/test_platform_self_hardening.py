from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_platform_headers_csp_trusted_host_and_cors_strict():
    ok_resp = client.get(
        "/health",
        headers={"Origin": "https://evil-attacker.com"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.headers.get("x-content-type-options") == "nosniff"
    assert ok_resp.headers.get("x-frame-options") == "DENY"
    assert ok_resp.headers.get("cross-origin-resource-policy") == "same-origin"
    assert ok_resp.headers.get("cross-origin-opener-policy") == "same-origin-allow-popups"
    assert "frame-ancestors 'none'" in ok_resp.headers.get("content-security-policy", "")
    assert "access-control-allow-origin" not in ok_resp.headers
    assert "x-powered-by" not in ok_resp.headers

    forged_host = client.get("/health", headers={"Host": "evil-attacker.com"})
    assert forged_host.status_code == 400


def test_github_routes_require_auth_and_webhook_fails_closed(monkeypatch):
    unauth_pr = client.post(
        "/api/v1/github/create-remediation-pr",
        json={
            "repository": "Anasraja66/graystrike",
            "file_path": "app.js",
            "repaired_code": "const x = 1;",
        },
    )
    assert unauth_pr.status_code == 401

    unauth_app = client.post(
        "/api/v1/github/approve-pr",
        json={
            "pr_number": 1,
            "remediation_branch": "graystrike/fix-1",
            "decision": "approve",
            "reviewer": "spoofed@evil.com",
        },
    )
    assert unauth_app.status_code == 401

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "top-secret-webhook-key")
    missing_sig = client.post("/api/v1/github/webhook", json={"action": "opened"})
    assert missing_sig.status_code == 401


def test_sast_validates_repo_identifiers_and_caps_payload_and_swarm_blocks_prod_ssrf(monkeypatch):
    bad_owner = client.post(
        "/api/v1/sast/analyze",
        json={"owner": "../etc/passwd", "repo": "graystrike"},
    )
    assert bad_owner.status_code == 400

    oversized = client.post(
        "/api/v1/sast/analyze-local",
        json={"files": {"big.js": "a" * 260_000}},
    )
    assert oversized.status_code == 413

    monkeypatch.setenv("ENVIRONMENT", "production")
    loopback_ssrf = client.post(
        "/api/v1/swarm/audit",
        json={
            "live_endpoint_url": "http://127.0.0.1:8000/api/v1/admin/overview",
            "allow_loopback": True,
        },
    )
    assert loopback_ssrf.status_code == 400


def test_scanner_checks_apex_spf_dmarc_for_www_and_consolidates_cookies(monkeypatch):
    from types import SimpleNamespace
    import dns.resolver
    from app.services.real_url_scanner import RealURLScanner

    scanner = RealURLScanner()
    assert scanner._email_domain_candidates("www.propertyfinder.ae") == [
        "www.propertyfinder.ae",
        "propertyfinder.ae",
    ]

    class _FakeResolver:
        timeout = 3.0
        lifetime = 3.0

        def resolve(self, qname, rdtype):
            if qname == "propertyfinder.ae" and rdtype == "TXT":
                return ['"v=spf1 include:_spf.google.com -all"']
            if qname == "_dmarc.propertyfinder.ae" and rdtype == "TXT":
                return ['"v=DMARC1; p=reject;"']
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "Resolver", lambda: _FakeResolver())
    email_finding = scanner._check_email_spoofing_posture("www.propertyfinder.ae")
    assert email_finding is None

    # Only non-auth cookies -> 1 consolidated LOW finding, NOT 6 duplicated rows
    base_headers = {
        "strict-transport-security": "max-age=31536000",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'self'",
    }
    findings = scanner._analyze_http_posture(
        current_url="https://www.propertyfinder.ae/",
        is_https=True,
        status_code=200,
        resp_headers=base_headers,
        raw_set_cookies=[
            "enable-cookie-consent=1; Path=/",
            "country-code=ae; Path=/",
            "website_ab_tests=a; Path=/",
            "flagship_user_id=123; Path=/",
            "anonymous_user_id=456; Path=/",
            "initial-visit-date=2026; Path=/",
        ],
        cors_headers={},
    )
    cookie_findings = [f for f in findings if f.get("cwe") == "CWE-614"]
    assert len(cookie_findings) == 1
    assert cookie_findings[0]["severity"] == "LOW"
    assert "(6 cookies)" in cookie_findings[0]["title"]

    # Auth/session cookie without HttpOnly/Secure/SameSite -> MEDIUM consolidated finding
    auth_findings = scanner._analyze_http_posture(
        current_url="https://example.com/",
        is_https=True,
        status_code=200,
        resp_headers=base_headers,
        raw_set_cookies=["session_id=abc123; Path=/"],
        cors_headers={},
    )
    auth_cookie_findings = [f for f in auth_findings if f.get("cwe") == "CWE-614"]
    assert len(auth_cookie_findings) == 1
    assert auth_cookie_findings[0]["severity"] == "MEDIUM"


def test_posture_verdict_passed_checks_and_pdf_evidence_pack():
    from backend.app.services.unified_audit_service import UnifiedAuditService

    summary = UnifiedAuditService._build_posture_summary(
        target_domain="propertyfinder.ae",
        security_score=70,
        scan_mode_label="PUBLIC_QUICK_HEALTH_CHECK",
        findings=[
            {"cwe": "CWE-319", "title": "Missing HSTS", "severity": "MEDIUM"},
            {"cwe": "CWE-1021", "title": "Missing XFO", "severity": "MEDIUM"},
            {"cwe": "CWE-693", "title": "Missing CSP", "severity": "MEDIUM"},
        ],
        http_telemetry={
            "is_https": True,
            "tls_telemetry": {"tls_version": "TLSv1.3", "ssl_expires_in_days": 120},
        },
        owner_org_id="public",
    )
    verdict = summary["posture_verdict"]
    assert "70/100" in verdict["headline"]
    assert "hacking" not in verdict["headline"].lower()
    assert "not an absolute guarantee" in verdict["uk_scope_notice"].lower()

    passed_ids = {c["id"] for c in summary["passed_checks"]}
    assert {"https_tls", "email_spoofing", "cors_isolation", "mime_sniffing"}.issubset(passed_ids)
    assert "hsts_enforced" not in passed_ids

    rt = summary["realtime_management"]
    assert "HTTPS / TLS Certificate" in rt["checked_live_now"]

    pack_json = client.post(
        "/api/v1/audit/cyber-essentials-pack",
        json={
            "target_domain": "propertyfinder.ae",
            "security_score": 70,
            "risk_band": "SOME_RISKS_FOUND",
            "findings": [{"cwe": "CWE-319", "title": "Missing HSTS", "severity": "MEDIUM"}],
            "format": "json",
        },
    )
    assert pack_json.status_code == 200
    body = pack_json.json()
    assert "70/100" in body["posture_verdict"]["headline"]
    assert len(body["passed_checks"]) >= 3
    assert len(body["realtime_management"]["checked_live_now"]) >= 4

    pack_pdf = client.post(
        "/api/v1/audit/cyber-essentials-pack",
        json={
            "target_domain": "propertyfinder.ae",
            "security_score": 70,
            "risk_band": "SOME_RISKS_FOUND",
            "posture_verdict": verdict,
            "passed_checks": summary["passed_checks"],
            "realtime_management": rt,
            "findings": [{"cwe": "CWE-319", "title": "Missing HSTS", "severity": "MEDIUM"}],
            "format": "pdf",
        },
    )
    assert pack_pdf.status_code == 200
    assert pack_pdf.content.startswith(b"%PDF")



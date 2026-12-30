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

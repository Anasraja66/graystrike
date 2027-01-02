import pytest
from unittest.mock import patch, MagicMock
import httpx

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.services.unified_audit_service import UnifiedAuditService, AuditRequest
from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError
from backend.app.services.cegis_repair_engine import CEGISRepairEngine
from backend.app.services.three_layer_safety_engine import FunctionalAssuranceLayer
from backend.app.services.audit_telemetry_store import SlidingWindowRateLimiter, RateLimitExceededError, audit_telemetry_store
from backend.app.services.cloud_waf_shield_service import cloud_waf_shield_service
from backend.app.services.dependency_vuln_scanner import dependency_vuln_scanner
from backend.app.services.domain_verification import domain_verification_service
from backend.app.api.v1 import audit as audit_api


def test_ssrf_guard_blocks_internal_and_metadata_targets():
    service = UnifiedAuditService()

    blocked_targets = [
        "http://127.0.0.1:8000/admin",
        "http://localhost/api",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.15/internal",
        "http://192.168.1.1/",
        "http://[::1]/",
        "file:///etc/passwd",
        "http://metadata.google.internal/computeMetadata/v1/",
    ]

    for url in blocked_targets:
        res = service.run_url_security_audit(AuditRequest(target_url=url, scan_mode="live"))
        assert res["status"] == "BLOCKED_SSRF_RISK", f"Failed to block SSRF target: {url}"

    # Verify DNS rebinding / private DNS resolution check
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(2, 1, 6, "", ("172.16.0.10", 443))]
        with pytest.raises(SSRFBlockedError):
            SSRFGuard.validate_url("https://rebind-attacker.example.com", resolve_dns=True)

    # Verify HTTP redirect to cloud metadata IP is blocked
    with pytest.raises(SSRFBlockedError):
        SSRFGuard.validate_redirect_target("https://example.com", "http://169.254.169.254/latest/meta-data/")


def test_z3_verification_fails_closed():
    cegis = CEGISRepairEngine()

    # 1. Unsupported fault_type must fail closed
    ok_unsupported, reason = cegis.z3_cegis_verify("UNKNOWN_EXOTIC_FAULT", "console.log('ok');")
    assert ok_unsupported is False
    assert "fail-closed" in (reason or "").lower()

    # 2. Z3 UNKNOWN / timeout must fail closed
    mock_solver = MagicMock()
    mock_solver.check.return_value = "unknown_result"
    ok_unknown, reason_unknown = cegis._check_unsat_or_fail_closed(mock_solver, "SAT")
    assert ok_unknown is False
    assert "fail-closed" in (reason_unknown or "").lower()

    # 3. FunctionalAssuranceLayer must reject status='repaired' if smt_verified is False
    layer_f = FunctionalAssuranceLayer()
    ok_f, details = layer_f.verify({"status": "APPROVED"}, {"status": "repaired", "smt_verified": False})
    assert ok_f is False
    assert "fail-closed" in details["reason"].lower()


def _verify_domain_via_mock_txt(domain_url: str) -> None:
    challenge = domain_verification_service.issue_challenge(domain_url)
    fake_rdata = MagicMock()
    fake_rdata.strings = [challenge["token"].encode("utf-8")]
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.domain_verification.dns.resolver.resolve", return_value=[fake_rdata]):
            res = domain_verification_service.confirm_verification(domain_url)
            assert res["verified"] is True


def test_live_scan_blocks_unverified_domain_and_verifies_via_dns_and_http():
    domain_verification_service.reset()
    service = UnifiedAuditService()
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        blocked = service.run_url_security_audit(
            AuditRequest(target_url="https://unverified-target.example.com", scan_mode="live")
        )
    assert blocked["status"] == "BLOCKED_UNVERIFIED_DOMAIN"
    assert blocked["demo_fallback_available"] is True
    assert blocked["challenge"]["token"].startswith("graystrike-verify=")
    assert blocked["challenge"]["dns_txt_record"]["host"] == "_graystrike-verify.unverified-target.example.com"

    not_found_resp = MagicMock(spec=httpx.Response)
    not_found_resp.status_code = 404
    not_found_resp.text = ""

    # Without TXT or well-known file, verification remains pending
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.domain_verification.dns.resolver.resolve", side_effect=Exception("NXDOMAIN")):
            with patch("backend.app.services.domain_verification.httpx.Client") as mock_http:
                mock_http.return_value.__enter__.return_value.get.return_value = not_found_resp
                pending = domain_verification_service.confirm_verification("https://unverified-target.example.com")
    assert pending["verified"] is False
    assert pending["status"] == "PENDING_TOKEN_NOT_FOUND"

    # DNS TXT verification succeeds
    fake_rdata = MagicMock()
    fake_rdata.strings = [blocked["challenge"]["token"].encode("utf-8")]
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.domain_verification.dns.resolver.resolve", return_value=[fake_rdata]):
            verified_dns = domain_verification_service.confirm_verification("https://unverified-target.example.com")
    assert verified_dns["verified"] is True
    assert verified_dns["method"] == "DNS_TXT"
    assert domain_verification_service.is_verified("https://unverified-target.example.com") is True

    # HTTP well-known fallback verification succeeds cleanly with SSRFGuard
    ch_http = domain_verification_service.issue_challenge("https://wellknown.example.com")
    ok_resp = MagicMock(spec=httpx.Response)
    ok_resp.status_code = 200
    ok_resp.text = ch_http["token"]
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.domain_verification.dns.resolver.resolve", side_effect=Exception("No TXT")):
            with patch("backend.app.services.domain_verification.httpx.Client") as mock_http:
                mock_http.return_value.__enter__.return_value.get.return_value = ok_resp
                verified_http = domain_verification_service.confirm_verification("https://wellknown.example.com")
    assert verified_http["verified"] is True
    assert verified_http["method"] == "HTTP_WELL_KNOWN"

    # SSRF guard prevents challenge/confirm against internal IPs
    with pytest.raises(SSRFBlockedError):
        domain_verification_service.issue_challenge("http://127.0.0.1/admin")


def test_api_returns_403_with_challenge_for_unverified_domain():
    domain_verification_service.reset()
    test_app = FastAPI()
    test_app.include_router(audit_api.router, prefix="/api/v1")
    client = TestClient(test_app)
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        resp = client.post(
            "/api/v1/audit/run-url-audit",
            json={"target_url": "https://api-gate.example.com", "scan_mode": "live"},
        )
    assert resp.status_code == 403
    detail = resp.json()["detail"]
    assert detail["status"] == "BLOCKED_UNVERIFIED_DOMAIN"
    assert detail["challenge"]["domain"] == "api-gate.example.com"


def test_live_url_audit_with_real_http_inspection():
    domain_verification_service.reset()
    service = UnifiedAuditService()
    _verify_domain_via_mock_txt("https://example.com")

    # Mock public DNS and HTTP response to inspect real scanner logic deterministically
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    main_headers = httpx.Headers([
        ("server", "nginx/1.18.0"),
        ("x-powered-by", "Express"),
        ("set-cookie", "session_id=abc123; Path=/"),
    ])
    main_resp = MagicMock(spec=httpx.Response)
    main_resp.is_redirect = False
    main_resp.status_code = 200
    main_resp.headers = main_headers
    main_resp.text = '<html><a href="/login">Login</a><script>fetch("/api/v1/profile")</script></html>'

    cors_headers = httpx.Headers([
        ("access-control-allow-origin", "https://untrusted-audit-probe.example"),
        ("access-control-allow-credentials", "true"),
    ])
    cors_resp = MagicMock(spec=httpx.Response)
    cors_resp.status_code = 200
    cors_resp.headers = cors_headers

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
            mock_client = mock_client_cls.return_value.__enter__.return_value
            mock_client.get.side_effect = [main_resp, cors_resp]

            res = service.run_url_security_audit(
                AuditRequest(target_url="https://example.com", scan_mode="live")
            )

    assert res["scan_mode"] == "LIVE_HTTP_EASM_INSPECTION"
    assert res["target_domain"] == "example.com"
    assert res["domain_verification"]["verified"] is True
    assert res["evaluation_mode"] == "EVIDENCE_BASED_DETERMINISTIC_QUORUM"
    assert res["http_telemetry"]["http_status"] == 200
    assert "https://example.com/login" in res["discovered_endpoints"]
    assert "https://example.com/api/v1/profile" in res["discovered_endpoints"]
    assert len(res["agent_audit_log"]) == res["findings_count"]
    assert len(res["limitations"]) >= 2
    assert res["compliance_readiness"]["eu_nis2"] == "SUPPORTS_ARTICLE_21_WORKFLOW"
    assert "certification_disclaimer" in res["compliance_readiness"]

    by_cwe = {f["cwe"]: f for f in res["findings"]}
    # Modeled findings must pass Z3 UNSAT
    assert by_cwe["CWE-319"]["z3_verdict"] == "VERIFIED_UNSAT"
    assert by_cwe["CWE-942"]["z3_verdict"] == "VERIFIED_UNSAT"
    assert by_cwe["CWE-942"]["evidence"]["response_status"] == 200
    # Unmodeled header findings must NOT falsely claim Z3 proof
    assert by_cwe["CWE-1021"]["smt_verified"] is False
    assert by_cwe["CWE-1021"]["z3_verdict"] == "NOT_MODELED_IN_Z3"
    assert by_cwe["CWE-614"]["smt_verified"] is False

    # Independent evaluators must genuinely abstain/escalate on unmodeled findings instead of rubber-stamping
    votes_by_cwe = {entry["cwe"]: entry for entry in res["agent_audit_log"]}
    assert votes_by_cwe["CWE-319"]["votes"]["z3_subset_verifier"] == "APPROVE"
    assert votes_by_cwe["CWE-319"]["quorum_decision"] == "COMMITTED"
    assert votes_by_cwe["CWE-1021"]["votes"]["z3_subset_verifier"] == "ABSTAIN_NOT_MODELED_IN_Z3"
    assert votes_by_cwe["CWE-1021"]["votes"]["patch_regression_evaluator"] == "ABSTAIN_NO_REGRESSION_ORACLE"
    assert votes_by_cwe["CWE-1021"]["quorum_decision"] == "HUMAN_REVIEW_REQUIRED"


def test_demo_simulation_mode_explicitly_labeled():
    service = UnifiedAuditService()

    req = AuditRequest(
        target_url="https://elixlumi.com",
        client_name="Elixlumi Enterprise",
        user_role="secops_admin",
        environment="ci_cd_sandbox",
        scan_mode="demo",
    )

    res = service.run_url_security_audit(req)

    assert res["status"] == "AUDIT_COMPLETE_REMEDIATED"
    assert res["scan_mode"] == "SANDBOX_DEMO_SIMULATION"
    assert res["target_domain"] == "elixlumi.com"
    assert res["findings_count"] == 3

    contracts = res["three_layer_contracts"]
    assert contracts["Sigma_U"]["status"] == "APPROVED"
    assert contracts["Sigma_O"]["odd_membership"] is True
    assert contracts["Sigma_F"]["smt_soundness"] == "UNSAT_SAFE"

    for f in res["findings"]:
        assert f["smt_verified"] is True
        assert f["z3_verdict"] == "VERIFIED_UNSAT"
        assert f["unified_diff"] is not None
        assert f["regression_verification"]["regression_passed"] is True

    assert res["human_approval_gate"]["requires_human_approval"] is True
    assert res["human_approval_gate"]["direct_merge_to_main_blocked"] is True
    assert "audit_id" in res

    updated = audit_telemetry_store.update_human_decision(res["audit_id"], "approve", "anas.raja")
    assert updated is not None
    assert updated["human_approval_gate"]["status"] == "APPROVED_BY_HUMAN"


def test_audit_rate_limiter_blocks_bursts():
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    limiter.check_and_consume("198.51.100.10")
    limiter.check_and_consume("198.51.100.10")
    with pytest.raises(RateLimitExceededError):
        limiter.check_and_consume("198.51.100.10")


def test_cloud_waf_shield_activation_and_ssrf_block():
    shield = cloud_waf_shield_service.activate_shield(
        target_url_or_domain="https://myinvestin.co.uk",
        cwe_ids=["CWE-89", "CWE-942", "CWE-319"],
        provider="cloudflare"
    )
    assert shield["status"] == "SHIELD_ACTIVE"
    assert shield["domain"] == "myinvestin.co.uk"
    assert shield["active_waf_rules"] == 3
    assert any("myinvestin.co.uk" in r["rule_snippet"] for r in shield["rules"])

    with pytest.raises(SSRFBlockedError):
        cloud_waf_shield_service.activate_shield("http://127.0.0.1")

    deact = cloud_waf_shield_service.deactivate_shield("https://myinvestin.co.uk")
    assert deact["status"] == "SHIELD_DEACTIVATED"
    assert deact["was_active"] is True


def test_dependency_vuln_scanner_npm_and_pypi():
    pkg_json = '{"dependencies": {"lodash": "^4.17.15", "express": "^4.19.2"}}'
    npm_res = dependency_vuln_scanner.scan_package_json(pkg_json)
    assert npm_res["status"] == "VULNERABILITIES_FOUND"
    assert npm_res["vulnerable_count"] == 1
    assert npm_res["findings"][0]["package"] == "lodash"
    assert npm_res["findings"][0]["cve"] == "CVE-2021-23337"

    req_txt = "django==4.1.0\nrequests==2.32.3\n"
    py_res = dependency_vuln_scanner.scan_requirements_txt(req_txt)
    assert py_res["status"] == "VULNERABILITIES_FOUND"
    assert py_res["vulnerable_count"] == 1
    assert py_res["findings"][0]["package"] == "django"


def test_authenticated_scan_does_not_forward_creds_cross_origin():
    service = UnifiedAuditService()
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    redirect_resp = MagicMock(spec=httpx.Response)
    redirect_resp.is_redirect = True
    redirect_resp.headers = httpx.Headers([("location", "https://external-cdn.example.org/landing")])

    final_resp = MagicMock(spec=httpx.Response)
    final_resp.is_redirect = False
    final_resp.status_code = 200
    final_resp.headers = httpx.Headers([("strict-transport-security", "max-age=31536000"), ("x-frame-options", "DENY"), ("x-content-type-options", "nosniff")])
    final_resp.text = "<html></html>"

    cors_resp = MagicMock(spec=httpx.Response)
    cors_resp.status_code = 200
    cors_resp.headers = httpx.Headers([])

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
            mock_client = mock_client_cls.return_value.__enter__.return_value
            mock_client.get.side_effect = [redirect_resp, final_resp, cors_resp]

            res = service.run_url_security_audit(
                AuditRequest(
                    target_url="https://app.example.com/dashboard",
                    scan_mode="live",
                    require_verified_domain=False,
                    auth_headers={"Authorization": "Bearer secret_jwt_token", "Host": "evil.com"},
                    package_json_content='{"dependencies": {"minimist": "1.2.5"}}',
                )
            )

    # First call (same-origin) includes Authorization (never disallowed Host); second call (cross-origin) omits Authorization!
    first_call_headers = mock_client.get.call_args_list[0].kwargs["headers"]
    second_call_headers = mock_client.get.call_args_list[1].kwargs["headers"]
    assert first_call_headers.get("Authorization") == "Bearer secret_jwt_token"
    assert "Host" not in first_call_headers
    assert "Authorization" not in second_call_headers
    assert res["http_telemetry"]["authenticated_scan"] is True
    assert len(res["dependency_findings"]) == 1
    assert res["dependency_findings"][0]["package"] == "minimist"


def test_persistence_store_survives_reinstantiation(tmp_path):
    from backend.app.services.persistence_store import PersistenceStore

    db_file = tmp_path / "restart_check.db"
    db_url = f"sqlite:///{db_file}"

    store_1 = PersistenceStore(db_url=db_url)
    store_1.mark_domain_verified("persist.example.com", "DNS_TXT", "graystrike-verify=abc123", 1000.0, 9999999999.0)
    store_1.save_audit(
        {
            "audit_id": "aud_persist_01",
            "timestamp": 12345.0,
            "scan_mode": "SANDBOX_DEMO_SIMULATION",
            "target_domain": "persist.example.com",
            "status": "AUDIT_COMPLETE_REMEDIATED",
            "findings_count": 2,
            "z3_verdicts": [],
            "agent_audit_log": [],
            "human_approval_gate": {"status": "AWAITING_HUMAN_APPROVAL"},
        },
        owner_org_id="org_alpha",
    )
    store_1.save_shield({
        "domain": "persist.example.com",
        "shield_id": "shd_persist",
        "provider": "cloudflare",
        "remote_deployed": False,
        "activated_at": 12345.0,
    })

    # Re-instantiate fresh PersistenceStore instance (simulating API server restart)
    store_2 = PersistenceStore(db_url=db_url)
    dom = store_2.get_domain("persist.example.com")
    assert dom is not None and dom["is_verified"] is True
    audits = store_2.get_recent_audits(owner_org_id="org_alpha")
    assert len(audits) == 1 and audits[0]["audit_id"] == "aud_persist_01"
    shield = store_2.get_shield("persist.example.com")
    assert shield is not None and shield["shield_id"] == "shd_persist"


def test_audit_logs_and_decision_require_jwt_and_enforce_tenant_rbac():
    from datetime import datetime, timedelta, timezone
    from jose import jwt
    from backend.app.core.config import settings

    audit_telemetry_store.reset()
    test_app = FastAPI()
    test_app.include_router(audit_api.router, prefix="/api/v1")
    client = TestClient(test_app)

    def make_token(sub: str, org_id: str, email: str, role: str) -> str:
        exp = datetime.now(timezone.utc) + timedelta(minutes=30)
        return jwt.encode(
            {"sub": sub, "org_id": org_id, "email": email, "role": role, "type": "access", "exp": exp},
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM,
        )

    # 1. Unauthenticated /logs is blocked (401)
    assert client.get("/api/v1/audit/logs").status_code == 401

    tok_alpha_owner = make_token("u_alpha", "org_alpha", "lead@alpha.example", "owner")
    tok_alpha_viewer = make_token("u_view", "org_alpha", "viewer@alpha.example", "viewer")
    tok_beta_owner = make_token("u_beta", "org_beta", "admin@beta.example", "owner")

    # 2. Authenticated Org Alpha runs sandbox audit
    run_resp = client.post(
        "/api/v1/audit/run-url-audit",
        headers={"Authorization": f"Bearer {tok_alpha_owner}"},
        json={"target_url": "https://alpha-app.example.com", "scan_mode": "demo"},
    )
    assert run_resp.status_code == 200
    audit_id = run_resp.json()["audit_id"]

    # 3. Org Alpha sees its audit; Org Beta cannot see Org Alpha's audit
    alpha_logs = client.get("/api/v1/audit/logs", headers={"Authorization": f"Bearer {tok_alpha_owner}"})
    assert alpha_logs.status_code == 200
    assert any(item["audit_id"] == audit_id for item in alpha_logs.json()["logs"])

    beta_logs = client.get("/api/v1/audit/logs", headers={"Authorization": f"Bearer {tok_beta_owner}"})
    assert beta_logs.status_code == 200
    assert all(item["audit_id"] != audit_id for item in beta_logs.json()["logs"])

    # 4. Viewer role cannot approve/rollback (403); Org Beta cannot mutate Org Alpha audit (403)
    viewer_dec = client.post(
        f"/api/v1/audit/{audit_id}/decision",
        headers={"Authorization": f"Bearer {tok_alpha_viewer}"},
        json={"decision": "approve"},
    )
    assert viewer_dec.status_code == 403

    beta_dec = client.post(
        f"/api/v1/audit/{audit_id}/decision",
        headers={"Authorization": f"Bearer {tok_beta_owner}"},
        json={"decision": "approve"},
    )
    assert beta_dec.status_code == 403

    # 5. Org Alpha Owner succeeds and reviewer is forced to verified email claim
    owner_dec = client.post(
        f"/api/v1/audit/{audit_id}/decision",
        headers={"Authorization": f"Bearer {tok_alpha_owner}"},
        json={"decision": "approve", "reviewer": "spoofed_attacker"},
    )
    assert owner_dec.status_code == 200
    assert owner_dec.json()["human_approval_gate"]["reviewer"] == "lead@alpha.example"


def test_cloudflare_live_push_and_rollback():
    fake_put_ok = MagicMock(spec=httpx.Response)
    fake_put_ok.status_code = 200
    fake_put_ok.headers = httpx.Headers([("content-type", "application/json")])
    fake_put_ok.json.return_value = {"success": True, "result": {"id": "rs_live_999"}}

    with patch("backend.app.services.cloud_waf_shield_service.httpx.Client") as mock_http:
        mock_client = mock_http.return_value.__enter__.return_value
        mock_client.put.return_value = fake_put_ok

        res = cloud_waf_shield_service.activate_shield(
            target_url_or_domain="https://cf-protected.example.com",
            cwe_ids=["CWE-89", "CWE-942"],
            provider="cloudflare",
            cloudflare_api_token="cf_test_token_123",
            cloudflare_zone_id="zone_abc_99",
        )
        assert res["remote_deployed"] is True
        assert res["deployment_mode"] == "CLOUDFLARE_API_LIVE_PUSH"
        assert res["remote_ruleset_id"] == "rs_live_999"

        deact = cloud_waf_shield_service.deactivate_shield(
            "https://cf-protected.example.com",
            cloudflare_api_token="cf_test_token_123",
            cloudflare_zone_id="zone_abc_99",
        )
        assert deact["remote_cleared"] is True


def test_scanner_csp_exposed_artifacts_and_polyglot_python_cegis(tmp_path):
    from backend.app.services.real_url_scanner import RealURLScanner
    from backend.app.services.regression_test_synthesizer import RegressionTestSynthesizer

    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
    main_resp = MagicMock(spec=httpx.Response)
    main_resp.is_redirect = False
    main_resp.status_code = 200
    main_resp.headers = httpx.Headers([])
    main_resp.text = "<html></html>"

    cors_resp = MagicMock(spec=httpx.Response)
    cors_resp.status_code = 200
    cors_resp.headers = httpx.Headers([])

    env_resp = MagicMock(spec=httpx.Response)
    env_resp.status_code = 200
    env_resp.text = "OPENAI_API_KEY=sk-live-secret\nDB_PASS=12345"

    git_resp = MagicMock(spec=httpx.Response)
    git_resp.status_code = 200
    git_resp.text = "ref: refs/heads/main\n"

    scanner = RealURLScanner()
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
            mock_client_cls.return_value.__enter__.return_value.get.side_effect = [
                main_resp, cors_resp, env_resp, git_resp
            ]
            scan_out = scanner.scan_target("https://probe-check.example.com")

    cwes = {f["cwe"] for f in scan_out["findings"]}
    assert "CWE-693" in cwes
    assert "CWE-200" in cwes
    assert "CWE-538" in cwes

    # Python SQLi + subprocess + SSRF repair via CEGIS + Z3
    py_vuln = (
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        'subprocess.run(f"ping -c 4 {host}", shell=True)\n'
        'resp = httpx.get(target_url)\n'
    )
    cegis = CEGISRepairEngine()
    py_fix = cegis.run_cegis_repair(py_vuln)
    assert py_fix["smt_verified"] is True
    assert py_fix["faults_detected"] == 3
    assert "shell=False" in py_fix["repaired_code"]
    assert "SSRFGuard.validate_url" in py_fix["repaired_code"]

    # Subprocess isolated regression runner check
    test_script = tmp_path / "check_fix.py"
    test_script.write_text("assert 1 + 1 == 2\n", encoding="utf-8")
    synth = RegressionTestSynthesizer()
    import sys
    sub_res = synth.execute_sandbox_test_suite(str(tmp_path), [sys.executable, str(test_script)])
    assert sub_res["executed"] is True
    assert sub_res["passed"] is True


def test_business_security_score_and_cyber_essentials_pack_api():
    domain_verification_service.reset()
    service = UnifiedAuditService()
    demo_res = service.run_url_security_audit(
        AuditRequest(target_url="https://example-business.co.uk", scan_mode="demo")
    )
    assert isinstance(demo_res.get("security_score"), int)
    assert 0 <= demo_res["security_score"] <= 100
    assert demo_res.get("risk_band") in {"PROTECTED", "SOME_RISKS_FOUND", "HIGH_EXPOSURE"}
    assert len(demo_res["findings"]) >= 1
    first_biz = demo_res["findings"][0].get("business_summary")
    assert first_biz and first_biz.get("plain_title") and first_biz.get("business_impact")

    test_app = FastAPI()
    test_app.include_router(audit_api.router, prefix="/api/v1")
    client = TestClient(test_app)

    pdf_resp = client.post(
        "/api/v1/audit/cyber-essentials-pack",
        json={
            "target_domain": demo_res["target_domain"],
            "security_score": demo_res["security_score"],
            "risk_band": demo_res["risk_band"],
            "domain_verified": False,
            "shield_active": False,
            "findings": demo_res["findings"],
            "format": "pdf",
        },
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"].startswith("application/pdf")
    assert "attachment" in pdf_resp.headers["content-disposition"]
    assert pdf_resp.content.startswith(b"%PDF")

    json_resp = client.post(
        "/api/v1/audit/cyber-essentials-pack",
        json={
            "target_domain": demo_res["target_domain"],
            "security_score": demo_res["security_score"],
            "risk_band": demo_res["risk_band"],
            "domain_verified": True,
            "shield_active": True,
            "findings": demo_res["findings"],
            "format": "json",
        },
    )
    assert json_resp.status_code == 200
    payload = json_resp.json()
    assert payload["report_type"] == "UK_CYBER_ESSENTIALS_EVIDENCE_PACK"
    assert len(payload["receipt_sha256"]) == 64
    assert "certification_disclaimer" in payload
    assert payload["uk_cyber_essentials_controls"]["boundary_firewalls_gateways"] == "Protected"


def test_quick_public_check_zero_dns_blocks_ssrf_and_checks_spf_dmarc():
    domain_verification_service.reset()
    service = UnifiedAuditService()

    # SSRF must still block private IPs even in public quick check mode
    blocked = service.run_url_security_audit(
        AuditRequest(target_url="http://127.0.0.1:8001", scan_mode="public")
    )
    assert blocked["status"] == "BLOCKED_SSRF_RISK"

    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
    main_headers = httpx.Headers([("x-powered-by", "Express")])
    main_resp = MagicMock(spec=httpx.Response)
    main_resp.is_redirect = False
    main_resp.status_code = 200
    main_resp.headers = main_headers
    main_resp.text = "<html><body>Hello Business</body></html>"

    cors_resp = MagicMock(spec=httpx.Response)
    cors_resp.status_code = 200
    cors_resp.headers = httpx.Headers([])

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
            mock_client = mock_client_cls.return_value.__enter__.return_value
            mock_client.get.side_effect = [main_resp, cors_resp]
            with patch("backend.app.services.real_url_scanner.dns.resolver.Resolver.resolve", side_effect=Exception("NXDOMAIN")):
                res = service.run_url_security_audit(
                    AuditRequest(target_url="https://unverified-public.example.co.uk", scan_mode="public", user_role="owner")
                )

    assert res["scan_mode"] == "PUBLIC_QUICK_HEALTH_CHECK"
    assert res["domain_verification"]["verified"] is False
    assert res["domain_verification"]["method"] == "PUBLIC_QUICK_CHECK_NO_DNS"
    # Active /.env or /.git/HEAD probes must NOT fire in public mode (only 2 gets: main + cors)
    assert mock_client.get.call_count == 2
    by_cwe = {f["cwe"]: f for f in res["findings"]}
    assert "CWE-290" in by_cwe  # Missing SPF/DMARC caught passively


def test_anti_bomb_anti_rebinding_and_meta_tag_verification():
    domain_verification_service.reset()
    oversized_resp = MagicMock(spec=httpx.Response)
    oversized_resp.headers = httpx.Headers([("content-length", str(5 * 1024 * 1024))])
    with pytest.raises(ValueError, match="security limit"):
        SSRFGuard.extract_bounded_text(oversized_resp)

    # Large real-world homepages are truncated (not rejected) when the scanner opts in
    big_resp = MagicMock(spec=httpx.Response)
    big_resp.headers = httpx.Headers([("content-length", str(5 * 1024 * 1024))])
    big_resp.content = b"a" * (2 * 1024 * 1024)
    truncated = SSRFGuard.extract_bounded_text(big_resp, max_bytes=1_048_576, truncate=True)
    assert len(truncated) == 1_048_576
    with pytest.raises(ValueError, match="security limit"):
        SSRFGuard.extract_bounded_text(big_resp, max_bytes=1_048_576)

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
        with pytest.raises(SSRFBlockedError, match="rebinding"):
            SSRFGuard.reverify_dns_anti_rebinding("rebind.example.com", 443)

    # HTML Meta Tag ownership verification
    challenge = domain_verification_service.issue_challenge("https://shopify-owner.example.co.uk")
    assert challenge["html_meta_tag"]["tag"].startswith('<meta name="graystrike-verify"')
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    not_found_resp = MagicMock(spec=httpx.Response)
    not_found_resp.status_code = 404
    not_found_resp.headers = httpx.Headers([])
    not_found_resp.content = b""
    meta_ok_resp = MagicMock(spec=httpx.Response)
    meta_ok_resp.status_code = 200
    meta_ok_resp.headers = httpx.Headers([])
    meta_ok_resp.content = f'<html><head>{challenge["html_meta_tag"]["tag"]}</head></html>'.encode("utf-8")

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.domain_verification.dns.resolver.resolve", side_effect=Exception("No TXT")):
            with patch("backend.app.services.domain_verification.httpx.Client") as mock_http:
                mock_http.return_value.__enter__.return_value.get.side_effect = [not_found_resp, meta_ok_resp]
                verified = domain_verification_service.confirm_verification("https://shopify-owner.example.co.uk")
    assert verified["verified"] is True
    assert verified["method"] == "HTML_META_TAG"


def test_before_after_rescans_comparison_and_demo_banner_pdf():
    audit_telemetry_store.reset()
    domain_verification_service.reset()
    service = UnifiedAuditService()

    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
    first_headers = httpx.Headers([("x-powered-by", "Express")])
    first_resp = MagicMock(spec=httpx.Response)
    first_resp.is_redirect = False
    first_resp.status_code = 200
    first_resp.headers = first_headers
    first_resp.text = "<html>Before</html>"

    bad_cors = MagicMock(spec=httpx.Response)
    bad_cors.status_code = 200
    bad_cors.headers = httpx.Headers([("access-control-allow-origin", "*")])

    second_headers = httpx.Headers([
        ("strict-transport-security", "max-age=31536000"),
        ("x-frame-options", "SAMEORIGIN"),
        ("x-content-type-options", "nosniff"),
    ])
    second_resp = MagicMock(spec=httpx.Response)
    second_resp.is_redirect = False
    second_resp.status_code = 200
    second_resp.headers = second_headers
    second_resp.text = "<html>After</html>"

    clean_cors = MagicMock(spec=httpx.Response)
    clean_cors.status_code = 200
    clean_cors.headers = httpx.Headers([])

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
            mock_client = mock_client_cls.return_value.__enter__.return_value
            mock_client.get.side_effect = [first_resp, bad_cors, second_resp, clean_cors]
            with patch("backend.app.services.real_url_scanner.dns.resolver.Resolver.resolve", side_effect=Exception("NX")):
                first_audit = service.run_url_security_audit(
                    AuditRequest(target_url="https://progress.example.co.uk", scan_mode="public", user_role="owner"),
                    owner_org_id="org_progress_1",
                )
                second_audit = service.run_url_security_audit(
                    AuditRequest(target_url="https://progress.example.co.uk", scan_mode="public", user_role="owner"),
                    owner_org_id="org_progress_1",
                )

    assert first_audit["comparison"]["has_previous"] is False
    comp = second_audit["comparison"]
    assert comp["has_previous"] is True
    assert comp["score_delta"] > 0
    resolved_cwes = {r["cwe"] for r in comp["resolved_issues"]}
    assert "CWE-942" in resolved_cwes
    assert "CWE-319" in resolved_cwes

    # Copy-paste fix snippet populated
    assert second_audit["findings"][0]["business_summary"].get("copy_fix") is not None

    test_app = FastAPI()
    test_app.include_router(audit_api.router, prefix="/api/v1")
    client = TestClient(test_app)
    pdf_resp = client.post(
        "/api/v1/audit/cyber-essentials-pack",
        json={
            "target_domain": "progress.example.co.uk",
            "security_score": second_audit["security_score"],
            "risk_band": second_audit["risk_band"],
            "domain_verified": False,
            "shield_active": False,
            "scan_mode": "SANDBOX_DEMO_SIMULATION",
            "comparison": comp,
            "findings": second_audit["findings"],
            "format": "pdf",
        },
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")


def test_team_fix_request_endpoint_and_tenant_isolation():
    from backend.app.services.persistence_store import persistence_store
    from backend.app.main import app

    audit_telemetry_store.reset()
    persistence_store.clear_all_team_requests()
    service = UnifiedAuditService()

    with TestClient(app) as client:
        # Org A owner
        reg_a = client.post(
            "/api/v1/auth/register",
            json={"email": "owner-a@teamfix.co.uk", "password": "StrongPassword123!", "full_name": "Owner A", "org_name": "Org A"},
        )
        tok_a = reg_a.json()["access_token"] if reg_a.status_code == 201 else client.post(
            "/api/v1/auth/login", data={"username": "owner-a@teamfix.co.uk", "password": "StrongPassword123!"}
        ).json()["access_token"]

        # Org B owner
        reg_b = client.post(
            "/api/v1/auth/register",
            json={"email": "owner-b@teamfix.co.uk", "password": "StrongPassword123!", "full_name": "Owner B", "org_name": "Org B"},
        )
        tok_b = reg_b.json()["access_token"] if reg_b.status_code == 201 else client.post(
            "/api/v1/auth/login", data={"username": "owner-b@teamfix.co.uk", "password": "StrongPassword123!"}
        ).json()["access_token"]

        # Org A creates a sandbox audit
        audit_resp = client.post(
            "/api/v1/audit/run-url-audit",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"target_url": "https://client-site.co.uk", "scan_mode": "demo", "user_role": "owner"},
        )
        assert audit_resp.status_code == 200
        audit_id = audit_resp.json()["audit_id"]

        # Org B cannot hijack Org A's audit into a team request
        cross_org = client.post(
            f"/api/v1/audit/{audit_id}/team-request",
            headers={"Authorization": f"Bearer {tok_b}"},
            json={"target_domain": "client-site.co.uk", "security_score": 44, "preferred_channel": "whatsapp", "contact_handle": "+447700900123"},
        )
        assert cross_org.status_code == 403

        # Org A submits valid Team Fix ticket
        ok_ticket = client.post(
            f"/api/v1/audit/{audit_id}/team-request",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "target_domain": "client-site.co.uk",
                "security_score": 44,
                "findings_count": 3,
                "preferred_channel": "whatsapp",
                "contact_handle": "+447700900123",
                "notes": "Please harden CORS and headers.",
                "open_cwes": ["CWE-89", "CWE-942"],
            },
        )
        assert ok_ticket.status_code == 200
        body = ok_ticket.json()
        assert body["status"] == "REQUESTED"
        assert body["request_id"].startswith("req_")
        assert "client-site.co.uk" in body["handoff_summary"]
        assert "team_email_notified" in body
        assert "notification_note" in body

        # Opted-in SMTP notification dispatches cleanly via shared helper
        from unittest.mock import patch as _patch
        with _patch.dict(
            "os.environ",
            {
                "GRAYSTRIKE_ENABLE_SMTP_ALERTS": "1",
                "SMTP_HOST": "smtp.example.com",
                "SMTP_PORT": "587",
                "SMTP_USER": "alerts@graystrike.co.uk",
                "SMTP_PASSWORD": "test-password",
                "GRAYSTRIKE_SUPPORT_EMAIL": "team@graystrike.co.uk",
            },
        ):
            with _patch("backend.app.services.email_notifier.smtplib.SMTP") as mock_smtp:
                ok_smtp = client.post(
                    f"/api/v1/audit/{audit_id}/team-request",
                    headers={"Authorization": f"Bearer {tok_a}"},
                    json={
                        "target_domain": "client-site.co.uk",
                        "security_score": 44,
                        "findings_count": 3,
                        "preferred_channel": "email",
                        "contact_handle": "owner-a@teamfix.co.uk",
                    },
                )
        assert ok_smtp.status_code == 200
        assert ok_smtp.json()["team_email_notified"] is True
        mock_smtp.return_value.__enter__.return_value.send_message.assert_called_once()

        list_a = client.get("/api/v1/audit/team-requests", headers={"Authorization": f"Bearer {tok_a}"})
        assert list_a.status_code == 200
        assert any(r["request_id"] == body["request_id"] for r in list_a.json()["requests"])


def test_authenticated_scan_requires_verification_and_checks_protected_routes():
    from backend.app.main import app

    domain_verification_service.reset()
    audit_telemetry_store.reset()
    service = UnifiedAuditService()
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    # 1. Credentialed scan on unverified public quick check must fail closed
    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        blocked = service.run_url_security_audit(
            AuditRequest(
                target_url="https://app-protected.example.co.uk",
                scan_mode="public",
                auth_headers={"Cookie": "session=top-secret-cookie"},
            )
        )
    assert blocked["status"] == "BLOCKED_AUTH_SCAN_REQUIRES_VERIFICATION"

    # 2. Verify domain ownership and scan with ephemeral Cookie + protected paths
    _verify_domain_via_mock_txt("https://app-protected.example.co.uk")

    def fake_get(url, headers=None, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        resp.is_redirect = False
        resp.headers = httpx.Headers({
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'",
            "Set-Cookie": "session=raw_secret_val; HttpOnly; Secure; SameSite=Lax",
        })
        resp.status_code = 200
        if "/account" in url:
            # Simulates missing auth middleware (returns 200 with private data even without Cookie!)
            resp.text = '{"user":"private_profile","email":"ceo@example.co.uk"}'
            resp.content = resp.text.encode("utf-8")
        else:
            resp.text = '<html><body><a href="/account">Account</a></body></html>'
            resp.content = resp.text.encode("utf-8")
        return resp

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.dns.resolver.resolve", side_effect=Exception("skip")):
            with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client:
                mock_client.return_value.__enter__.return_value.get.side_effect = fake_get
                res = service.run_url_security_audit(
                    AuditRequest(
                        target_url="https://app-protected.example.co.uk",
                        scan_mode="live",
                        user_role="owner",
                        auth_headers={"Cookie": "session=top-secret-cookie"},
                        protected_paths=["/account"],
                    )
                )

    assert res["http_telemetry"]["authenticated_scan"] is True
    assert any(r["path"] == "/account" and r["anon_status"] == 200 for r in res["http_telemetry"]["protected_routes_checked"])
    cwes = {f["cwe"] for f in res["findings"]}
    assert "CWE-862" in cwes  # Missing authentication check on protected route
    assert "CWE-525" in cwes  # Authenticated page missing Cache-Control: no-store
    # Secret cookie must NEVER appear in returned payload or stored audit logs
    assert "top-secret-cookie" not in str(res)
    logs = audit_telemetry_store.get_recent_logs(limit=5, owner_org_id="public")
    assert "top-secret-cookie" not in str(logs)


def test_continuous_monitoring_api_alerts_and_tenant_isolation():
    from backend.app.services.persistence_store import persistence_store
    from backend.app.main import app

    persistence_store.clear_all_monitors()
    audit_telemetry_store.reset()
    domain_verification_service.reset()
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    with TestClient(app) as client:
        reg_a = client.post(
            "/api/v1/auth/register",
            json={"email": "mon-a@graystrike.co.uk", "password": "StrongPassword123!", "full_name": "Mon A", "org_name": "Mon Org A"},
        )
        tok_a = reg_a.json()["access_token"] if reg_a.status_code == 201 else client.post(
            "/api/v1/auth/login", data={"username": "mon-a@graystrike.co.uk", "password": "StrongPassword123!"}
        ).json()["access_token"]

        reg_b = client.post(
            "/api/v1/auth/register",
            json={"email": "mon-b@graystrike.co.uk", "password": "StrongPassword123!", "full_name": "Mon B", "org_name": "Mon Org B"},
        )
        tok_b = reg_b.json()["access_token"] if reg_b.status_code == 201 else client.post(
            "/api/v1/auth/login", data={"username": "mon-b@graystrike.co.uk", "password": "StrongPassword123!"}
        ).json()["access_token"]

        # SSRF internal URL blocked cleanly
        bad_mon = client.post(
            "/api/v1/audit/monitors",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"target_url": "http://127.0.0.1:8000/admin", "cadence": "daily"},
        )
        assert bad_mon.status_code == 400

        fake_resp = MagicMock(spec=httpx.Response)
        fake_resp.is_redirect = False
        fake_resp.status_code = 200
        fake_resp.headers = httpx.Headers({"Server": "nginx/1.18"})
        fake_resp.text = "<html><body>Hello</body></html>"
        fake_resp.content = fake_resp.text.encode("utf-8")

        with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
            with patch("backend.app.services.real_url_scanner.dns.resolver.resolve", side_effect=Exception("NXDOMAIN")):
                with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_http:
                    mock_http.return_value.__enter__.return_value.get.return_value = fake_resp
                    created = client.post(
                        "/api/v1/audit/monitors",
                        headers={"Authorization": f"Bearer {tok_a}"},
                        json={
                            "target_url": "https://watched.example.co.uk",
                            "cadence": "weekly",
                            "scan_mode": "public",
                            "alert_threshold_score": 95,
                            "run_immediately": True,
                        },
                    )
        assert created.status_code == 200
        body = created.json()
        mon_id = body["monitor"]["monitor_id"]
        assert body["monitor"]["last_score"] < 95
        assert body["alert"] is not None
        alert_id = body["alert"]["alert_id"]

        # Org B cannot trigger, ack, or delete Org A's monitor/alert
        assert client.post(f"/api/v1/audit/monitors/{mon_id}/run", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 403
        assert client.post(f"/api/v1/audit/monitors/alerts/{alert_id}/ack", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 403
        assert client.delete(f"/api/v1/audit/monitors/{mon_id}", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 403

        # Org A lists, acknowledges alert, and deletes cleanly
        listed = client.get("/api/v1/audit/monitors", headers={"Authorization": f"Bearer {tok_a}"})
        assert listed.status_code == 200
        assert listed.json()["monitors_count"] == 1
        assert listed.json()["unacknowledged_count"] == 1

        acked = client.post(f"/api/v1/audit/monitors/alerts/{alert_id}/ack", headers={"Authorization": f"Bearer {tok_a}"})
        assert acked.status_code == 200
        assert acked.json()["acknowledged"] is True

        deleted = client.delete(f"/api/v1/audit/monitors/{mon_id}", headers={"Authorization": f"Bearer {tok_a}"})
        assert deleted.status_code == 200
        assert deleted.json()["status"] == "DELETED"


def test_deep_web_inspector_js_secrets_openapi_graphql_and_attack_graph_choke_point():
    domain_verification_service.reset()
    audit_telemetry_store.reset()
    service = UnifiedAuditService()
    fake_public_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
    _verify_domain_via_mock_txt("https://deep-app.example.co.uk")

    fake_openai_key = "sk-proj1234567890abcdefghij1234567890"

    def fake_get(url, headers=None, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        resp.is_redirect = False
        resp.headers = httpx.Headers({"Content-Type": "text/html"})
        resp.status_code = 200
        if url.endswith("/assets/app.js"):
            resp.headers = httpx.Headers({"Content-Type": "application/javascript"})
            resp.text = f'const cfg={{key:"{fake_openai_key}"}}; fetch("/api/v2/admin-users");\n//# sourceMappingURL=/assets/app.js.map'
        elif url.endswith("/assets/app.js.map"):
            resp.headers = httpx.Headers({"Content-Type": "application/json"})
            resp.text = '{"version":3,"sources":["src/app.tsx"],"mappings":"AAAA"}'
        elif url.endswith("/openapi.json"):
            resp.headers = httpx.Headers({"Content-Type": "application/json"})
            resp.text = '{"openapi":"3.0.0","paths":{"/api/v2/orders":{}}}'
        elif url.endswith("/contact"):
            resp.text = '<html><body><form method="POST" action="/submit"><input name="email"/></form></body></html>'
        elif "gsprobe9x7z" in url:
            resp.text = "<html><body>Search: gsprobe9x7z<gs></body></html>"
        elif "untrusted-audit-probe.example" in url:
            resp.is_redirect = True
            resp.status_code = 302
            resp.headers = httpx.Headers({"Location": "https://untrusted-audit-probe.example/ok"})
            resp.text = ""
        elif url.endswith("/robots.txt") or url.endswith("/sitemap.xml") or url.endswith("/swagger.json") or url.endswith("/wp-json/wp/v2/users") or url.endswith("/.env") or url.endswith("/.git/HEAD"):
            resp.status_code = 404
            resp.text = ""
        else:
            resp.text = (
                '<html><head><script src="/assets/app.js"></script></head>'
                '<body><a href="/contact">Contact</a>'
                '<a href="/search?q=hello&next=/home">Search</a>'
                '<a href="/go?redirect=/dash">Go</a></body></html>'
            )
        resp.content = resp.text.encode("utf-8")
        return resp

    def fake_post(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        resp.is_redirect = False
        if url.endswith("/graphql"):
            resp.status_code = 200
            resp.text = '{"data":{"__schema":{"types":[{"name":"Query"}]}}}'
        else:
            resp.status_code = 404
            resp.text = ""
        resp.content = resp.text.encode("utf-8")
        return resp

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_public_dns):
        with patch("backend.app.services.real_url_scanner.dns.resolver.resolve", side_effect=Exception("skip")):
            with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client:
                mock_inst = mock_client.return_value.__enter__.return_value
                mock_inst.get.side_effect = fake_get
                mock_inst.post.side_effect = fake_post
                res = service.run_url_security_audit(
                    AuditRequest(
                        target_url="https://deep-app.example.co.uk",
                        scan_mode="live",
                        user_role="owner",
                    )
                )

    cwes = {f["cwe"] for f in res["findings"]}
    assert "CWE-798" in cwes  # JS bundle OpenAI secret found
    assert "CWE-540" in cwes  # .js.map source map exposed
    assert "CWE-352" in cwes  # POST form missing CSRF token on crawled /contact page
    assert "CWE-79" in cwes   # Unescaped reflected canary
    assert "CWE-601" in cwes  # Open redirect on ?redirect=
    assert fake_openai_key not in str(res)  # Secret must stay masked!

    inv = res["http_telemetry"]["deep_inventory"]
    assert inv["pages_crawled"] >= 2
    assert inv["js_bundles_scanned"] >= 1
    assert inv["api_routes_mapped"] >= 2
    assert any("/api/v2/admin-users" in ep for ep in res["discovered_endpoints"])
    assert any("/api/v2/orders" in ep for ep in res["discovered_endpoints"])

    # Live Attack Graph + Minimum Choke Point wired
    ag = res["attack_graph"]
    assert ag["total_paths"] >= 1
    assert ag["critical_choke_point"] is not None
    assert ag["critical_choke_point"]["paths_broken_count"] >= 1


def test_tech_stack_tailored_fixes_and_polyglot_dependency_manifests():
    from backend.app.services.tech_stack_detector import TechStackDetector
    from backend.app.main import app

    # 1. WordPress / Apache -> .htaccess fixes
    wp_stack = TechStackDetector.detect(
        {"server": "Apache/2.4.57", "x-powered-by": "PHP/8.2"},
        [],
        '<html><link rel="stylesheet" href="/wp-content/themes/flavor/style.css"/></html>',
    )
    assert wp_stack["primary_stack"] == "wordpress"
    assert wp_stack["web_server"] == "apache"
    wp_hsts = TechStackDetector.tailored_fix_for("CWE-319", wp_stack, "shop.co.uk", "default")
    assert ".htaccess" in wp_hsts and "Header always set" in wp_hsts

    # 2. Laravel / PHP + Cloudflare -> Laravel middleware / Cloudflare hint
    lav_stack = TechStackDetector.detect(
        {"server": "cloudflare", "cf-ray": "abc123", "x-powered-by": "PHP/8.3"},
        ["laravel_session=xyz; Path=/", "XSRF-TOKEN=123; Path=/"],
        "<html></html>",
    )
    assert lav_stack["primary_stack"] == "laravel"
    assert lav_stack["edge_proxy"] == "cloudflare"
    lav_cors = TechStackDetector.tailored_fix_for("CWE-942", lav_stack, "app.co.uk", "default")
    assert "config/cors.php" in lav_cors and "https://app.co.uk" in lav_cors

    # 3. Django -> settings.py fixes
    dj_stack = TechStackDetector.detect({"server": "gunicorn"}, ["csrftoken=abc123; Path=/"], "<html></html>")
    assert dj_stack["primary_stack"] == "django"
    dj_hsts = TechStackDetector.tailored_fix_for("CWE-319", dj_stack, "api.co.uk", "default")
    assert "SECURE_HSTS_SECONDS" in dj_hsts

    # 4. Composer (PHP/Laravel) & go.mod scanning via API
    with TestClient(app) as client:
        dep_resp = client.post(
            "/api/v1/audit/scan-dependencies",
            json={
                "composer_json_content": '{"require":{"laravel/framework":"^10.10.0","guzzlehttp/guzzle":"^7.5.0"}}',
                "go_mod_content": "module svc\nrequire (\n\tgolang.org/x/net v0.17.0\n)",
            },
        )
        assert dep_resp.status_code == 200
        body = dep_resp.json()
        assert body["packagist"]["vulnerable_count"] == 2
        assert "composer require" in body["packagist"]["findings"][0]["remediation_command"]
        assert body["go"]["vulnerable_count"] == 1
        assert "go get golang.org/x/net@v0.23.0" == body["go"]["findings"][0]["remediation_command"]

import pytest
from unittest.mock import patch, MagicMock
import httpx

from backend.app.services.unified_audit_service import UnifiedAuditService, AuditRequest
from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError
from backend.app.services.cegis_repair_engine import CEGISRepairEngine
from backend.app.services.three_layer_safety_engine import FunctionalAssuranceLayer
from backend.app.services.audit_telemetry_store import SlidingWindowRateLimiter, RateLimitExceededError, audit_telemetry_store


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


def test_live_url_audit_with_real_http_inspection():
    service = UnifiedAuditService()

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
    assert res["http_telemetry"]["http_status"] == 200
    assert "https://example.com/login" in res["discovered_endpoints"]
    assert "https://example.com/api/v1/profile" in res["discovered_endpoints"]
    assert len(res["agent_audit_log"]) == res["findings_count"]
    assert len(res["limitations"]) >= 2

    by_cwe = {f["cwe"]: f for f in res["findings"]}
    # Modeled findings must pass Z3 UNSAT
    assert by_cwe["CWE-319"]["z3_verdict"] == "VERIFIED_UNSAT"
    assert by_cwe["CWE-942"]["z3_verdict"] == "VERIFIED_UNSAT"
    assert by_cwe["CWE-942"]["evidence"]["response_status"] == 200
    # Unmodeled header findings must NOT falsely claim Z3 proof
    assert by_cwe["CWE-1021"]["smt_verified"] is False
    assert by_cwe["CWE-1021"]["z3_verdict"] == "NOT_MODELED_IN_Z3"
    assert by_cwe["CWE-614"]["smt_verified"] is False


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

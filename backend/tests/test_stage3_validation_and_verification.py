import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jose import jwt

from ai_engine.orchestrator.workflow import risk_classification
from backend.app.api.v1 import audit as audit_api
from backend.app.core.config import settings
from backend.app.services.audit_telemetry_store import audit_telemetry_store
from backend.app.services.autonomous_stage3_engine import AutonomousStage3Engine
from backend.app.services.continuous_monitor_service import ContinuousMonitorService
from backend.app.services.persistence_store import persistence_store


def _make_jwt(sub: str, org_id: str, email: str, role: str = "owner") -> str:
    exp = datetime.now(timezone.utc) + timedelta(minutes=30)
    return jwt.encode(
        {"sub": sub, "org_id": org_id, "email": email, "role": role, "type": "access", "exp": exp},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )


def test_autonomous_stage3_validation_classifies_proof_vs_heuristics():
    findings = [
        {"cwe": "CWE-89", "title": "SQLi", "smt_verified": True, "z3_verdict": "PROVEN_UNSAT_SAFE_INVARIANT"},
        {"cwe": "CWE-693", "title": "Missing HSTS", "evidence": {"observed_header": "Strict-Transport-Security: MISSING"}},
        {"cwe": "CWE-200", "title": "Heuristic Pattern Notice"},
    ]
    res = AutonomousStage3Engine.validate_findings(findings)
    assert res["stage"] == "STAGE_3_AUTONOMOUS_VALIDATION"
    assert res["confirmed_count"] == 2
    assert res["low_confidence_count"] == 1
    assert res["validated_findings"][0]["validation_status"] == "CONFIRMED_VERIFIED"
    assert res["validated_findings"][0]["validation_method"] == "Z3_SMT_MATHEMATICAL_PROOF"
    assert res["validated_findings"][1]["validation_method"] == "LIVE_HTTP_TELEMETRY_PROOF"
    assert res["validated_findings"][2]["validation_status"] == "LOW_CONFIDENCE_SIGNAL"


def test_langgraph_risk_classification_runs_stage3_validation():
    state = {
        "scan_id": "scan-s3",
        "target_url": "https://example.co.uk",
        "is_domain_verified": True,
        "allowed_hosts": ["example.co.uk"],
        "denied_paths": [],
        "is_scope_valid": True,
        "status": "agent_execution",
        "current_stage": "classification",
        "crawl_result": {"headers": {"Server": "nginx"}},
        "orchestration_plan": None,
        "selected_agents": [],
        "agent_results": {},
        "candidate_findings": [
            {
                "cwe_id": "CWE-942",
                "title": "CORS Wildcard",
                "observed_insecure_behavior": "Access-Control-Allow-Origin: *",
                "reproduction_curl": "curl -I https://example.co.uk",
            }
        ],
        "verified_findings": [],
        "autonomous_validation": None,
        "risk_metrics": None,
        "error_message": None,
    }
    res = asyncio.run(risk_classification(state))
    assert res["status"] == "completed"
    assert res["autonomous_validation"]["stage"] == "STAGE_3_AUTONOMOUS_VALIDATION"
    assert res["autonomous_validation"]["confirmed_count"] == 1
    assert res["verified_findings"][0]["validation_status"] == "CONFIRMED_VERIFIED"


def test_remediation_verification_endpoint_proves_fix_and_auto_resolves_monitor_alerts():
    audit_telemetry_store.reset()
    persistence_store.clear_all_monitors()

    test_app = FastAPI()
    test_app.include_router(audit_api.router, prefix="/api/v1")
    client = TestClient(test_app)

    tok_alpha = _make_jwt("u_a", "org_s3_alpha", "owner@verify-target.co.uk", "owner")
    tok_beta = _make_jwt("u_b", "org_s3_beta", "intruder@other.co.uk", "owner")

    fake_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    weak_resp = MagicMock(spec=httpx.Response)
    weak_resp.is_redirect = False
    weak_resp.status_code = 200
    weak_resp.headers = httpx.Headers([("x-powered-by", "Express")])
    weak_resp.text = "<html>Before Fix</html>"

    weak_cors = MagicMock(spec=httpx.Response)
    weak_cors.status_code = 200
    weak_cors.headers = httpx.Headers([("access-control-allow-origin", "*")])

    strong_resp = MagicMock(spec=httpx.Response)
    strong_resp.is_redirect = False
    strong_resp.status_code = 200
    strong_resp.headers = httpx.Headers([
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", "default-src 'self'"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=()"),
    ])
    strong_resp.text = "<html>After Fix</html>"

    clean_cors = MagicMock(spec=httpx.Response)
    clean_cors.status_code = 200
    clean_cors.headers = httpx.Headers([])

    class _TxtRecord:
        def __init__(self, val: str):
            self._val = val

        def __str__(self) -> str:
            return f'"{self._val}"'

        def to_text(self) -> str:
            return f'"{self._val}"'

    def _dns_side_effect(qname: str, rtype: str):
        if qname.startswith("_dmarc."):
            return [_TxtRecord("v=DMARC1; p=quarantine")]
        return [_TxtRecord("v=spf1 -all")]

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_dns):
        with patch.object(
            audit_api.audit_service.url_scanner,
            "_check_tls_certificate",
            return_value=({"tls_version": "TLSv1.3", "ssl_expires_in_days": 90, "ssl_valid": True}, None),
        ):
            with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
                mock_client = mock_client_cls.return_value.__enter__.return_value
                mock_client.get.side_effect = [weak_resp, weak_cors, strong_resp, clean_cors]

                with patch("backend.app.services.real_url_scanner.dns.resolver.Resolver.resolve", side_effect=Exception("NX")):
                    initial = client.post(
                        "/api/v1/audit/run-url-audit",
                        headers={"Authorization": f"Bearer {tok_alpha}"},
                        json={"target_url": "https://verify-target.co.uk", "scan_mode": "public"},
                    )
                assert initial.status_code == 200
                initial_body = initial.json()
                audit_id = initial_body["audit_id"]
                assert initial_body["autonomous_validation"]["confirmed_count"] >= 1

                # Create an open monitor alert on the same domain
                persistence_store.save_monitor_alert({
                    "alert_id": "alt_stage3_test",
                    "monitor_id": "mon_stage3",
                    "owner_org_id": "org_s3_alpha",
                    "target_domain": "verify-target.co.uk",
                    "previous_score": 85,
                    "current_score": 45,
                    "score_delta": -40,
                    "severity": "HIGH",
                    "message": "Score dropped prior to fix.",
                    "acknowledged": False,
                    "created_at": 1700000000.0,
                })

                # Cross-tenant verification MUST return 403
                cross_tenant = client.post(
                    f"/api/v1/audit/{audit_id}/verify-remediation",
                    headers={"Authorization": f"Bearer {tok_beta}"},
                    json={},
                )
                assert cross_tenant.status_code == 403

                # Owner runs live Stage 3 remediation verification after applying fixes + DNS
                with patch("backend.app.services.real_url_scanner.dns.resolver.Resolver.resolve", side_effect=_dns_side_effect):
                    verify_resp = client.post(
                        f"/api/v1/audit/{audit_id}/verify-remediation",
                        headers={"Authorization": f"Bearer {tok_alpha}"},
                        json={},
                    )

    assert verify_resp.status_code == 200
    vbody = verify_resp.json()
    assert vbody["stage"] == "STAGE_3_REMEDIATION_VERIFICATION"
    assert vbody["verdict"] == "ALL_ISSUES_VERIFIED_FIXED"
    assert vbody["score_after"] > vbody["score_before"]
    assert vbody["verified_fixed_count"] >= 3
    assert vbody["still_open_count"] == 0
    assert vbody["auto_alerts_resolved"] == 1
    alerts_after = persistence_store.list_monitor_alerts("org_s3_alpha")
    assert alerts_after[0]["acknowledged"] is True


def test_continuous_monitor_drift_tracking_detects_new_regressions_and_resolutions():
    persistence_store.clear_all_monitors()
    mon_svc = ContinuousMonitorService()
    fake_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]

    clean_resp = MagicMock(spec=httpx.Response)
    clean_resp.is_redirect = False
    clean_resp.status_code = 200
    clean_resp.headers = httpx.Headers([
        ("strict-transport-security", "max-age=31536000"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", "default-src 'self'"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=()"),
    ])
    clean_resp.text = "<html>Clean</html>"

    clean_cors = MagicMock(spec=httpx.Response)
    clean_cors.status_code = 200
    clean_cors.headers = httpx.Headers([])

    bad_cors = MagicMock(spec=httpx.Response)
    bad_cors.status_code = 200
    bad_cors.headers = httpx.Headers([("access-control-allow-origin", "*")])

    class _Txt:
        def __init__(self, v: str):
            self.v = v

        def __str__(self) -> str:
            return f'"{self.v}"'

        def to_text(self) -> str:
            return f'"{self.v}"'

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_dns):
        with patch.object(
            mon_svc.audit_service.url_scanner,
            "_check_tls_certificate",
            return_value=({"tls_version": "TLSv1.3", "ssl_expires_in_days": 90, "ssl_valid": True}, None),
        ):
            with patch(
                "backend.app.services.real_url_scanner.dns.resolver.Resolver.resolve",
                side_effect=[[_Txt("v=spf1 -all")], [_Txt("v=DMARC1; p=reject")]] * 3,
            ):
                with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
                    mock_client = mock_client_cls.return_value.__enter__.return_value
                    # Run 1 (clean) -> Run 2 (CORS regression) -> Run 3 (clean again)
                    mock_client.get.side_effect = [
                        clean_resp,
                        clean_cors,
                        clean_resp,
                        bad_cors,
                        clean_resp,
                        clean_cors,
                    ]

                    created = mon_svc.create_monitor(
                        target_url="https://drift-watch.co.uk",
                        owner_org_id="org_drift",
                        cadence="daily",
                        scan_mode="public",
                        alert_threshold_score=70,
                        run_immediately=True,
                    )
                    mon_id = created["monitor"]["monitor_id"]

                    drift_reg = mon_svc.run_monitor_now(monitor_id=mon_id, owner_org_id="org_drift")
                    assert drift_reg["drift"]["drift_status"] == "DRIFT_DEGRADED"
                    assert any(i["cwe"] == "CWE-942" for i in drift_reg["drift"]["newly_introduced"])
                    assert drift_reg["alert"] is not None

                    drift_fixed = mon_svc.run_monitor_now(monitor_id=mon_id, owner_org_id="org_drift")
                    assert drift_fixed["drift"]["drift_status"] == "DRIFT_IMPROVED"
                    assert any(i["cwe"] == "CWE-942" for i in drift_fixed["drift"]["auto_resolved"])

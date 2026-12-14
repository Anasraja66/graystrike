import pytest
from backend.app.services.regression_test_synthesizer import RegressionTestSynthesizer
from backend.app.services.threat_intel_secret_scanner import ThreatIntelSecretScanner
from backend.app.services.executive_compliance_reporter import ExecutiveComplianceReporter


def test_regression_test_synthesizer():
    synthesizer = RegressionTestSynthesizer()
    
    # 1. Synthesize tests for SQL Injection (CWE-89)
    res_sql = synthesizer.synthesize_test_suite(
        cwe_id="CWE-89",
        target_endpoint="/api/v1/users",
        repaired_code="const [rows] = await db.execute('SELECT * FROM users WHERE id = ?', [req.query.id]);"
    )
    assert res_sql["status"] == "SYNTHESIS_SUCCESS"
    assert res_sql["test_cases_count"] == 2
    assert "expect(response.body.users.length).toBeLessThanOrEqual(1)" in res_sql["generated_test_code"]
    assert res_sql["functional_preservation_guarantee"] is True

    # 2. Synthesize tests for Command Injection (CWE-78)
    res_cmd = synthesizer.synthesize_test_suite(
        cwe_id="CWE-78",
        target_endpoint="/api/v1/tools/ping",
        repaired_code="child_process.execFile('/usr/bin/ping', ['-c', '4', req.query.host]);"
    )
    assert res_cmd["status"] == "SYNTHESIS_SUCCESS"
    assert "should block command chaining delimiters" in res_cmd["generated_test_code"]


def test_threat_intel_secret_scanner():
    scanner = ThreatIntelSecretScanner()
    
    # Leaked tokens in dummy code
    vulnerable_config = """
    const API_KEY = "sk-live1234567890abcdef1234567890abcdef";
    const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
    const safe_var = "hello_world";
    """
    
    res = scanner.scan_content(vulnerable_config)
    assert res["status"] == "BLOCKED"
    assert res["has_secrets"] is True
    # Matches OPENAI_API_KEY, GENERIC_SECRET_ASSIGNMENT, and AWS_ACCESS_KEY_ID
    assert res["secret_count"] >= 2
    
    # Clean code
    clean_config = "const PORT = process.env.PORT || 8000;"
    clean_res = scanner.scan_content(clean_config)
    assert clean_res["status"] == "CLEAN"
    assert clean_res["has_secrets"] is False


def test_executive_compliance_reporter():
    reporter = ExecutiveComplianceReporter()
    
    safety_bounds = {
        "B1_frechet_bonferroni_floor": 0.770,
        "B4_chain_rule_guarantee": 0.8573
    }
    remediation_results = [
        {"cwe": "CWE-89", "smt_verified": True},
        {"cwe": "CWE-78", "smt_verified": True},
    ]
    
    cert = reporter.generate_audit_receipt(
        domain="elixlumi.com",
        audit_id="audit_run_99",
        safety_bounds=safety_bounds,
        remediation_results=remediation_results,
        client_name="Elixlumi Ltd"
    )
    
    assert cert["compliance_certificate_id"].startswith("GS-RCPT-")
    assert cert["receipt_type"] == "OPERATIONAL_AUDIT_EVIDENCE_RECEIPT"
    assert "certification_disclaimer" in cert
    assert cert["standards_compliance"]["eu_nis2_directive"]["article_21_cyber_risk_management"] == "SUPPORTS_ARTICLE_21_CONTROLS"
    assert cert["standards_compliance"]["iso_iec_42001_ai_governance"]["clause_8_system_verification"] == "Z3_SUBSET_UNSAT_VERIFIED"
    assert cert["mathematical_safety_certification"]["formal_smt_solver_verdict"] == "UNSAT_FOR_MODELED_SUBSET"

    partial_cert = reporter.generate_audit_receipt(
        domain="elixlumi.com",
        audit_id="audit_run_100",
        safety_bounds=safety_bounds,
        remediation_results=[{"cwe": "CWE-1021", "smt_verified": False}],
        client_name="Elixlumi Ltd",
    )
    assert partial_cert["standards_compliance"]["eu_nis2_directive"]["article_21_cyber_risk_management"] == "MANUAL_REVIEW_REQUIRED"
    assert partial_cert["mathematical_safety_certification"]["formal_smt_solver_verdict"] == "INCOMPLETE_OR_NOT_MODELED"


def test_executable_regression_verification_metrics():
    synthesizer = RegressionTestSynthesizer()

    safe_sql = "const [rows] = await db.execute('SELECT * FROM users WHERE id = ?', [req.query.id]);"
    pass_res = synthesizer.execute_regression_verification("CWE-89", safe_sql)
    assert pass_res["executed"] is True
    assert pass_res["regression_passed"] is True
    assert pass_res["attack_blocked_rate"] == 1.0
    assert pass_res["legitimate_pass_rate"] == 1.0
    assert pass_res["false_negatives"] == 0
    assert pass_res["false_positives"] == 0

    unsafe_sql = "const q = 'SELECT * FROM users WHERE id = '+ req.query.id; db.query(q);"
    fail_res = synthesizer.execute_regression_verification("CWE-89", unsafe_sql)
    assert fail_res["executed"] is True
    assert fail_res["regression_passed"] is False
    assert fail_res["false_negatives"] == 1

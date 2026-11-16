import pytest
from backend.app.services.unified_audit_service import UnifiedAuditService, AuditRequest

def test_unified_url_audit_flow():
    service = UnifiedAuditService()
    
    req = AuditRequest(
        target_url="https://elixlumi.com",
        client_name="Elixlumi Enterprise",
        user_role="secops_admin",
        environment="ci_cd_sandbox"
    )
    
    res = service.run_url_security_audit(req)
    
    # 1. Audit status must be complete
    assert res["status"] == "AUDIT_COMPLETE_REMEDIATED"
    assert res["target_domain"] == "elixlumi.com"
    assert res["findings_count"] == 3
    
    # 2. Three-layer assume-guarantee contract assertions
    contracts = res["three_layer_contracts"]
    assert contracts["Sigma_U"]["status"] == "APPROVED"
    assert contracts["Sigma_O"]["odd_membership"] is True
    assert contracts["Sigma_F"]["cbf_invariants_preserved"] is True
    assert contracts["Sigma_F"]["smt_soundness"] == "UNSAT_SAFE"
    
    # 3. P2P Byzantine Quorum assertions
    quorum = res["p2p_byzantine_consensus"]
    assert len(quorum) == 3
    for q in quorum:
        assert q["quorum_reached"] is True
        assert len(q["signers"]) >= 3
        
    # 4. Remediation results & SMT proofs
    findings = res["findings"]
    for f in findings:
        assert f["smt_verified"] is True
        assert "repaired_code" in f
        assert f["repaired_code"] is not None
        
    # 5. Compositional Safety Bounds
    bounds = res["safety_bounds_guarantee"]
    assert bounds["B1_frechet_bonferroni_floor"] == 0.770
    assert bounds["B4_chain_rule_guarantee"] > 0.85
    
    # 6. Branch created for Auto-PR
    assert "graystrike/auto-fix-elixlumi-com" in res["pull_request_branch"]

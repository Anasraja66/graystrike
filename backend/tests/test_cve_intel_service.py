from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.services.cve_intel_service import CVEThreatIntelService, cve_intel_service
from backend.app.api.v1 import intel as intel_api


def test_kev_hard_override_and_composite_scoring():
    # Even a medium CVSS becomes CRITICAL_KEV_OVERRIDE when present in CISA KEV
    res = CVEThreatIntelService.compute_composite_triage(
        cve_id="cve-2023-44487",
        cvss_score=7.5,
        epss_score=0.96,
        in_cisa_kev=True,
        has_public_poc=True,
    )
    assert res["cve_id"] == "CVE-2023-44487"
    assert res["kev_hard_override"] is True
    assert res["priority"] == "CRITICAL_KEV_OVERRIDE"
    assert res["composite_score"] >= 95.0

    # Non-KEV low vulnerability stays LOW
    low_res = CVEThreatIntelService.compute_composite_triage(
        cve_id="CVE-2022-0001",
        cvss_score=3.1,
        epss_score=0.02,
        in_cisa_kev=False,
        has_public_poc=False,
    )
    assert low_res["priority"] == "LOW"
    assert low_res["composite_score"] < 45.0


def test_cve_triage_endpoint_offline_fallback_and_validation():
    test_app = FastAPI()
    test_app.include_router(intel_api.router, prefix="/api/v1/intel")
    client = TestClient(test_app)

    # Simulate offline network so curated deterministic reference data backs response cleanly
    with patch.object(cve_intel_service, "_fetch_kev_index", return_value=({}, "CISA_KEV_OFFLINE_FALLBACK")):
        with patch.object(cve_intel_service, "_fetch_epss", return_value=(None, None, "EPSS_OFFLINE_FALLBACK")):
            with patch.object(cve_intel_service, "_fetch_nvd", return_value=(None, None, "NVD_OFFLINE_FALLBACK")):
                resp = client.post("/api/v1/intel/cve-triage", json={"cve_id": "CVE-2021-44228"})

    assert resp.status_code == 200
    body = resp.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["kev_hard_override"] is True
    assert body["priority"] == "CRITICAL_KEV_OVERRIDE"
    assert body["epss_probability"] > 90.0

    bad_resp = client.post("/api/v1/intel/cve-triage", json={"cve_id": "not-a-cve"})
    assert bad_resp.status_code == 400

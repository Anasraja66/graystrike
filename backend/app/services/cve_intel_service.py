"""
Live CVE & Dependency Threat Intelligence Service
Integrates free public threat intelligence sources inspired by CVE-MCP workflows:
  1. CISA KEV (Known Exploited Vulnerabilities — hard priority override)
  2. FIRST EPSS (Exploit Prediction Scoring System — 30-day exploit probability)
  3. OSV.dev (Open Source Vulnerabilities live package advisory lookup)
  4. SSRFGuard-protected outbound queries with deterministic offline fallbacks
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx

try:
    from backend.app.services.ssrf_guard import SSRFGuard
except ImportError:  # pragma: no cover - fallback when cwd is backend/
    from app.services.ssrf_guard import SSRFGuard

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


class CVEThreatIntelService:
    """Computes composite exploit risk scores with CISA KEV hard overrides."""

    KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    EPSS_API_URL = "https://api.first.org/data/v1/epss"
    OSV_API_URL = "https://api.osv.dev/v1/query"
    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Curated offline fallback metadata when airgapped/rate-limited so demos & CI never crash
    OFFLINE_REFERENCE_CTI: Dict[str, Dict[str, Any]] = {
        "CVE-2024-3094": {
            "cvss_score": 10.0,
            "epss_score": 0.942,
            "epss_percentile": 0.998,
            "in_cisa_kev": False,
            "summary": "XZ Utils backdoor in liblzma impacting OpenSSH supply chain",
        },
        "CVE-2021-44228": {
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "epss_percentile": 0.999,
            "in_cisa_kev": True,
            "kev_due_date": "2021-12-24",
            "kev_action": "Apply Apache Log4j 2.17.1+ mitigation immediately.",
            "summary": "Apache Log4j2 JNDI remote code execution (Log4Shell)",
        },
        "CVE-2023-44487": {
            "cvss_score": 7.5,
            "epss_score": 0.968,
            "epss_percentile": 0.997,
            "in_cisa_kev": True,
            "kev_due_date": "2023-10-31",
            "kev_action": "Update web/proxy servers against HTTP/2 Rapid Reset DoS.",
            "summary": "HTTP/2 Rapid Reset Denial of Service actively exploited in the wild",
        },
        "CVE-2021-23337": {
            "cvss_score": 7.2,
            "epss_score": 0.314,
            "epss_percentile": 0.892,
            "in_cisa_kev": False,
            "summary": "Lodash command injection via template function",
        },
        "CVE-2023-45857": {
            "cvss_score": 6.5,
            "epss_score": 0.142,
            "epss_percentile": 0.781,
            "in_cisa_kev": False,
            "summary": "Axios accidental exposure of confidential XSRF-TOKEN cookie",
        },
    }

    def __init__(self) -> None:
        self._kev_cache: Dict[str, Dict[str, Any]] = {}
        self._kev_cache_ts: float = 0.0

    @staticmethod
    def compute_composite_triage(
        cve_id: str,
        cvss_score: float,
        epss_score: float,
        in_cisa_kev: bool,
        has_public_poc: bool = False,
    ) -> Dict[str, Any]:
        """
        Deterministic composite priority formula:
        - Base weighted risk from normalized CVSS (50%), EPSS probability (35%), and PoC bonus (15%).
        - Hard CISA KEV override elevates priority strictly to CRITICAL_KEV_OVERRIDE (score >= 95).
        """
        norm_cvss = max(0.0, min(10.0, cvss_score)) * 10.0
        norm_epss = max(0.0, min(1.0, epss_score)) * 100.0
        poc_pts = 100.0 if has_public_poc else 0.0

        composite = round(0.50 * norm_cvss + 0.35 * norm_epss + 0.15 * poc_pts, 1)
        if in_cisa_kev:
            composite = max(composite, 95.0)
            priority = "CRITICAL_KEV_OVERRIDE"
            business_action = "Fix Immediately — Actively Exploited in the Wild (CISA KEV)"
        elif composite >= 75.0:
            priority = "HIGH"
            business_action = "Prioritize Patch This Week — High Real-World Exploit Risk"
        elif composite >= 45.0:
            priority = "MEDIUM"
            business_action = "Schedule Standard Security Update"
        else:
            priority = "LOW"
            business_action = "Monitor During Routine Maintenance"

        return {
            "cve_id": cve_id.upper(),
            "composite_score": composite,
            "priority": priority,
            "kev_hard_override": in_cisa_kev,
            "business_action": business_action,
        }

    def _fetch_kev_index(self) -> Tuple[Dict[str, Dict[str, Any]], str]:
        now = time.time()
        if self._kev_cache and (now - self._kev_cache_ts) < 900:
            return self._kev_cache, "CISA_KEV_CACHED"
        try:
            SSRFGuard.validate_url(self.KEV_FEED_URL, resolve_dns=False)
            with httpx.Client(timeout=5.0, follow_redirects=False) as client:
                resp = client.get(self.KEV_FEED_URL)
                if resp.status_code == 200:
                    vulns = resp.json().get("vulnerabilities") or []
                    index: Dict[str, Dict[str, Any]] = {}
                    for v in vulns:
                        cid = str(v.get("cveID", "")).upper()
                        if cid:
                            index[cid] = {
                                "due_date": v.get("dueDate"),
                                "required_action": v.get("requiredAction"),
                                "short_description": v.get("shortDescription"),
                            }
                    if index:
                        self._kev_cache = index
                        self._kev_cache_ts = now
                        return index, "CISA_KEV_LIVE"
        except Exception:
            pass
        return {}, "CISA_KEV_OFFLINE_FALLBACK"

    def _fetch_epss(self, cve_id: str) -> Tuple[Optional[float], Optional[float], str]:
        try:
            SSRFGuard.validate_url(self.EPSS_API_URL, resolve_dns=False)
            with httpx.Client(timeout=5.0, follow_redirects=False) as client:
                resp = client.get(self.EPSS_API_URL, params={"cve": cve_id})
                if resp.status_code == 200:
                    rows = resp.json().get("data") or []
                    if rows:
                        return (
                            float(rows[0].get("epss", 0.0)),
                            float(rows[0].get("percentile", 0.0)),
                            "FIRST_EPSS_LIVE",
                        )
        except Exception:
            pass
        return None, None, "EPSS_OFFLINE_FALLBACK"

    def _fetch_nvd(self, cve_id: str) -> Tuple[Optional[float], Optional[str], str]:
        try:
            SSRFGuard.validate_url(self.NVD_API_URL, resolve_dns=False)
            with httpx.Client(timeout=5.0, follow_redirects=False) as client:
                resp = client.get(self.NVD_API_URL, params={"cveId": cve_id})
                if resp.status_code == 200:
                    items = resp.json().get("vulnerabilities") or []
                    if items:
                        cve_obj = items[0].get("cve") or {}
                        descs = cve_obj.get("descriptions") or []
                        summary = next((d.get("value") for d in descs if d.get("lang") == "en"), None)
                        metrics = cve_obj.get("metrics") or {}
                        cvss_score: Optional[float] = None
                        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            arr = metrics.get(key)
                            if isinstance(arr, list) and arr:
                                cvss_score = float(arr[0].get("cvssData", {}).get("baseScore", 0.0))
                                break
                        return cvss_score, summary, "NVD_LIVE"
        except Exception:
            pass
        return None, None, "NVD_OFFLINE_FALLBACK"

    def triage_cve(self, raw_cve_id: str) -> Dict[str, Any]:
        cve_id = raw_cve_id.strip().upper()
        if not CVE_PATTERN.match(cve_id):
            raise ValueError(f"Invalid CVE identifier format: '{raw_cve_id}'. Expected CVE-YYYY-NNNN.")

        offline = self.OFFLINE_REFERENCE_CTI.get(cve_id, {})
        kev_index, kev_source = self._fetch_kev_index()
        kev_entry = kev_index.get(cve_id)
        in_kev = bool(kev_entry) or bool(offline.get("in_cisa_kev", False))

        epss_live, pct_live, epss_source = self._fetch_epss(cve_id)
        epss_score = epss_live if epss_live is not None else float(offline.get("epss_score", 0.05))
        epss_pct = pct_live if pct_live is not None else float(offline.get("epss_percentile", 0.25))

        cvss_live, nvd_summary, nvd_source = self._fetch_nvd(cve_id)
        cvss_score = cvss_live if cvss_live is not None else float(offline.get("cvss_score", 5.0))
        summary = (
            nvd_summary
            or (kev_entry or {}).get("short_description")
            or offline.get("summary")
            or f"Advisory lookup completed for {cve_id}. Verify vendor patches and affected package versions before production deployment."
        )

        composite = self.compute_composite_triage(
            cve_id=cve_id,
            cvss_score=cvss_score,
            epss_score=epss_score,
            in_cisa_kev=in_kev,
            has_public_poc=(epss_score >= 0.5 or in_kev),
        )

        return {
            **composite,
            "cvss_score": round(cvss_score, 1),
            "epss_probability": round(epss_score * 100.0, 2),
            "epss_percentile": round(epss_pct * 100.0, 1),
            "summary": summary,
            "kev_details": kev_entry or (
                {
                    "due_date": offline.get("kev_due_date"),
                    "required_action": offline.get("kev_action"),
                }
                if offline.get("in_cisa_kev")
                else None
            ),
            "sources": {
                "cisa_kev": kev_source,
                "first_epss": epss_source,
                "nvd": nvd_source,
                "ssrf_guard": "OUTBOUND_HTTPS_ALLOWLIST_ONLY",
            },
            "advisory_note": "Read-only threat intelligence triage; confirm patch compatibility in staging before production rollout.",
        }

    def query_osv_package(self, ecosystem: str, package_name: str, version: Optional[str] = None) -> Dict[str, Any]:
        eco_map = {"npm": "npm", "pypi": "PyPI", "packagist": "Packagist", "go": "Go"}
        osv_eco = eco_map.get(ecosystem.lower().strip())
        if not osv_eco:
            raise ValueError("Unsupported ecosystem; use 'npm', 'pypi', 'packagist', or 'go'.")

        pkg = package_name.strip()
        if not pkg:
            raise ValueError("Package name cannot be empty.")

        payload: Dict[str, Any] = {"package": {"name": pkg, "ecosystem": osv_eco}}
        if version and version.strip():
            payload["version"] = version.strip()

        try:
            SSRFGuard.validate_url(self.OSV_API_URL, resolve_dns=False)
            with httpx.Client(timeout=6.0, follow_redirects=False) as client:
                resp = client.post(self.OSV_API_URL, json=payload)
                if resp.status_code == 200:
                    vulns = resp.json().get("vulns") or []
                    normalized = [
                        {
                            "id": v.get("id"),
                            "aliases": v.get("aliases") or [],
                            "summary": v.get("summary") or "Vulnerability reported in OSV database",
                            "modified": v.get("modified"),
                        }
                        for v in vulns[:10]
                    ]
                    return {
                        "status": "OK",
                        "source": "OSV_DEV_LIVE",
                        "ecosystem": osv_eco,
                        "package": pkg,
                        "version": version,
                        "advisories_count": len(normalized),
                        "advisories": normalized,
                    }
        except Exception as err:
            return {
                "status": "OFFLINE_FALLBACK",
                "source": "OSV_UNREACHABLE",
                "ecosystem": osv_eco,
                "package": pkg,
                "version": version,
                "advisories_count": 0,
                "advisories": [],
                "note": f"Could not reach OSV.dev ({err})",
            }

        return {
            "status": "OK",
            "source": "OSV_DEV_LIVE",
            "ecosystem": osv_eco,
            "package": pkg,
            "version": version,
            "advisories_count": 0,
            "advisories": [],
        }


cve_intel_service = CVEThreatIntelService()

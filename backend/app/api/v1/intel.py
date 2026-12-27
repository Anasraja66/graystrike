"""
Threat Intelligence API (CISA KEV, FIRST EPSS, NVD & OSV.dev)
Provides read-only SSRF-guarded vulnerability triage with zero paid API keys required.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Dict, Any, Literal, Optional

try:
    from backend.app.services.cve_intel_service import cve_intel_service
except ImportError:  # pragma: no cover - fallback when cwd is backend/
    from app.services.cve_intel_service import cve_intel_service

router = APIRouter(tags=["Threat Intelligence"])


class CVETriageRequest(BaseModel):
    cve_id: str = Field(..., description="CVE identifier such as CVE-2021-44228 or CVE-2024-3094")


class OSVPackageQueryRequest(BaseModel):
    ecosystem: Literal["npm", "pypi", "packagist", "go"] = Field("npm", description="Package ecosystem: npm, pypi, packagist, or go")
    package_name: str = Field(..., min_length=1, description="Package name")
    version: Optional[str] = Field(None, description="Optional installed package version")


@router.post("/cve-triage")
async def triage_cve_endpoint(request: CVETriageRequest) -> Dict[str, Any]:
    """Computes composite CVE priority with CISA KEV hard override and EPSS score."""
    try:
        return cve_intel_service.triage_cve(request.cve_id)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/osv-package")
async def query_osv_package_endpoint(request: OSVPackageQueryRequest) -> Dict[str, Any]:
    """Queries live OSV.dev advisories for an npm or PyPI package."""
    try:
        return cve_intel_service.query_osv_package(
            ecosystem=request.ecosystem,
            package_name=request.package_name,
            version=request.version,
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

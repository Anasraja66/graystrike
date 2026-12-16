from fastapi import APIRouter, Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional, Literal
from backend.app.services.unified_audit_service import UnifiedAuditService, AuditRequest
from backend.app.services.audit_telemetry_store import (
    audit_rate_limiter,
    audit_telemetry_store,
    RateLimitExceededError,
)
from backend.app.services.cloud_waf_shield_service import cloud_waf_shield_service
from backend.app.services.dependency_vuln_scanner import dependency_vuln_scanner
from backend.app.services.domain_verification import domain_verification_service
from backend.app.services.ssrf_guard import SSRFBlockedError
from backend.app.services.three_layer_safety_engine import CompositionalSafetyEvaluator

try:
    from backend.app.core.config import settings
except ImportError:  # pragma: no cover - fallback when cwd is backend/
    from app.core.config import settings

router = APIRouter(prefix="/audit", tags=["Autonomous Audit & Remediation"])
bearer_scheme = HTTPBearer(auto_error=False)

audit_service = UnifiedAuditService()

PRIVILEGED_REVIEW_ROLES = {"owner", "admin", "analyst", "developer", "secops_admin"}
ORG_ADMIN_ROLES = {"owner", "admin", "secops_admin"}


def _decode_actor_from_credentials(credentials: Optional[HTTPAuthorizationCredentials]) -> Optional[Dict[str, str]]:
    if not credentials or not credentials.credentials:
        return None
    try:
        payload = jwt.decode(credentials.credentials, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError as err:
        raise HTTPException(status_code=401, detail=f"Invalid or expired access token: {err}")

    if payload.get("type") != "access" or not payload.get("sub"):
        raise HTTPException(status_code=401, detail="Invalid access token payload")

    user_id = str(payload["sub"])
    org_id = str(payload.get("org_id") or user_id)
    email = str(payload.get("email") or user_id)
    role = str(payload.get("role") or "analyst").lower()
    return {"user_id": user_id, "org_id": org_id, "email": email, "role": role}


async def optional_authenticated_actor(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> Optional[Dict[str, str]]:
    if not credentials or not credentials.credentials:
        return None
    return _decode_actor_from_credentials(credentials)


async def require_authenticated_actor(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> Dict[str, str]:
    actor = _decode_actor_from_credentials(credentials)
    if not actor:
        raise HTTPException(status_code=401, detail="Authentication required to access organization audit logs.")
    return actor


async def require_authenticated_reviewer(
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, str]:
    if actor["role"] not in PRIVILEGED_REVIEW_ROLES:
        raise HTTPException(status_code=403, detail=f"Role '{actor['role']}' is not permitted to approve or roll back patches.")
    return actor


class AuditDecisionRequest(BaseModel):
    decision: str = Field(..., description="approve or rollback")
    reviewer: Optional[str] = Field(None, description="Display note (overridden by verified JWT identity)")


class DomainVerifyRequest(BaseModel):
    target_url: str = Field(..., description="Website domain or URL to verify ownership before live scanning")


class CloudShieldRequest(BaseModel):
    target_url: str = Field(..., description="Website domain or URL to protect with 1-Click Cloud WAF Shield")
    cwe_ids: Optional[List[str]] = Field(None, description="Specific CWE IDs to enforce (defaults to core OWASP protections)")
    provider: Literal["cloudflare", "nginx"] = "cloudflare"
    cloudflare_api_token: Optional[str] = Field(None, description="Optional scoped Cloudflare API token for live ruleset push")
    cloudflare_zone_id: Optional[str] = Field(None, description="Optional Cloudflare Zone ID for live ruleset push")


class DependencyScanRequest(BaseModel):
    package_json_content: Optional[str] = None
    requirements_txt_content: Optional[str] = None


@router.post("/run-url-audit")
async def run_url_audit(
    request: AuditRequest,
    http_request: Request,
    actor: Optional[Dict[str, str]] = Depends(optional_authenticated_actor),
) -> Dict[str, Any]:
    """
    Submits a website URL or repository for autonomous end-to-end vulnerability scanning,
    Three-Layer Assume-Guarantee safety enforcement, and fail-safe CEGIS remediation.
    """
    try:
        if not request.target_url or not request.target_url.strip():
            raise HTTPException(status_code=400, detail="Target URL cannot be empty")

        client_key = http_request.client.host if http_request.client else "unknown_client"
        audit_rate_limiter.check_and_consume(client_key)

        result = audit_service.run_url_security_audit(
            request,
            owner_org_id=actor["org_id"] if actor else "public",
            owner_user_id=actor["user_id"] if actor else None,
        )
        if result.get("status") == "BLOCKED_SSRF_RISK":
            raise HTTPException(status_code=400, detail=result.get("error", "Blocked by SSRF security policy"))
        if result.get("status") == "BLOCKED_UNVERIFIED_DOMAIN":
            raise HTTPException(status_code=403, detail=result)
        return result
    except RateLimitExceededError as rl_err:
        raise HTTPException(status_code=429, detail=str(rl_err))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Audit execution error: {str(e)}")


@router.post("/verify-domain/challenge")
async def create_domain_challenge(request: DomainVerifyRequest) -> Dict[str, Any]:
    """Issues a DNS TXT and HTTP well-known verification token before permitting live scanning."""
    try:
        return domain_verification_service.issue_challenge(request.target_url)
    except (SSRFBlockedError, ValueError) as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/verify-domain/confirm")
async def confirm_domain_verification(request: DomainVerifyRequest) -> Dict[str, Any]:
    """Checks DNS TXT (_graystrike-verify.<domain>) or /.well-known/graystrike-verification.txt (SSRF-guarded)."""
    try:
        return domain_verification_service.confirm_verification(request.target_url)
    except (SSRFBlockedError, ValueError) as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/enable-cloud-shield")
async def enable_cloud_shield(request: CloudShieldRequest) -> Dict[str, Any]:
    """
    1-Click No-Code Cloud WAF Virtual Patching for non-technical business owners.
    Generates ready-to-deploy Cloudflare WAF or Nginx edge mitigation rules, and pushes live
    to Cloudflare Ruleset API when scoped zone credentials are configured.
    """
    try:
        return cloud_waf_shield_service.activate_shield(
            target_url_or_domain=request.target_url,
            cwe_ids=request.cwe_ids,
            provider=request.provider,
            cloudflare_api_token=request.cloudflare_api_token,
            cloudflare_zone_id=request.cloudflare_zone_id,
        )
    except SSRFBlockedError as ssrf_err:
        raise HTTPException(status_code=400, detail=str(ssrf_err))


@router.post("/disable-cloud-shield")
async def disable_cloud_shield(request: CloudShieldRequest) -> Dict[str, Any]:
    """Deactivates and rolls back a tracked Cloud WAF Shield configuration."""
    try:
        return cloud_waf_shield_service.deactivate_shield(
            request.target_url,
            cloudflare_api_token=request.cloudflare_api_token,
            cloudflare_zone_id=request.cloudflare_zone_id,
        )
    except SSRFBlockedError as ssrf_err:
        raise HTTPException(status_code=400, detail=str(ssrf_err))


@router.post("/scan-dependencies")
async def scan_dependencies(request: DependencyScanRequest) -> Dict[str, Any]:
    """Scans submitted package.json and/or requirements.txt manifests for vulnerable dependency versions."""
    if not request.package_json_content and not request.requirements_txt_content:
        raise HTTPException(status_code=400, detail="Provide package_json_content or requirements_txt_content")

    results: Dict[str, Any] = {}
    if request.package_json_content:
        results["npm"] = dependency_vuln_scanner.scan_package_json(request.package_json_content)
    if request.requirements_txt_content:
        results["pypi"] = dependency_vuln_scanner.scan_requirements_txt(request.requirements_txt_content)
    return results


@router.get("/logs")
async def get_audit_logs(
    limit: int = 20,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Returns tenant-scoped agent audit trails, Z3 verdicts, human approval gates, and empirically calibrated bounds."""
    include_public = actor["role"] in ORG_ADMIN_ROLES
    logs: List[Dict[str, Any]] = audit_telemetry_store.get_recent_logs(
        limit=limit,
        owner_org_id=actor["org_id"],
        include_public=include_public,
    )
    calibrated = CompositionalSafetyEvaluator.calibrate_bounds_from_logs(logs)
    return {
        "count": len(logs),
        "org_id": actor["org_id"],
        "viewer_role": actor["role"],
        "calibrated_bounds": calibrated,
        "logs": logs,
    }


@router.post("/{audit_id}/decision")
async def record_audit_decision(
    audit_id: str,
    payload: AuditDecisionRequest,
    actor: Dict[str, str] = Depends(require_authenticated_reviewer),
) -> Dict[str, Any]:
    """Records authenticated human approval or rollback for a generated remediation within tenant scope."""
    decision = payload.decision.strip().lower()
    if decision not in {"approve", "rollback"}:
        raise HTTPException(status_code=400, detail="Decision must be 'approve' or 'rollback'")
    allow_public = actor["role"] in ORG_ADMIN_ROLES
    try:
        updated = audit_telemetry_store.update_human_decision(
            audit_id=audit_id,
            decision=decision,
            reviewer=actor["email"],
            owner_org_id=actor["org_id"],
            allow_public=allow_public,
        )
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))
    if not updated:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found")
    return updated


@router.get("/health")
async def audit_health() -> Dict[str, str]:
    return {"status": "HEALTHY", "service": "GrayStrike Unified Audit Engine"}

import hashlib
import html
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel, EmailStr, Field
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
from backend.app.services.continuous_monitor_service import continuous_monitor_service
from backend.app.services.autonomous_stage3_engine import AutonomousStage3Engine
from backend.app.services.gemini_client import GeminiClient
from backend.app.services.email_notifier import send_security_notification
from backend.app.services.persistence_store import persistence_store
from backend.app.services.ssrf_guard import SSRFBlockedError
from backend.app.services.three_layer_safety_engine import CompositionalSafetyEvaluator
from backend.app.services.cegis_repair_engine import cegis_engine
from backend.app.services.ebpf_runtime_shield import ebpf_runtime_shield

try:
    from backend.app.services.report_generator import ReportGenerator
except ImportError:  # pragma: no cover - fallback when cwd is backend/
    from app.services.report_generator import ReportGenerator

try:
    from app.core.config import settings
except ImportError:  # pragma: no cover - fallback when PYTHONPATH only includes repo root
    from backend.app.core.config import settings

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


class VerifyRemediationRequest(BaseModel):
    scan_mode: Optional[Literal["live", "public", "demo"]] = None
    target_url: Optional[str] = Field(None, description="Optional override URL for the target domain")


class TeamRemediationRequest(BaseModel):
    target_domain: str = Field(..., min_length=1, description="Audited domain needing team remediation")
    security_score: int = Field(0, ge=0, le=100, description="Observed security score")
    findings_count: int = Field(0, ge=0, description="Number of flagged findings")
    preferred_channel: Literal["whatsapp", "email", "call"] = "email"
    contact_handle: str = Field(..., min_length=3, max_length=255, description="Email, WhatsApp, or phone")
    notes: Optional[str] = Field(None, max_length=1000, description="Optional context from the business owner")
    open_cwes: List[str] = Field(default_factory=list, description="Unresolved CWE codes attached to the ticket")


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
    composer_json_content: Optional[str] = None
    go_mod_content: Optional[str] = None


class CyberEssentialsPackRequest(BaseModel):
    target_domain: str = Field(..., min_length=1, description="Target domain for Cyber Essentials evidence pack")
    security_score: int = Field(85, ge=0, le=100, description="Traffic-light posture score (0-100)")
    risk_band: str = Field("SOME_RISKS_FOUND", description="PROTECTED, SOME_RISKS_FOUND, or HIGH_EXPOSURE")
    domain_verified: bool = Field(False, description="Whether DNS or HTTP domain ownership is verified")
    shield_active: bool = Field(False, description="Whether 1-Click Cloud WAF Shield is active")
    scan_mode: str = Field("PUBLIC_QUICK_HEALTH_CHECK", description="PUBLIC_QUICK_HEALTH_CHECK, LIVE_HTTP_EASM_INSPECTION, or SANDBOX_DEMO_SIMULATION")
    comparison: Optional[Dict[str, Any]] = Field(None, description="Optional Before/After comparison from prior scan")
    posture_verdict: Optional[Dict[str, Any]] = Field(None, description="Optional plain-English UK-compliant posture summary")
    passed_checks: Optional[List[Dict[str, Any]]] = Field(None, description="Optional list of verified passed controls")
    realtime_management: Optional[Dict[str, Any]] = Field(None, description="Optional live check & 24/7 monitoring status")
    findings: List[Dict[str, Any]] = Field(default_factory=list, description="Audit findings to summarize")
    format: Literal["pdf", "json"] = Field("pdf", description="Downloadable evidence format: pdf or json")


class MonitorCreateRequest(BaseModel):
    target_url: str = Field(..., min_length=1, description="Website URL or domain for 24/7 recurring monitoring")
    cadence: Literal["hourly", "daily", "weekly"] = "weekly"
    scan_mode: Literal["public", "live"] = "public"
    alert_threshold_score: int = Field(80, ge=1, le=100, description="Alert when safety score falls below threshold")
    alert_email: Optional[str] = Field(None, max_length=255, description="Optional alert email")
    run_immediately: bool = Field(True, description="Run an initial check right away when creating the monitor")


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
        if result.get("status") in {"BLOCKED_UNVERIFIED_DOMAIN", "BLOCKED_AUTH_SCAN_REQUIRES_VERIFICATION"}:
            raise HTTPException(status_code=403, detail=result)
        return result
    except RateLimitExceededError as rl_err:
        raise HTTPException(status_code=429, detail=str(rl_err))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Audit execution error: {str(e)}")


@router.post("/verify-domain/challenge")
async def create_domain_challenge(request: DomainVerifyRequest, http_req: Request) -> Dict[str, Any]:
    """Issues a DNS TXT and HTTP well-known verification token before permitting live scanning."""
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"verify_dom:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    try:
        return domain_verification_service.issue_challenge(request.target_url)
    except (SSRFBlockedError, ValueError) as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/verify-domain/confirm")
async def confirm_domain_verification(request: DomainVerifyRequest, http_req: Request) -> Dict[str, Any]:
    """Checks DNS TXT (_graystrike-verify.<domain>) or /.well-known/graystrike-verification.txt (SSRF-guarded)."""
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"verify_confirm:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    try:
        return domain_verification_service.confirm_verification(request.target_url)
    except (SSRFBlockedError, ValueError) as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/enable-cloud-shield")
async def enable_cloud_shield(request: CloudShieldRequest, http_req: Request) -> Dict[str, Any]:
    """
    1-Click No-Code Cloud WAF Virtual Patching for non-technical business owners.
    Generates ready-to-deploy Cloudflare WAF or Nginx edge mitigation rules, and pushes live
    to Cloudflare Ruleset API when scoped zone credentials are configured.
    """
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"shield:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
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
async def disable_cloud_shield(request: CloudShieldRequest, http_req: Request) -> Dict[str, Any]:
    """Deactivates and rolls back a tracked Cloud WAF Shield configuration."""
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"shield:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    try:
        return cloud_waf_shield_service.deactivate_shield(
            request.target_url,
            cloudflare_api_token=request.cloudflare_api_token,
            cloudflare_zone_id=request.cloudflare_zone_id,
        )
    except SSRFBlockedError as ssrf_err:
        raise HTTPException(status_code=400, detail=str(ssrf_err))


@router.post("/scan-dependencies")
async def scan_dependencies(request: DependencyScanRequest, http_req: Request) -> Dict[str, Any]:
    """Scans submitted package.json, requirements.txt, composer.json, and/or go.mod manifests."""
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"deps:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    if not any([
        request.package_json_content,
        request.requirements_txt_content,
        request.composer_json_content,
        request.go_mod_content,
    ]):
        raise HTTPException(
            status_code=400,
            detail="Provide package_json_content, requirements_txt_content, composer_json_content, or go_mod_content",
        )

    results: Dict[str, Any] = {}
    if request.package_json_content:
        results["npm"] = dependency_vuln_scanner.scan_package_json(request.package_json_content)
    if request.requirements_txt_content:
        results["pypi"] = dependency_vuln_scanner.scan_requirements_txt(request.requirements_txt_content)
    if request.composer_json_content:
        results["packagist"] = dependency_vuln_scanner.scan_composer_json(request.composer_json_content)
    if request.go_mod_content:
        results["go"] = dependency_vuln_scanner.scan_go_mod(request.go_mod_content)
    return results


@router.post("/cyber-essentials-pack")
async def generate_cyber_essentials_pack(request: CyberEssentialsPackRequest, http_req: Request) -> Response:
    """
    Generates a downloadable plain-English UK Cyber Essentials Evidence Pack in PDF or JSON format
    without overclaiming formal accreditation.
    """
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"pdf_pack:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    domain_clean = request.target_domain.strip()
    if not domain_clean:
        raise HTTPException(status_code=400, detail="target_domain cannot be empty")

    generated_at = datetime.now(timezone.utc).isoformat()
    safe_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", domain_clean).strip("._-") or "website"

    computed_summary = UnifiedAuditService._build_posture_summary(
        target_domain=domain_clean,
        security_score=request.security_score,
        scan_mode_label=request.scan_mode,
        findings=request.findings,
        http_telemetry={"is_https": True},
    )
    posture_verdict = request.posture_verdict or computed_summary["posture_verdict"]
    passed_checks = request.passed_checks if request.passed_checks is not None else computed_summary["passed_checks"]
    realtime_management = request.realtime_management or computed_summary["realtime_management"]

    receipt_payload = {
        "report_type": "UK_CYBER_ESSENTIALS_EVIDENCE_PACK",
        "target_domain": domain_clean,
        "scan_mode": request.scan_mode,
        "comparison": request.comparison,
        "generated_at_utc": generated_at,
        "security_score": request.security_score,
        "risk_band": request.risk_band,
        "posture_verdict": posture_verdict,
        "passed_checks": passed_checks,
        "realtime_management": realtime_management,
        "domain_ownership_verified": request.domain_verified,
        "cloud_edge_shield_active": request.shield_active,
        "uk_cyber_essentials_controls": {
            "boundary_firewalls_gateways": "Protected" if request.shield_active else "Baseline Checked",
            "secure_configuration": "Reviewed" if request.findings else "Good Posture",
            "access_and_change_control": "Human Gate Active",
            "malware_and_script_defense": "Checked Safely",
        },
        "findings_summary": [
            {
                "plain_title": (f.get("business_summary") or {}).get("plain_title") or f.get("title") or "Security check item",
                "business_impact": (f.get("business_summary") or {}).get("business_impact") or "Configuration review recommended.",
                "quick_action": (f.get("business_summary") or {}).get("quick_action") or ("Protection checked & safe" if f.get("smt_verified") else "Can be protected in 1 click"),
                "severity": str(f.get("severity", "MEDIUM")).upper(),
            }
            for f in request.findings[:25]
        ],
        "certification_disclaimer": (
            "This evidence pack summarizes automated technical checks performed by GrayStrike to support "
            "UK Cyber Essentials preparation. Formal certification requires assessment by an accredited Certification Body."
        ),
    }
    receipt_hash = hashlib.sha256(
        json.dumps(receipt_payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    receipt_payload["receipt_sha256"] = receipt_hash

    if request.format == "json":
        return Response(
            content=json.dumps(receipt_payload, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="graystrike-cyber-essentials-{safe_slug}.json"',
                "Cache-Control": "no-store",
            },
        )

    sanitized_findings: List[Dict[str, Any]] = []
    for item in request.findings:
        biz = item.get("business_summary") or {}
        sanitized_findings.append({
            **item,
            "title": html.escape(str(item.get("title", "Website Security Check"))),
            "severity": html.escape(str(item.get("severity", "MEDIUM")).upper()),
            "business_summary": {
                "plain_title": html.escape(str(biz.get("plain_title") or item.get("title") or "Website Security Check")),
                "business_impact": html.escape(str(biz.get("business_impact") or "")),
                "quick_action": html.escape(str(biz.get("quick_action") or ("Protection checked & safe" if item.get("smt_verified") else "Can be protected in 1 click"))),
            },
        })

    pdf_bytes = ReportGenerator.generate_cyber_essentials_pdf(
        target_domain=html.escape(domain_clean),
        security_score=request.security_score,
        risk_band=html.escape(request.risk_band),
        domain_verified=request.domain_verified,
        findings=sanitized_findings,
        shield_active=request.shield_active,
        receipt_hash=receipt_hash,
        scan_mode=html.escape(request.scan_mode),
        comparison=request.comparison,
        posture_verdict=posture_verdict,
        passed_checks=passed_checks,
        realtime_management=realtime_management,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="graystrike-cyber-essentials-{safe_slug}.pdf"',
            "Cache-Control": "no-store",
        },
    )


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


@router.post("/{audit_id}/verify-remediation")
async def verify_remediation_live(
    audit_id: str,
    http_req: Request,
    payload: Optional[VerifyRemediationRequest] = None,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """
    Stage 3 Autonomous Remediation Verifier:
    Re-tests a prior audit's target URL live, proves which findings are fixed vs. still open,
    and automatically resolves matching open 24/7 monitor alerts when clean.
    """
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"verify:{actor['org_id']}:{client_ip}")
    except RateLimitExceededError as rl_err:
        raise HTTPException(status_code=429, detail=str(rl_err))

    allow_public = actor["role"] in ORG_ADMIN_ROLES
    try:
        previous_audit = audit_telemetry_store.get_audit(
            audit_id=audit_id,
            owner_org_id=actor["org_id"],
            allow_public=allow_public,
        )
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))

    if not previous_audit:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found")

    target_domain = str(previous_audit.get("target_domain") or "").strip()
    target_url = str((payload.target_url if payload else None) or previous_audit.get("target_url") or f"https://{target_domain}").strip()
    prev_mode = str(previous_audit.get("scan_mode") or "")
    effective_mode: Literal["live", "public", "demo"] = (
        payload.scan_mode
        if payload and payload.scan_mode
        else ("live" if prev_mode == "LIVE_HTTP_EASM_INSPECTION" else ("demo" if prev_mode == "SANDBOX_DEMO_SIMULATION" else "public"))
    )

    current_audit = audit_service.run_url_security_audit(
        AuditRequest(
            target_url=target_url,
            client_name="Stage 3 Remediation Verifier",
            environment="ci_cd_sandbox",
            user_role=actor["role"],
            auto_remediate=True,
            scan_mode=effective_mode,
        ),
        owner_org_id=actor["org_id"],
        owner_user_id=actor["user_id"],
    )
    if current_audit.get("status") == "BLOCKED_UNVERIFIED_DOMAIN":
        raise HTTPException(status_code=403, detail=current_audit)
    if current_audit.get("status") in {"BLOCKED_SSRF_RISK", "TARGET_UNREACHABLE"}:
        raise HTTPException(status_code=400, detail=current_audit)

    report = AutonomousStage3Engine.verify_remediation_outcome(
        previous_audit=previous_audit,
        current_audit=current_audit,
    )
    resolved_alerts = 0
    if report["verdict"] == "ALL_ISSUES_VERIFIED_FIXED" and target_domain:
        resolved_alerts = persistence_store.ack_domain_alerts(
            owner_org_id=actor["org_id"],
            target_domain=target_domain,
        )

    return {
        **report,
        "auto_alerts_resolved": resolved_alerts,
        "new_audit": current_audit,
    }


@router.get("/team-requests")
async def list_team_requests(
    limit: int = 20,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Lists tenant-scoped Done-For-You GrayStrike security team remediation tickets."""
    requests = persistence_store.get_team_requests(owner_org_id=actor["org_id"], limit=limit)
    return {
        "count": len(requests),
        "org_id": actor["org_id"],
        "requests": requests,
    }


@router.post("/{audit_id}/team-request")
async def submit_team_fix_request(
    audit_id: str,
    payload: TeamRemediationRequest,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Creates a persisted GrayStrike Security Team remediation request pre-attached with scan telemetry."""
    clean_domain = payload.target_domain.strip()
    clean_contact = payload.contact_handle.strip()
    if not clean_domain or not clean_contact:
        raise HTTPException(status_code=400, detail="Target domain and contact details are required.")

    req_id = f"req_{uuid.uuid4().hex[:10]}"
    record = {
        "request_id": req_id,
        "audit_id": audit_id,
        "owner_org_id": actor["org_id"],
        "requester_email": actor["email"],
        "target_domain": clean_domain,
        "security_score": payload.security_score,
        "findings_count": payload.findings_count,
        "preferred_channel": payload.preferred_channel,
        "contact_handle": clean_contact,
        "notes": (payload.notes or "").strip(),
        "open_cwes": payload.open_cwes[:15],
        "status": "REQUESTED",
        "created_at": time.time(),
        "handoff_summary": (
            f"GrayStrike Fix Request ({req_id}) | Domain: {clean_domain} | Score: {payload.security_score}/100 | "
            f"Issues: {', '.join(payload.open_cwes[:8]) or f'{payload.findings_count} findings'} | "
            f"Reply via {payload.preferred_channel.upper()}: {clean_contact}"
        ),
    }
    allow_public = actor["role"] in ORG_ADMIN_ROLES
    try:
        saved = persistence_store.create_team_request(
            request_record=record,
            owner_org_id=actor["org_id"],
            allow_public=allow_public,
        )
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))
    if not saved:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found")

    team_inbox = (
        os.getenv("GRAYSTRIKE_SUPPORT_EMAIL")
        or os.getenv("SMTP_USER")
        or "security@graystrike.co.uk"
    )
    email_res = send_security_notification(
        recipient=team_inbox,
        subject=f"[GrayStrike Fix Request] {clean_domain} ({req_id}) · Score {payload.security_score}/100",
        body=(
            f"{record['handoff_summary']}\n"
            f"Requester: {actor['email']}\n"
            f"Audit ID: {audit_id}\n"
            f"Notes: {record['notes'] or 'None'}\n"
        ),
    )
    return {
        **saved,
        "team_email_notified": bool(email_res.get("sent", False)),
        "notification_note": email_res.get("reason") or f"Email dispatched to {team_inbox}",
    }


@router.get("/monitors")
async def list_monitors_and_alerts(
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Lists 24/7 continuous monitors and score-drop alerts scoped to the organization."""
    return continuous_monitor_service.list_org_monitoring(owner_org_id=actor["org_id"])


@router.post("/monitors")
async def create_monitor(
    payload: MonitorCreateRequest,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Registers a 24/7 recurring website safety monitor and optionally runs an initial check."""
    try:
        return continuous_monitor_service.create_monitor(
            target_url=payload.target_url,
            owner_org_id=actor["org_id"],
            owner_user_id=actor["user_id"],
            cadence=payload.cadence,
            scan_mode=payload.scan_mode,
            alert_threshold_score=payload.alert_threshold_score,
            alert_email=payload.alert_email or actor.get("email"),
            run_immediately=payload.run_immediately,
        )
    except SSRFBlockedError as ssrf_err:
        raise HTTPException(status_code=400, detail=str(ssrf_err))
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))
    except ValueError as val_err:
        raise HTTPException(status_code=400, detail=str(val_err))


@router.post("/monitors/{monitor_id}/run")
async def trigger_monitor_run(
    monitor_id: str,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Runs a configured 24/7 website monitor check immediately."""
    allow_public = actor["role"] in ORG_ADMIN_ROLES
    try:
        return continuous_monitor_service.run_monitor_now(
            monitor_id=monitor_id,
            owner_org_id=actor["org_id"],
            allow_public=allow_public,
        )
    except KeyError as nf_err:
        raise HTTPException(status_code=404, detail=str(nf_err))
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))


@router.delete("/monitors/{monitor_id}")
async def remove_monitor(
    monitor_id: str,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Deletes/stops a 24/7 recurring website monitor within tenant scope."""
    allow_public = actor["role"] in ORG_ADMIN_ROLES
    try:
        deleted = continuous_monitor_service.delete_monitor(
            monitor_id=monitor_id,
            owner_org_id=actor["org_id"],
            allow_public=allow_public,
        )
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Monitor '{monitor_id}' not found")
    return {"status": "DELETED", "monitor_id": monitor_id}


@router.post("/monitors/alerts/{alert_id}/ack")
async def acknowledge_monitor_alert(
    alert_id: str,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Marks a score-drop alert as acknowledged within tenant scope."""
    allow_public = actor["role"] in ORG_ADMIN_ROLES
    try:
        updated = continuous_monitor_service.ack_alert(
            alert_id=alert_id,
            owner_org_id=actor["org_id"],
            allow_public=allow_public,
        )
    except PermissionError as perm_err:
        raise HTTPException(status_code=403, detail=str(perm_err))
    if not updated:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")
    return updated


class SanitizerRepairRequest(BaseModel):
    sanitizer_log: str = Field(..., min_length=1, description="Runtime sanitizer, crash, or exploit trace log")
    target_code: str = Field(..., min_length=1, description="Vulnerable source snippet to patch")


class EBPFShieldRequest(BaseModel):
    cwe_ids: List[str] = Field(default_factory=lambda: ["CWE-78", "CWE-918", "CWE-22"])


@router.post("/research-defenses/sanitizer-repair")
async def run_sanitizer_feedback_repair(payload: SanitizerRepairRequest) -> Dict[str, Any]:
    """
    Executes San2Patch (USENIX Security 2025) + AutoPatch + VRpilot + Z3 SMT feedback loop.
    """
    return cegis_engine.repair_from_sanitizer_log(
        sanitizer_log=payload.sanitizer_log,
        target_code=payload.target_code,
    )


@router.post("/research-defenses/ebpf-shield")
async def generate_verified_ebpf_shield(payload: EBPFShieldRequest) -> Dict[str, Any]:
    """
    Synthesizes formally proof-checked eBPF/Tetragon runtime safety policies for given CWEs.
    """
    return ebpf_runtime_shield.synthesize_verified_policies(payload.cwe_ids)


class SupportTicketRequest(BaseModel):
    subject: str = Field(..., min_length=2, max_length=160)
    target_domain: str = Field("platform", min_length=1, max_length=255)
    notes: str = Field("", max_length=2000)
    preferred_channel: Literal["email", "whatsapp", "call"] = "email"
    contact_handle: Optional[str] = None


@router.post("/tickets")
async def book_support_ticket(
    payload: SupportTicketRequest,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Allows any signed-in user to book a support/remediation ticket directly."""
    req_id = f"tkt_{uuid.uuid4().hex[:8]}"
    record = {
        "request_id": req_id,
        "audit_id": "direct-support-ticket",
        "owner_org_id": actor["org_id"],
        "requester_email": actor["email"],
        "target_domain": payload.target_domain.strip() or "platform",
        "subject": payload.subject.strip(),
        "notes": payload.notes.strip(),
        "security_score": 0,
        "preferred_channel": payload.preferred_channel,
        "contact_handle": (payload.contact_handle or actor["email"]).strip(),
        "status": "REQUESTED",
        "created_at": time.time(),
    }
    return persistence_store.create_support_ticket(record)


@router.get("/tickets")
async def list_my_support_tickets(
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Lists support tickets booked by the caller's organization."""
    tickets = persistence_store.get_team_requests(owner_org_id=actor["org_id"], limit=50)
    return {"org_id": actor["org_id"], "tickets": tickets}


class PublicTicketRequest(BaseModel):
    requester_email: EmailStr
    subject: str = Field(..., min_length=2, max_length=160)
    target_domain: str = Field("platform", min_length=1, max_length=255)
    notes: str = Field("", max_length=2000)
    preferred_channel: Literal["email", "whatsapp", "call"] = "email"
    contact_handle: Optional[str] = None


class SupportChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=1000)
    current_domain: Optional[str] = None
    security_score: Optional[int] = None


@router.post("/public-ticket")
async def create_public_support_ticket(
    payload: PublicTicketRequest,
    request: Request,
) -> Dict[str, Any]:
    """Rate-limited chatbot ticket booking endpoint for visitors & users."""
    client_ip = request.client.host if request.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"public_ticket:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    req_id = f"tkt_{uuid.uuid4().hex[:8]}"
    clean_email = str(payload.requester_email).strip().lower()
    record = {
        "request_id": req_id,
        "audit_id": "chatbot-support-ticket",
        "owner_org_id": "public_support",
        "requester_email": clean_email,
        "target_domain": (payload.target_domain or "platform").strip(),
        "subject": payload.subject.strip(),
        "notes": payload.notes.strip(),
        "security_score": 0,
        "preferred_channel": payload.preferred_channel,
        "contact_handle": (payload.contact_handle or clean_email).strip(),
        "status": "REQUESTED",
        "created_at": time.time(),
    }
    return persistence_store.create_support_ticket(record)


@router.post("/support-chat")
async def support_chatbot_reply(
    payload: SupportChatRequest,
    request: Request,
) -> Dict[str, Any]:
    """
    Fast plain-English AI assistant for GrayStrike Support Widget.
    Answers website security questions and guides ticket booking with our team.
    """
    client_ip = request.client.host if request.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"support_chat:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    msg = payload.message.strip()
    lower = msg.lower()
    ctx_domain = (payload.current_domain or "").strip()

    booking_keywords = (
        "ticket",
        "book",
        "contact",
        "team",
        "support",
        "engineer",
        "help",
        "human",
        "whatsapp",
        "call",
        "fix for me",
        "madad",
        "baat",
        "rabta",
    )
    if any(k in lower for k in booking_keywords):
        domain_note = f" for {ctx_domain}" if ctx_domain else ""
        return {
            "reply": (
                f"I can connect you straight with our engineers{domain_note}. "
                "Fill in the quick ticket details below and our GrayStrike team will reach out on WhatsApp, Email, or Phone."
            ),
            "suggest_booking": True,
            "quick_replies": ["Book Ticket Now", "How does 1-Click Shield work?"],
            "ai_powered": False,
        }

    gemini_reply = await GeminiClient.generate_support_reply(
        msg,
        current_domain=ctx_domain or None,
        security_score=payload.security_score,
    )
    if gemini_reply:
        wants_fix_help = any(k in lower for k in ("cloudflare", "shield", "waf", "dmarc", "header", "protect", "fix"))
        return {
            "reply": gemini_reply,
            "suggest_booking": wants_fix_help,
            "quick_replies": ["Contact Team at GrayStrike", "1-Click Cloud Shield", "How do scans work?"],
            "ai_powered": True,
        }

    if any(k in lower for k in ("scan", "score", "check", "verify", "ownership", "dns", "ssl", "https")):
        return {
            "reply": (
                "Enter your website address in Website Health Check to get a plain-English 0–100 score in ~30 seconds. "
                "Sample previews require zero setup, and full live checks verify domain ownership once via a DNS TXT record or `.well-known` file so no one else can scan your site."
            ),
            "suggest_booking": False,
            "quick_replies": ["Contact Team at GrayStrike", "1-Click Cloud Shield"],
        }

    if any(k in lower for k in ("cloudflare", "shield", "waf", "dmarc", "header", "protect", "fix")):
        return {
            "reply": (
                "With 1-Click Cloud Shield, GrayStrike adds missing security headers and blocks exploit probes at your cloud edge without changing your app code—or you can copy-paste exact fixes or ask our team to configure it for you."
            ),
            "suggest_booking": True,
            "quick_replies": ["Contact Team at GrayStrike", "Cyber Essentials PDF"],
        }

    if any(k in lower for k in ("price", "plan", "cost", "uk", "cyber essentials", "pdf", "report")):
        return {
            "reply": (
                "Every scan exports a clean Before & After PDF report ready for UK Cyber Essentials evidence. "
                "You can start free with Quick Checks and upgrade anytime from Plans & Upgrade, or book a ticket for custom team onboarding."
            ),
            "suggest_booking": False,
            "quick_replies": ["Contact Team at GrayStrike", "How do scans work?"],
        }

    if any(k in lower for k in ("bot", "chatbot", "agent", "mcp", "ai", "n8n", "zapier")):
        return {
            "reply": (
                "GrayStrike AI Agent & Bot Firewall stops prompt injections and secret leaks in under 1 ms using your workspace guard key, and Safe MCP audits Claude/Cursor plugins before installation."
            ),
            "suggest_booking": False,
            "quick_replies": ["Contact Team at GrayStrike", "Book a Ticket"],
        }

    return {
        "reply": (
            "Hello! I'm GrayStrike AI Support. Ask me anything about checking your website score, 1-Click Cloud Shield, Cyber Essentials PDFs, AI firewall keys—or click below to contact the GrayStrike team directly."
        ),
        "suggest_booking": False,
        "quick_replies": ["Contact Team at GrayStrike", "How do I scan my site?", "1-Click Cloud Shield"],
    }


@router.get("/health")
async def audit_health() -> Dict[str, str]:
    return {"status": "HEALTHY", "service": "GrayStrike Unified Audit Engine"}

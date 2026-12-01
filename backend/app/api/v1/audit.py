from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from typing import Dict, Any, List
from backend.app.services.unified_audit_service import UnifiedAuditService, AuditRequest
from backend.app.services.audit_telemetry_store import (
    audit_rate_limiter,
    audit_telemetry_store,
    RateLimitExceededError,
)

router = APIRouter(prefix="/audit", tags=["Autonomous Audit & Remediation"])

audit_service = UnifiedAuditService()


class AuditDecisionRequest(BaseModel):
    decision: str = Field(..., description="approve or rollback")
    reviewer: str = Field(..., min_length=2, description="Human reviewer identifier")


@router.post("/run-url-audit")
async def run_url_audit(request: AuditRequest, http_request: Request) -> Dict[str, Any]:
    """
    Submits a website URL or repository for autonomous end-to-end vulnerability scanning,
    Three-Layer Assume-Guarantee safety enforcement, and fail-safe CEGIS remediation.
    """
    try:
        if not request.target_url or not request.target_url.strip():
            raise HTTPException(status_code=400, detail="Target URL cannot be empty")

        client_key = http_request.client.host if http_request.client else "unknown_client"
        audit_rate_limiter.check_and_consume(client_key)

        result = audit_service.run_url_security_audit(request)
        if result.get("status") == "BLOCKED_SSRF_RISK":
            raise HTTPException(status_code=400, detail=result.get("error", "Blocked by SSRF security policy"))
        return result
    except RateLimitExceededError as rl_err:
        raise HTTPException(status_code=429, detail=str(rl_err))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Audit execution error: {str(e)}")


@router.get("/logs")
async def get_audit_logs(limit: int = 20) -> Dict[str, Any]:
    """Returns recent agent audit trails, Z3 verdicts, and human approval gate statuses."""
    logs: List[Dict[str, Any]] = audit_telemetry_store.get_recent_logs(limit=limit)
    return {"count": len(logs), "logs": logs}


@router.post("/{audit_id}/decision")
async def record_audit_decision(audit_id: str, payload: AuditDecisionRequest) -> Dict[str, Any]:
    """Records mandatory human approval or rollback for a generated remediation."""
    decision = payload.decision.strip().lower()
    if decision not in {"approve", "rollback"}:
        raise HTTPException(status_code=400, detail="Decision must be 'approve' or 'rollback'")
    updated = audit_telemetry_store.update_human_decision(audit_id, decision, payload.reviewer)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found")
    return updated


@router.get("/health")
async def audit_health() -> Dict[str, str]:
    return {"status": "HEALTHY", "service": "GrayStrike Unified Audit Engine"}

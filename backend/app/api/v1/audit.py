from fastapi import APIRouter, HTTPException, Depends
from typing import Dict, Any
from backend.app.services.unified_audit_service import UnifiedAuditService, AuditRequest

router = APIRouter(prefix="/audit", tags=["Autonomous Audit & Remediation"])

audit_service = UnifiedAuditService()

@router.post("/run-url-audit")
async def run_url_audit(request: AuditRequest) -> Dict[str, Any]:
    """
    Submits a website URL or repository for autonomous end-to-end vulnerability scanning,
    Three-Layer Assume-Guarantee safety enforcement, and CEGIS neuro-symbolic remediation.
    """
    try:
        if not request.target_url or not request.target_url.strip():
            raise HTTPException(status_code=400, detail="Target URL cannot be empty")
        
        result = audit_service.run_url_security_audit(request)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Audit execution error: {str(e)}")

@router.get("/health")
async def audit_health() -> Dict[str, str]:
    return {"status": "HEALTHY", "service": "GrayStrike Unified Audit Engine"}

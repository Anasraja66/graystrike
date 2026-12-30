"""
GitHub App & Webhook Integration API.
Receives Pull Request webhooks, triggers the Live Swarm Debate & Z3 SMT verification,
and posts automated PR comments and status check runs.
"""
from fastapi import APIRouter, Depends, Header, Request, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Dict, Any, Optional
import json
import os
import re

from app.services.github_remediation_bot import github_remediation_bot
from backend.app.api.v1.audit import require_authenticated_actor, require_authenticated_reviewer
from backend.app.services.audit_telemetry_store import RateLimitExceededError, audit_rate_limiter

router = APIRouter()
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")


class SimulatePRCheckRequest(BaseModel):
    pr_number: Optional[int] = Field(42, description="Pull Request number")
    repository: Optional[str] = Field("enterprise-corp/secure-core", description="GitHub Repository full name")
    commit_sha: Optional[str] = Field("e8f192b6a7c34d1e", description="Head commit SHA")
    file_name: Optional[str] = Field("src/api/auth.js", description="File path under review")
    code_snippet: str = Field(
        ...,
        description="Source code containing vulnerability to analyze and fix",
        example="const query = 'SELECT * FROM users WHERE id = ' + req.query.id;"
    )


class HumanApprovalRequest(BaseModel):
    pr_number: int
    remediation_branch: str
    decision: str = Field(..., description="approve, reject, or rollback")
    reviewer: str = Field(..., min_length=2, description="Authorized human engineer/reviewer")


class CreateRemediationPRRequest(BaseModel):
    repository: str = Field(..., description="GitHub repo owner/name")
    base_branch: str = Field("main", description="Protected base branch to target via PR")
    file_path: str = Field(..., description="Target source file path in repository")
    repaired_code: str = Field(..., description="Synthesized & Z3-checked source file content")
    pr_number: int = Field(1, description="Source PR or issue reference number")
    cwe_id: str = Field("CWE-89", description="CWE classification")
    github_token: Optional[str] = Field(None, description="Optional scoped GitHub token (never persisted)")


@router.post("/webhook")
async def github_webhook_receiver(
    request: Request,
    x_github_event: Optional[str] = Header(None, alias="X-GitHub-Event"),
    x_hub_signature_256: Optional[str] = Header(None, alias="X-Hub-Signature-256")
):
    """
    Receives live webhooks from GitHub.
    Validates HMAC-SHA256 signature and triggers automated remediation.
    """
    body_bytes = await request.body()

    # Verify signature strictly (fail-closed when webhook secret is configured or in production)
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()
    if webhook_secret or os.getenv("ENVIRONMENT", "").strip().lower() == "production":
        if not x_hub_signature_256 or not github_remediation_bot.verify_webhook_signature(body_bytes, x_hub_signature_256):
            raise HTTPException(status_code=401, detail="Invalid or missing GitHub webhook HMAC-SHA256 signature.")
    elif x_hub_signature_256 and not github_remediation_bot.verify_webhook_signature(body_bytes, x_hub_signature_256):
        raise HTTPException(status_code=401, detail="Invalid GitHub webhook HMAC-SHA256 signature.")

    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    event_type = x_github_event or "pull_request"
    result = github_remediation_bot.process_webhook_event(event_type, payload)

    return {
        "status": "ACCEPTED",
        "event": event_type,
        "result": result
    }


@router.post("/simulate-pr-check")
async def simulate_pr_security_check(request: SimulatePRCheckRequest, http_req: Request):
    """
    Simulates a Pull Request check for testing and interactive dashboard demonstration.
    Returns complete GitHub Review Comment, Z3 SMT Proof, Unified Diff, and Check Run.
    """
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"gh_sim:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    result = github_remediation_bot.simulate_pr_security_check(
        pr_number=request.pr_number or 42,
        repo=request.repository or "enterprise-corp/secure-core",
        commit_sha=request.commit_sha or "e8f192b6a7c34d1e",
        file_name=request.file_name or "src/api/auth.js",
        code_content=request.code_snippet
    )
    return result


@router.post("/approve-pr")
async def record_pr_human_decision(
    request: HumanApprovalRequest,
    http_req: Request,
    actor: Dict[str, str] = Depends(require_authenticated_reviewer),
):
    """
    Records mandatory human approval, rejection, or rollback for an automated remediation branch.
    """
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"gh_approve:{actor['org_id']}:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    if request.decision.strip().lower() not in {"approve", "reject", "rollback"}:
        raise HTTPException(status_code=400, detail="Decision must be 'approve', 'reject', or 'rollback'")
    guard = github_remediation_bot.enforce_branch_safety(request.remediation_branch)
    if guard["is_protected"]:
        raise HTTPException(status_code=400, detail=guard["reason"])
    return github_remediation_bot.record_human_decision(
        pr_number=request.pr_number,
        branch=request.remediation_branch,
        decision=request.decision,
        reviewer=actor["email"],
    )


@router.post("/create-remediation-pr")
async def create_isolated_remediation_pr(
    request: CreateRemediationPRRequest,
    http_req: Request,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
):
    """Creates an isolated auto-fix branch and opens a Pull Request via GitHub REST API."""
    client_ip = http_req.client.host if http_req.client else "unknown"
    try:
        audit_rate_limiter.check_and_consume(f"gh_pr:{actor['org_id']}:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    clean_repo = request.repository.strip()
    if not _REPO_SLUG_RE.match(clean_repo):
        raise HTTPException(status_code=400, detail="Invalid repository format. Expected owner/repo.")
    return github_remediation_bot.push_isolated_remediation_pr(
        repo=clean_repo,
        base_branch=request.base_branch,
        file_path=request.file_path,
        repaired_code=request.repaired_code,
        pr_number=request.pr_number,
        cwe_id=request.cwe_id,
        github_token=request.github_token,
    )


@router.get("/status")
async def get_github_integration_status():
    """Returns configuration status of the GitHub CI/CD Remediation Bot."""
    return {
        "status": "OPERATIONAL",
        "bot_name": github_remediation_bot.bot_name,
        "supported_events": ["pull_request.opened", "pull_request.synchronize", "push"],
        "governance_engine": "Z3 SMT + Governed Robust Swarm Consensus (GRC v2.6)",
        "compliance_targets": ["NIS 2 Directive Art. 21", "EU AI Act Art. 14", "ISO 42001"]
    }

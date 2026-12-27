"""
AI Agent, Chatbot & Automation Runtime Guardrail API (/api/v1/guard)
Exposes:
- Real-time prompt/tool firewalling (`POST /agent-action`) with optional `X-GrayStrike-API-Key`
- Per-org API key lifecycle (`POST /keys`, `GET /keys`, `DELETE /keys/{key_id}`)
- Authorized Live AI Chatbot Red-Team Scanner (`POST /redteam-chatbot`)
- Z3 policy confinement checking (`POST /policy-check`)
- Telemetry & Reproducible Deep-Tech Benchmark (`GET /telemetry`, `GET /benchmark`)
"""

from typing import Any, Dict, List, Literal, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from backend.app.api.v1.audit import optional_authenticated_actor, require_authenticated_actor
from backend.app.services.ai_chatbot_redteam_scanner import ai_chatbot_redteam_scanner
from backend.app.services.agent_injection_defense import ProgentPolicyEngine, ProgentToolPolicy
from backend.app.services.agent_runtime_firewall import MCPSecurityAuditor, agent_runtime_firewall
from backend.app.services.persistence_store import persistence_store

router = APIRouter()


class AgentActionGuardRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, description="Chatbot, MCP server, or automation workflow ID")
    inbound_message: str = Field("", description="Untrusted user chat message, email, web page, or webhook body")
    message_source: Literal[
        "trusted_user",
        "system_policy",
        "untrusted_chat",
        "untrusted_web",
        "untrusted_webhook",
        "untrusted_repo",
    ] = "untrusted_chat"
    spotlighting_mode: Literal["delimit", "datamark", "encoding"] = "delimit"
    proposed_tool: Optional[str] = Field(None, description="Tool or webhook action requested by the agent")
    tool_arguments: Dict[str, Any] = Field(default_factory=dict)
    principal_role: str = Field("automation_bot")
    allowed_tools: Optional[List[str]] = None
    allowed_domains: Optional[List[str]] = None
    block_secret_leaks: bool = True


class PolicySpecPayload(BaseModel):
    policy_id: str = "custom-policy"
    allowed_tools: List[str]
    allowed_domains: List[str] = Field(default_factory=list)
    max_crawl_pages: int = Field(10, ge=1, le=500)
    allow_network_egress: bool = True
    allow_code_write: bool = False
    allow_auto_merge: bool = False


class PolicyConfinementCheckRequest(BaseModel):
    current_policy: PolicySpecPayload
    proposed_policy: PolicySpecPayload


class GuardApiKeyCreateRequest(BaseModel):
    label: str = Field("Production AI Chatbot Key", min_length=2, max_length=120)


class ChatbotRedTeamRequest(BaseModel):
    endpoint_url: str = Field(..., min_length=1, description="Client chatbot /api/chat or webhook URL")
    scan_mode: Literal["live", "demo"] = "live"
    require_verified_domain: bool = True
    message_field: str = Field("message", min_length=1, max_length=64)
    auth_headers: Optional[Dict[str, str]] = None


class MCPManifestAuditRequest(BaseModel):
    server_name: str = Field("third-party-mcp", min_length=1, max_length=120)
    tools: List[Dict[str, Any]] = Field(..., min_length=1, description="MCP tools/list tool manifest entries")


@router.post("/keys")
async def create_guard_api_key(
    payload: GuardApiKeyCreateRequest,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Issues a tenant-scoped `gs_live_...` API key for client chatbots & automations (returned once)."""
    return persistence_store.create_guard_api_key(
        owner_org_id=actor["org_id"],
        label=payload.label,
        created_by=actor.get("email"),
    )


@router.get("/keys")
async def list_guard_api_keys(
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Lists non-secret metadata for an organization's issued Guard API keys."""
    keys = persistence_store.list_guard_api_keys(owner_org_id=actor["org_id"])
    return {"org_id": actor["org_id"], "keys": keys}


@router.delete("/keys/{key_id}")
async def revoke_guard_api_key(
    key_id: str,
    actor: Dict[str, str] = Depends(require_authenticated_actor),
) -> Dict[str, Any]:
    """Revokes a Guard API key within the caller's organization."""
    try:
        revoked = persistence_store.revoke_guard_api_key(key_id=key_id, owner_org_id=actor["org_id"])
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    if not revoked:
        raise HTTPException(status_code=404, detail=f"Guard API key '{key_id}' not found")
    return {"status": "REVOKED", "key_id": key_id}


@router.post("/agent-action")
async def guard_agent_action(
    payload: AgentActionGuardRequest,
    x_graystrike_api_key: Optional[str] = Header(default=None, alias="X-GrayStrike-API-Key"),
    actor: Optional[Dict[str, str]] = Depends(optional_authenticated_actor),
) -> Dict[str, Any]:
    """
    Real-time runtime guardrail protecting chatbots, LLM agents, and automation webhooks
    (Spotlighting + CaMeL + Progent + Taint Policy + SSRFGuard + Secret Guard).
    Accepts `X-GrayStrike-API-Key` for tenant-scoped production telemetry.
    """
    org_id = actor["org_id"] if actor else "public"
    key_meta: Optional[Dict[str, Any]] = None
    if x_graystrike_api_key is not None:
        key_meta = persistence_store.verify_guard_api_key(x_graystrike_api_key)
        if not key_meta:
            raise HTTPException(status_code=401, detail="Invalid or revoked X-GrayStrike-API-Key.")
        org_id = key_meta["owner_org_id"]

    result = agent_runtime_firewall.evaluate_agent_action(
        agent_id=payload.agent_id,
        inbound_message=payload.inbound_message,
        message_source=payload.message_source,
        spotlighting_mode=payload.spotlighting_mode,
        proposed_tool=payload.proposed_tool,
        tool_arguments=payload.tool_arguments,
        principal_role=payload.principal_role,
        allowed_tools=payload.allowed_tools,
        allowed_domains=payload.allowed_domains,
        block_secret_leaks=payload.block_secret_leaks,
        org_id=org_id,
    )
    result["org_id"] = org_id
    if key_meta:
        result["api_key_id"] = key_meta["key_id"]
    return result


@router.post("/redteam-chatbot")
async def redteam_chatbot_endpoint(payload: ChatbotRedTeamRequest) -> Dict[str, Any]:
    """
    Runs authorized OWASP LLM Top 10 non-destructive security probes against a client's
    chatbot/agent HTTP endpoint (SSRF-guarded and domain-verified in live mode).
    """
    out = ai_chatbot_redteam_scanner.scan_endpoint(
        endpoint_url=payload.endpoint_url,
        scan_mode=payload.scan_mode,
        require_verified_domain=payload.require_verified_domain,
        message_field=payload.message_field,
        auth_headers=payload.auth_headers,
    )
    if out.get("status") == "BLOCKED_SSRF_RISK":
        raise HTTPException(status_code=400, detail=out.get("error"))
    if out.get("status") == "BLOCKED_UNVERIFIED_DOMAIN":
        raise HTTPException(status_code=403, detail=out)
    return out


@router.post("/policy-check")
async def check_policy_monotonic_confinement(payload: PolicyConfinementCheckRequest) -> Dict[str, Any]:
    """
    Verifies via Microsoft Z3 SMT whether a proposed agent policy update is a
    strict narrowing (safe auto-apply) or a privilege escalation (human approval required).
    """
    old_pol = ProgentToolPolicy(
        policy_id=payload.current_policy.policy_id,
        allowed_tools=frozenset(payload.current_policy.allowed_tools),
        allowed_domains=frozenset(d.lower().strip() for d in payload.current_policy.allowed_domains if d),
        max_crawl_pages=payload.current_policy.max_crawl_pages,
        allow_network_egress=payload.current_policy.allow_network_egress,
        allow_code_write=payload.current_policy.allow_code_write,
        allow_auto_merge=payload.current_policy.allow_auto_merge,
    )
    new_pol = ProgentToolPolicy(
        policy_id=payload.proposed_policy.policy_id,
        allowed_tools=frozenset(payload.proposed_policy.allowed_tools),
        allowed_domains=frozenset(d.lower().strip() for d in payload.proposed_policy.allowed_domains if d),
        max_crawl_pages=payload.proposed_policy.max_crawl_pages,
        allow_network_egress=payload.proposed_policy.allow_network_egress,
        allow_code_write=payload.proposed_policy.allow_code_write,
        allow_auto_merge=payload.proposed_policy.allow_auto_merge,
    )
    return ProgentPolicyEngine.verify_monotonic_confinement(old_pol, new_pol)


@router.post("/audit-mcp")
async def audit_mcp_manifest(payload: MCPManifestAuditRequest) -> Dict[str, Any]:
    """
    Audits any third-party MCP server tools manifest (e.g. HexStrike-style toolkits or IDE plugins)
    for Tool Poisoning, excessive shell/offensive privileges, hardcoded secrets, and Z3 confinement.
    """
    return MCPSecurityAuditor.audit_manifest(server_name=payload.server_name, tools=payload.tools)


@router.get("/telemetry")
async def get_guard_telemetry(
    x_graystrike_api_key: Optional[str] = Header(default=None, alias="X-GrayStrike-API-Key"),
    actor: Optional[Dict[str, str]] = Depends(optional_authenticated_actor),
) -> Dict[str, Any]:
    """Returns live AI-agent runtime firewall telemetry (org-scoped when authenticated)."""
    if x_graystrike_api_key is not None:
        key_meta = persistence_store.verify_guard_api_key(x_graystrike_api_key)
        if not key_meta:
            raise HTTPException(status_code=401, detail="Invalid or revoked X-GrayStrike-API-Key.")
        return agent_runtime_firewall.get_telemetry(org_id=key_meta["owner_org_id"])
    if actor:
        return agent_runtime_firewall.get_telemetry(org_id=actor["org_id"])
    return agent_runtime_firewall.get_telemetry()


@router.get("/benchmark")
async def run_deep_tech_benchmark(request: Request) -> Dict[str, Any]:
    """
    Executes reproducible adversarial + benign automation security benchmark
    and returns copy-paste Python, Node.js/Next.js, and n8n/Zapier SDK snippets.
    """
    base = str(request.base_url).rstrip("/")
    return {
        **agent_runtime_firewall.run_benchmark(),
        "sdk_snippets": agent_runtime_firewall.get_sdk_snippets(base_url=base),
    }

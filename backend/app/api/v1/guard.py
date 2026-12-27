"""
AI Agent, Chatbot & Automation Runtime Guardrail API (/api/v1/guard)
Exposes real-time prompt/tool firewalling, Z3 policy confinement checking,
telemetry, drop-in SDK snippets, and reproducible adversarial benchmarking.
"""

from typing import Any, Dict, List, Literal, Optional
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from backend.app.services.agent_injection_defense import ProgentPolicyEngine, ProgentToolPolicy
from backend.app.services.agent_runtime_firewall import agent_runtime_firewall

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


@router.post("/agent-action")
async def guard_agent_action(payload: AgentActionGuardRequest) -> Dict[str, Any]:
    """
    Real-time runtime guardrail protecting chatbots, LLM agents, and automation webhooks
    (Spotlighting + CaMeL + Progent + Taint Policy + SSRFGuard + Secret Guard).
    """
    return agent_runtime_firewall.evaluate_agent_action(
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
    )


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


@router.get("/telemetry")
async def get_guard_telemetry() -> Dict[str, Any]:
    """Returns live AI-agent runtime firewall telemetry and attack breakdown."""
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

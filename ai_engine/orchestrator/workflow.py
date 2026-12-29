"""
LangGraph Multi-Agent Orchestrator
Coordinates:
Authorization Gate -> Reconnaissance -> Agent Selection -> Execution -> Finding Validation
"""
import asyncio
from typing import Dict, Any
from langgraph.graph import StateGraph, END

from ai_engine.orchestrator.state import ScanState
from ai_engine.agents.crawler_agent import CrawlerAgent
from ai_engine.agents.base_agent import AgentRegistry
from backend.app.services.context_aware_orchestrator import ContextAwareOrchestrator
from backend.app.services.autonomous_stage3_engine import AutonomousStage3Engine
from backend.app.services.scope_service import ScopeEnforcer
from backend.app.services.tech_stack_detector import TechStackDetector


# Node 1: Authorization Gate
async def authorization_gate(state: ScanState) -> Dict[str, Any]:
    """Verify domain ownership and scope rules before initiating any network packets."""
    if not state.get("is_domain_verified"):
        return {
            "status": "failed",
            "current_stage": "authorization_failed",
            "error_message": "Domain ownership must be verified via DNS TXT record before scanning."
        }

    enforcer = ScopeEnforcer(
        allowed_hosts=state.get("allowed_hosts", []),
        denied_paths=state.get("denied_paths", [])
    )
    is_valid, reason = enforcer.validate_url(state["target_url"])
    if not is_valid:
        return {
            "status": "failed",
            "current_stage": "scope_failed",
            "error_message": f"Scope violation on target URL: {reason}"
        }

    return {
        "is_scope_valid": True,
        "status": "authorized",
        "current_stage": "reconnaissance"
    }


# Node 2: Reconnaissance
async def reconnaissance(state: ScanState) -> Dict[str, Any]:
    """Run crawler agent to discover assets, forms, and headers."""
    if state.get("status") == "failed":
        return state

    enforcer = ScopeEnforcer(
        allowed_hosts=state.get("allowed_hosts", []),
        denied_paths=state.get("denied_paths", [])
    )
    crawler = CrawlerAgent(max_pages=20, max_depth=3)
    crawl_data = await crawler.crawl(state["target_url"], scope_enforcer=enforcer)

    return {
        "crawl_result": crawl_data.model_dump(),
        "current_stage": "agent_selection"
    }


# Node 3: Context-Aware Agent Selection (Stage 2 AI Orchestration)
async def agent_selection(state: ScanState) -> Dict[str, Any]:
    """Inspect site stack & crawl telemetry before selecting relevant security agents."""
    if state.get("status") == "failed":
        return state

    # Import all micro-agents to register them
    import ai_engine.agents.core_agents  # noqa: F401
    import ai_engine.agents.extended_agents  # noqa: F401
    import ai_engine.agents.framework_agents  # noqa: F401
    import ai_engine.agents.easm_agents  # noqa: F401
    import ai_engine.agents.redteam_agents  # noqa: F401
    import ai_engine.agents.ai_app_agents  # noqa: F401

    passive_agents = AgentRegistry.list_passive()
    passive_ids = [a.id for a in passive_agents]
    crawl_data = state.get("crawl_result") or {}
    tech_stack = TechStackDetector.detect(
        resp_headers=crawl_data.get("headers") or {},
        raw_set_cookies=crawl_data.get("cookies") or [],
        html_body=str(crawl_data.get("html_snippet") or ""),
    )

    plan = ContextAwareOrchestrator.build_plan(
        target_url=state["target_url"],
        crawl_result=crawl_data,
        tech_stack=tech_stack,
        discovered_endpoints=crawl_data.get("endpoints") or [],
        available_agent_ids=passive_ids,
        extra_context={"deep_scan": bool(crawl_data.get("endpoints"))},
    )

    return {
        "selected_agents": plan["selected_agents"] or passive_ids,
        "orchestration_plan": plan,
        "current_stage": "agent_execution",
    }


# Node 4: Run Security Agents Concurrently
async def run_security_agents(state: ScanState) -> Dict[str, Any]:
    """Execute the context-selected passive security agents concurrently."""
    if state.get("status") == "failed":
        return state

    crawl_data = state.get("crawl_result") or {}
    target_url = state["target_url"]
    selected_ids = state.get("selected_agents") or []

    all_findings = []
    agent_results = {}
    semaphore = asyncio.Semaphore(8)

    async def _run_one(agent_id: str) -> tuple[str, Dict[str, Any], list]:
        agent = AgentRegistry.get(agent_id)
        if not agent:
            return agent_id, {"success": False, "error": "Agent not registered"}, []
        async with semaphore:
            try:
                res = await agent.assess(target_url, crawl_data)
                return (
                    agent_id,
                    {
                        "success": res.success,
                        "findings_count": len(res.findings),
                        "observations": res.observations,
                    },
                    [f.model_dump() for f in res.findings],
                )
            except Exception as exc:
                return agent_id, {"success": False, "error": str(exc)}, []

    executions = await asyncio.gather(*[_run_one(aid) for aid in selected_ids])
    for agent_id, meta, findings in executions:
        agent_results[agent_id] = meta
        all_findings.extend(findings)

    # Phase: Playwright Browser Evidence Verification
    verified_findings = []
    try:
        from ai_engine.verification.browser_verifier import BrowserVerifier
        verifier = BrowserVerifier()
        for idx, f in enumerate(all_findings):
            # Capture browser proof for top candidates matching web assets
            asset = f.get("affected_asset", "")
            if idx < 5 and asset.startswith(("http://", "https://")):
                try:
                    evidence = await verifier.verify_finding(f)
                    if evidence.screenshot_path:
                        f["screenshot_url"] = evidence.screenshot_path
                    if evidence.verification_status:
                        f["verification_status"] = evidence.verification_status
                    if evidence.reproduction_curl and not f.get("reproduction_curl"):
                        f["reproduction_curl"] = evidence.reproduction_curl
                    if evidence.expected_behavior and not f.get("expected_secure_behavior"):
                        f["expected_secure_behavior"] = evidence.expected_behavior
                    if evidence.observed_behavior and not f.get("observed_insecure_behavior"):
                        f["observed_insecure_behavior"] = evidence.observed_behavior
                    if evidence.response_status_code and not f.get("response_status_code"):
                        f["response_status_code"] = evidence.response_status_code
                    if evidence.verification_timestamp and not f.get("observation_timestamp"):
                        f["observation_timestamp"] = evidence.verification_timestamp
                    if evidence.sensitive_indicators:
                        existing_sens = f.get("sensitive_data_detected") or []
                        f["sensitive_data_detected"] = list(set(existing_sens + evidence.sensitive_indicators))
                except Exception:
                    pass
            verified_findings.append(f)
    except Exception:
        verified_findings = all_findings

    return {
        "candidate_findings": all_findings,
        "verified_findings": verified_findings,
        "agent_results": agent_results,
        "current_stage": "classification"
    }


# Node 5: Risk Classification & Stage 3 Autonomous Validation
async def risk_classification(state: ScanState) -> Dict[str, Any]:
    """Validate candidate findings with Stage 3 proof rules and complete scan."""
    if state.get("status") == "failed":
        return state

    candidates = state.get("verified_findings") or state.get("candidate_findings") or []
    stage3_val = AutonomousStage3Engine.validate_findings(
        candidates,
        http_telemetry=state.get("crawl_result") or {},
        scan_mode="LANGGRAPH_EASM_ORCHESTRATION",
    )

    return {
        "verified_findings": stage3_val["validated_findings"],
        "autonomous_validation": {
            "stage": stage3_val["stage"],
            "total_evaluated": stage3_val["total_evaluated"],
            "confirmed_count": stage3_val["confirmed_count"],
            "probable_count": stage3_val["probable_count"],
            "low_confidence_count": stage3_val["low_confidence_count"],
            "average_confidence": stage3_val["average_confidence"],
            "plain_summary": stage3_val["plain_summary"],
        },
        "status": "completed",
        "current_stage": "completed",
    }


def should_continue(state: ScanState) -> str:
    """Conditional routing: Stop if authorization or scope failed."""
    if state.get("status") == "failed":
        return END
    return "reconnaissance"


def build_scan_graph():
    """Build and compile the LangGraph workflow."""
    workflow = StateGraph(ScanState)

    workflow.add_node("authorization_gate", authorization_gate)
    workflow.add_node("reconnaissance", reconnaissance)
    workflow.add_node("agent_selection", agent_selection)
    workflow.add_node("run_security_agents", run_security_agents)
    workflow.add_node("risk_classification", risk_classification)

    workflow.set_entry_point("authorization_gate")

    workflow.add_conditional_edges(
        "authorization_gate",
        should_continue,
        {
            "reconnaissance": "reconnaissance",
            END: END
        }
    )

    workflow.add_edge("reconnaissance", "agent_selection")
    workflow.add_edge("agent_selection", "run_security_agents")
    workflow.add_edge("run_security_agents", "risk_classification")
    workflow.add_edge("risk_classification", END)

    return workflow.compile()

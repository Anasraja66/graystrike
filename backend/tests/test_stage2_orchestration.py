import asyncio

from ai_engine.orchestrator.workflow import agent_selection
from backend.app.services.context_aware_orchestrator import ContextAwareOrchestrator
from backend.app.services.unified_audit_service import AuditRequest, UnifiedAuditService


def test_orchestrator_selects_cms_and_skips_ai_graphql_for_brochure_wordpress():
    plan = ContextAwareOrchestrator.build_plan(
        target_url="https://example-shop.co.uk",
        crawl_result={
            "html_snippet": "<html><body><link href='/wp-content/themes/store/style.css'></body></html>",
            "endpoints": ["https://example-shop.co.uk/about", "https://example-shop.co.uk/contact"],
            "headers": {"Server": "nginx"},
            "cookies": [],
            "forms": [],
        },
        tech_stack={
            "primary_stack": "wordpress",
            "display_name": "WordPress Site",
            "web_server": "nginx",
            "edge_proxy": "none",
        },
    )

    assert plan["orchestrator_stage"] == "STAGE_2_CONTEXT_AWARE_AI"
    assert "security_headers" in plan["selected_agents"]
    assert "ssti_indicator" in plan["selected_agents"]
    assert "framework_debug_exposure" in plan["selected_agents"]
    assert "graphql_security" in plan["skipped_agents"]
    assert "llm_prompt_injection_guard" in plan["skipped_agents"]
    assert "webhook_signature_integrity" in plan["skipped_agents"]


def test_orchestrator_selects_ai_graphql_node_for_saas_chatbot_app():
    plan = ContextAwareOrchestrator.build_plan(
        target_url="https://saas-ai.co.uk",
        crawl_result={
            "html_snippet": (
                "<html><body><script src='/_next/static/chunks/app.js'></script>"
                "<div id='ai-chatbot'>Ask Assistant</div></body></html>"
            ),
            "endpoints": [
                "https://saas-ai.co.uk/login",
                "https://saas-ai.co.uk/api/v1/chat",
                "https://saas-ai.co.uk/graphql",
                "https://saas-ai.co.uk/api/stripe/webhook",
            ],
            "headers": {"Server": "cloudflare", "X-Powered-By": "Next.js"},
            "cookies": ["session=abc; HttpOnly"],
            "forms": [{"action": "/login"}],
        },
        tech_stack={
            "primary_stack": "nextjs",
            "display_name": "Next.js Web App",
            "web_server": "cloudflare",
            "edge_proxy": "cloudflare",
        },
    )

    assert "llm_prompt_injection_guard" in plan["selected_agents"]
    assert "graphql_security" in plan["selected_agents"]
    assert "webhook_signature_integrity" in plan["selected_agents"]
    assert "client_bundle_secret_leak" in plan["selected_agents"]
    assert "api_authorization" in plan["selected_agents"]
    assert "AI / Chatbot Signals" in plan["detected_badges"]
    assert "GraphQL" in plan["detected_badges"]


def test_langgraph_agent_selection_node_uses_context_aware_plan():
    state = {
        "scan_id": "scan-stage2-test",
        "target_url": "https://cms.example.co.uk",
        "is_domain_verified": True,
        "allowed_hosts": ["cms.example.co.uk"],
        "denied_paths": [],
        "is_scope_valid": True,
        "status": "authorized",
        "current_stage": "agent_selection",
        "crawl_result": {
            "html_snippet": "<html><head></head><body><script src='/wp-content/app.js'></script></body></html>",
            "headers": {"Server": "Apache"},
            "cookies": [],
            "endpoints": ["https://cms.example.co.uk/"],
            "forms": [],
        },
        "orchestration_plan": None,
        "selected_agents": [],
        "agent_results": {},
        "candidate_findings": [],
        "verified_findings": [],
        "risk_metrics": None,
        "error_message": None,
    }

    result = asyncio.run(agent_selection(state))
    assert "orchestration_plan" in result
    assert result["orchestration_plan"]["primary_stack"] == "wordpress"
    assert "framework_debug_exposure" in result["selected_agents"]
    assert "llm_prompt_injection_guard" not in result["selected_agents"]


def test_unified_audit_service_emits_orchestration_plan():
    svc = UnifiedAuditService()
    res = svc.run_url_security_audit(
        AuditRequest(
            target_url="https://demo-business.co.uk",
            scan_mode="demo",
            ai_prompt="Audit our customer AI chatbot widget",
        )
    )

    assert res["status"] in {"AUDIT_COMPLETE_REMEDIATED", "AUDIT_COMPLETE_WITH_UNVERIFIED_ITEMS"}
    plan = res.get("orchestration_plan")
    assert isinstance(plan, dict)
    assert plan["orchestrator_stage"] == "STAGE_2_CONTEXT_AWARE_AI"
    assert "llm_prompt_injection_guard" in plan["selected_agents"]
    assert plan["selected_agent_count"] > 0
    assert res["http_telemetry"]["orchestration_plan"]["selected_agent_count"] == plan["selected_agent_count"]


def test_unified_audit_executes_selected_micro_agents_on_live_full_scan():
    from unittest.mock import MagicMock, patch
    import httpx

    svc = UnifiedAuditService()
    fake_dns = [(2, 1, 6, "", ("93.184.216.34", 443))]
    resp = MagicMock(spec=httpx.Response)
    resp.is_redirect = False
    resp.status_code = 200
    resp.headers = httpx.Headers([
        ("strict-transport-security", "max-age=31536000"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", "default-src 'self'"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=()"),
        ("x-powered-by", "Next.js"),
    ])
    resp.text = "<html><body><script src='/_next/static/app.js'></script><a href='/api/chat'>AI Bot</a></body></html>"

    empty_resp = MagicMock(spec=httpx.Response)
    empty_resp.is_redirect = False
    empty_resp.status_code = 404
    empty_resp.headers = httpx.Headers([])
    empty_resp.text = ""

    with patch("backend.app.services.ssrf_guard.socket.getaddrinfo", return_value=fake_dns):
        with patch.object(
            svc.url_scanner,
            "_check_tls_certificate",
            return_value=({"tls_version": "TLSv1.3", "ssl_expires_in_days": 90, "ssl_valid": True}, None),
        ):
            with patch("backend.app.services.real_url_scanner.dns.resolver.Resolver.resolve", side_effect=Exception("NX")):
                with patch("backend.app.services.real_url_scanner.httpx.Client") as mock_client_cls:
                    mock_client = mock_client_cls.return_value.__enter__.return_value
                    mock_client.get.side_effect = [resp] + [empty_resp] * 25
                    res = svc.run_url_security_audit(
                        AuditRequest(
                            target_url="https://nextjs-app.example.co.uk",
                            scan_mode="live",
                            require_verified_domain=False,
                        )
                    )

    assert res["scan_mode"] == "LIVE_HTTP_EASM_INSPECTION"
    assert res["http_telemetry"]["micro_agents_executed"] > 0
    assert res["orchestration_plan"]["micro_agents_executed"] > 0


def test_gemini_client_handles_support_chat_with_fallback(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from unittest.mock import AsyncMock, patch
    from backend.app.api.v1 import audit as audit_api

    test_app = FastAPI()
    test_app.include_router(audit_api.router, prefix="/api/v1")
    client = TestClient(test_app)

    with patch("backend.app.services.gemini_client.GeminiClient.generate_support_reply", new=AsyncMock(return_value="Gemini live answer for your site.")):
        resp = client.post(
            "/api/v1/audit/support-chat",
            json={"message": "What does HTTPS Shield protect against?", "current_domain": "elixlumi.com", "security_score": 88},
        )
    assert resp.status_code == 200
    assert resp.json()["reply"] == "Gemini live answer for your site."
    assert resp.json()["ai_powered"] is True

    with patch("backend.app.services.gemini_client.GeminiClient.generate_support_reply", new=AsyncMock(return_value=None)):
        fallback = client.post(
            "/api/v1/audit/support-chat",
            json={"message": "How do I scan my website?"},
        )
    assert fallback.status_code == 200
    assert "Website Health Check" in fallback.json()["reply"]

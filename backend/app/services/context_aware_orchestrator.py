"""
Stage 2: Context-Aware AI Security Orchestrator.

Analyzes target website telemetry (detected stack, HTTP headers, crawl signals,
routes, forms, JS bundles, GraphQL/webhook/AI indicators) before selecting which
security micro-agents and test groups to run vs. skip cleanly.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from backend.app.services.gemini_client import GeminiClient


@dataclass(frozen=True)
class OrchestrationGroup:
    key: str
    title: str
    agent_ids: Tuple[str, ...]
    required_signals: Tuple[str, ...]  # empty => always selected baseline
    selected_reason: str
    skipped_reason: str


_GROUPS: Tuple[OrchestrationGroup, ...] = (
    OrchestrationGroup(
        key="core_transport_shield",
        title="HTTPS, Headers & Email Shield",
        agent_ids=(
            "security_headers",
            "cookie_security",
            "tls_configuration",
            "cors_configuration",
            "sensitive_info_disclosure",
            "security_config_weakness",
            "email_spoofing_dmarc",
            "waf_origin_leak",
            "cert_transparency_recon",
            "sri_integrity",
            "git_backup_exposure",
            "cisa_kev_threat_feed",
        ),
        required_signals=(),
        selected_reason="Core protection checks (HTTPS lock, browser headers, cookies, email spoofing & exposed backups) run on every website.",
        skipped_reason="",
    ),
    OrchestrationGroup(
        key="auth_and_forms",
        title="Login, Forms & Account Safety",
        agent_ids=(
            "csrf_protection",
            "jwt_security",
            "rate_limit_configuration",
            "idor_indicator",
            "privilege_escalation",
            "session_replay_privacy",
            "business_logic_risk",
            "client_side_auth_tampering",
        ),
        required_signals=("has_auth_or_forms",),
        selected_reason="Detected login/account routes, session cookies, or HTML forms—testing brute-force limits, CSRF, and account isolation.",
        skipped_reason="Skipped deep login & form abuse tests because no login portal or interactive forms were detected.",
    ),
    OrchestrationGroup(
        key="api_and_backend",
        title="API & Backend Data Protection",
        agent_ids=(
            "api_authorization",
            "shadow_api_discovery",
            "sql_injection_indicator",
            "command_injection_indicator",
            "ssrf_indicator",
            "path_traversal_indicator",
            "concurrency_race_risk",
        ),
        required_signals=("has_api_or_backend",),
        selected_reason="Detected backend API routes or dynamic query parameters—testing access control, shadow APIs, and injection paths.",
        skipped_reason="Skipped heavy backend API injection probes because only static public pages were observed.",
    ),
    OrchestrationGroup(
        key="node_spa_secrets",
        title="JavaScript Bundles & Client Secrets",
        agent_ids=(
            "xss_indicator",
            "prototype_pollution",
            "nosql_injection_indicator",
            "client_bundle_secret_leak",
            "third_party_tag_auditor",
            "supabase_rls_auditor",
        ),
        required_signals=("has_modern_js_or_node",),
        selected_reason="Detected JavaScript bundles or Node/Next.js frontend stack—scanning bundles for leaked keys, XSS, and BaaS exposure.",
        skipped_reason="Skipped Node/SPA bundle checks because no modern JS app framework or bundle scripts were detected.",
    ),
    OrchestrationGroup(
        key="cms_and_server_templates",
        title="CMS, Server Templates & File Safety",
        agent_ids=(
            "ssti_indicator",
            "framework_debug_exposure",
            "xss_indicator",
            "sql_injection_indicator",
            "file_upload_security",
            "path_traversal_indicator",
        ),
        required_signals=("has_cms_or_ssr",),
        selected_reason="Detected server-side framework or CMS signals (WordPress/PHP/Laravel/Django/Python)—testing debug pages, uploads, and templates.",
        skipped_reason="Skipped CMS & server-template probes because the site is not running a traditional PHP/Python/CMS runtime.",
    ),
    OrchestrationGroup(
        key="graphql_audit",
        title="GraphQL Introspection Guard",
        agent_ids=("graphql_security",),
        required_signals=("has_graphql",),
        selected_reason="Detected GraphQL endpoint indicators—verifying schema introspection and query depth controls.",
        skipped_reason="Skipped GraphQL introspection check because no GraphQL endpoint was detected.",
    ),
    OrchestrationGroup(
        key="payments_and_webhooks",
        title="Checkout, Webhooks & Cloud Uploads",
        agent_ids=(
            "webhook_security",
            "webhook_signature_integrity",
            "cloud_storage_bucket_exposure",
            "file_upload_security",
        ),
        required_signals=("has_payments_or_webhooks",),
        selected_reason="Detected checkout, webhook, or cloud storage references—checking signature verification and public bucket controls.",
        skipped_reason="Skipped payment webhook & bucket signature probes because no checkout or webhook signals appeared.",
    ),
    OrchestrationGroup(
        key="ai_and_chatbot_guard",
        title="AI Chatbot & Prompt-Injection Guard",
        agent_ids=("llm_prompt_injection_guard",),
        required_signals=("has_ai_or_chatbot",),
        selected_reason="Detected AI assistant, chatbot, or LLM API endpoints—testing prompt-injection and system-prompt leak resistance.",
        skipped_reason="Skipped AI chatbot prompt-injection tests because no AI widget or LLM endpoint was detected on the site.",
    ),
    OrchestrationGroup(
        key="devops_and_dependencies",
        title="DevOps Surfaces & Package Risk",
        agent_ids=(
            "exposed_dev_tools",
            "container_cloud_surface",
            "dependency_exposure",
        ),
        required_signals=("has_devops_or_deep_scan",),
        selected_reason="Full inspection or package manifests active—checking exposed admin/metrics endpoints and outdated library risk.",
        skipped_reason="Skipped DevOps metrics & package checks during quick public preview (enabled automatically on verified full scans).",
    ),
)


class ContextAwareOrchestrator:
    """Inspects site profile & crawl telemetry to select targeted security checks cleanly."""

    @staticmethod
    def extract_site_signals(
        *,
        target_url: str = "",
        crawl_result: Optional[Dict[str, Any]] = None,
        tech_stack: Optional[Dict[str, Any]] = None,
        http_telemetry: Optional[Dict[str, Any]] = None,
        discovered_endpoints: Optional[Iterable[str]] = None,
        extra_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        crawl = crawl_result or {}
        telemetry = http_telemetry or {}
        stack = tech_stack or telemetry.get("tech_stack") or {}
        deep_inv = telemetry.get("deep_inventory") or {}
        extra = extra_context or {}

        primary_stack = str(stack.get("primary_stack") or "generic").lower()
        web_server = str(stack.get("web_server") or "unknown").lower()
        edge_proxy = str(stack.get("edge_proxy") or "none").lower()
        display_name = str(stack.get("display_name") or "Custom Web App")

        endpoints: List[str] = [str(e) for e in (discovered_endpoints or crawl.get("endpoints") or []) if e]
        forms = crawl.get("forms") or []
        html_snippet = str(crawl.get("html_snippet") or "")[:32_768]
        headers = {str(k).lower(): str(v) for k, v in (crawl.get("headers") or {}).items()}
        cookies = crawl.get("cookies") or []
        if not isinstance(cookies, list):
            cookies = []

        blob = " ".join(
            [
                target_url.lower(),
                primary_stack,
                web_server,
                " ".join(endpoints).lower(),
                html_snippet.lower(),
                " ".join(f"{k}:{v}" for k, v in headers.items()).lower(),
                " ".join(str(c) for c in cookies).lower(),
                str(extra.get("ai_prompt") or "").lower(),
            ]
        )

        forms_count = int(deep_inv.get("forms_checked") or len(forms) or 0)
        js_bundles_count = int(deep_inv.get("js_bundles_scanned") or len(crawl.get("js_files") or []) or 0)
        api_routes_count = int(deep_inv.get("api_routes_mapped") or 0)

        auth_keywords = ("/login", "/signin", "/signup", "/register", "/auth", "/account", "/admin", "/dashboard", "password", "session", "token")
        api_keywords = ("/api", "/v1/", "/v2/", "/rest", "/rpc", "swagger", "openapi", ".json", "fetch(")
        ai_keywords = ("chatbot", "/chat", "/assistant", "/copilot", "openai", "anthropic", "gemini", "/llm", "prompt", "rag", "langchain", "ai-widget")
        payment_keywords = ("stripe", "paypal", "checkout", "webhook", "billing", "shopify", "/cart", "s3.amazonaws.com", "storage.googleapis.com", "upload")

        has_auth_or_forms = (
            forms_count > 0
            or bool(telemetry.get("authenticated_scan"))
            or len(cookies) > 0
            or any(kw in blob for kw in auth_keywords)
        )
        has_api_or_backend = (
            api_routes_count > 0
            or any(kw in blob for kw in api_keywords)
            or primary_stack in {"express", "django", "laravel", "python", "php"}
        )
        has_modern_js_or_node = (
            js_bundles_count > 0
            or primary_stack in {"nextjs", "express"}
            or "/_next/" in blob
            or "supabase" in blob
            or "firebase" in blob
            or "googletagmanager" in blob
            or "<script" in blob
        )
        has_cms_or_ssr = primary_stack in {"wordpress", "laravel", "django", "php", "python"} or "/wp-" in blob
        has_graphql = "/graphql" in blob or "graphql" in blob or "introspection" in blob
        has_payments_or_webhooks = primary_stack == "shopify" or any(kw in blob for kw in payment_keywords)
        has_ai_or_chatbot = bool(extra.get("ai_prompt")) or any(kw in blob for kw in ai_keywords)
        has_devops_or_deep_scan = bool(
            extra.get("deep_scan")
            or extra.get("has_manifests")
            or deep_inv.get("pages_crawled")
            or any(kw in blob for kw in ("/metrics", "/actuator", "/health", "docker", "kubernetes", "k8s"))
        )

        capabilities: Dict[str, bool] = {
            "has_auth_or_forms": has_auth_or_forms,
            "has_api_or_backend": has_api_or_backend,
            "has_modern_js_or_node": has_modern_js_or_node,
            "has_cms_or_ssr": has_cms_or_ssr,
            "has_graphql": has_graphql,
            "has_payments_or_webhooks": has_payments_or_webhooks,
            "has_ai_or_chatbot": has_ai_or_chatbot,
            "has_devops_or_deep_scan": has_devops_or_deep_scan,
        }

        detected_badges: List[str] = [f"Stack: {display_name}"]
        if web_server != "unknown":
            detected_badges.append(f"Server: {web_server.upper()}")
        if edge_proxy != "none":
            detected_badges.append(f"Edge: {edge_proxy.title()}")
        if has_auth_or_forms:
            detected_badges.append("Forms / Login Surface")
        if has_api_or_backend:
            detected_badges.append(f"APIs ({api_routes_count})" if api_routes_count else "API Routes")
        if has_modern_js_or_node:
            detected_badges.append(f"JS Bundles ({js_bundles_count})" if js_bundles_count else "JavaScript App")
        if has_graphql:
            detected_badges.append("GraphQL")
        if has_payments_or_webhooks:
            detected_badges.append("Checkout / Webhooks")
        if has_ai_or_chatbot:
            detected_badges.append("AI / Chatbot Signals")

        return {
            "primary_stack": primary_stack,
            "display_name": display_name,
            "web_server": web_server,
            "edge_proxy": edge_proxy,
            "capabilities": capabilities,
            "detected_badges": detected_badges,
            "counts": {
                "endpoints": len(endpoints),
                "forms": forms_count,
                "js_bundles": js_bundles_count,
                "api_routes": api_routes_count,
            },
        }

    @classmethod
    def build_plan(
        cls,
        *,
        target_url: str = "",
        crawl_result: Optional[Dict[str, Any]] = None,
        tech_stack: Optional[Dict[str, Any]] = None,
        http_telemetry: Optional[Dict[str, Any]] = None,
        discovered_endpoints: Optional[Iterable[str]] = None,
        available_agent_ids: Optional[Iterable[str]] = None,
        extra_context: Optional[Dict[str, Any]] = None,
        enable_llm_rationale: bool = False,
    ) -> Dict[str, Any]:
        """Builds an adaptive orchestration plan selecting only relevant tests for this site."""
        profile = cls.extract_site_signals(
            target_url=target_url,
            crawl_result=crawl_result,
            tech_stack=tech_stack,
            http_telemetry=http_telemetry,
            discovered_endpoints=discovered_endpoints,
            extra_context=extra_context,
        )
        caps = profile["capabilities"]
        available_set: Optional[Set[str]] = set(available_agent_ids) if available_agent_ids is not None else None

        selected_groups: List[Dict[str, Any]] = []
        skipped_groups: List[Dict[str, Any]] = []
        selected_agents_ordered: List[str] = []
        selected_set: Set[str] = set()

        for grp in _GROUPS:
            is_active = not grp.required_signals or any(caps.get(sig, False) for sig in grp.required_signals)
            grp_agents = [aid for aid in grp.agent_ids if available_set is None or aid in available_set]
            if not grp_agents:
                continue

            if is_active:
                selected_groups.append(
                    {
                        "key": grp.key,
                        "title": grp.title,
                        "reason": grp.selected_reason,
                        "agent_count": len(grp_agents),
                        "agents": grp_agents,
                    }
                )
                for aid in grp_agents:
                    if aid not in selected_set:
                        selected_set.add(aid)
                        selected_agents_ordered.append(aid)
            else:
                skipped_groups.append(
                    {
                        "key": grp.key,
                        "title": grp.title,
                        "reason": grp.skipped_reason,
                        "agent_count": len(grp_agents),
                        "agents": grp_agents,
                    }
                )

        # Collect individual skipped agents not covered by any active group
        skipped_agents: List[str] = []
        for grp in skipped_groups:
            for aid in grp["agents"]:
                if aid not in selected_set and aid not in skipped_agents:
                    skipped_agents.append(aid)

        total_catalog = len(selected_agents_ordered) + len(skipped_agents)
        active_titles = ", ".join(g["title"] for g in selected_groups[:3])
        plain_summary = (
            f"GrayStrike profiled {profile['display_name']} and automatically prioritized "
            f"{len(selected_agents_ordered)} relevant checks across {len(selected_groups)} test areas "
            f"({active_titles}), while skipping {len(skipped_agents)} non-applicable checks to avoid noise."
        )
        llm_powered = False
        if enable_llm_rationale and GeminiClient.is_configured():
            ai_note = GeminiClient.synthesize_orchestration_rationale(
                site_profile=profile["display_name"],
                selected_titles=[g["title"] for g in selected_groups],
                skipped_titles=[g["title"] for g in skipped_groups],
            )
            if ai_note:
                plain_summary = ai_note
                llm_powered = True

        return {
            "orchestrator_stage": "STAGE_2_CONTEXT_AWARE_AI",
            "strategy": "ADAPTIVE_SITE_SIGNAL_ROUTING",
            "llm_powered": llm_powered,
            "site_profile": profile["display_name"],
            "primary_stack": profile["primary_stack"],
            "capabilities": caps,
            "detected_badges": profile["detected_badges"],
            "selected_agent_count": len(selected_agents_ordered),
            "skipped_agent_count": len(skipped_agents),
            "total_catalog_agents": total_catalog,
            "selected_agents": selected_agents_ordered,
            "skipped_agents": skipped_agents,
            "selected_groups": selected_groups,
            "skipped_groups": skipped_groups,
            "plain_summary": plain_summary,
        }

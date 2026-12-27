"""
GrayStrike Safe Defensive MCP Server (Model Context Protocol - JSON-RPC 2.0)
Lets AI IDE/assistant clients (Claude Desktop, Cursor, Copilot, Windsurf) invoke
GrayStrike's verified defensive tools safely -- WITHOUT risky offensive CLI wrappers:
  1. graystrike_health_check      (SSRF-guarded website health & Cyber Essentials audit)
  2. graystrike_guard_action      (Spotlighting + CaMeL + Progent + Taint runtime check)
  3. graystrike_redteam_chatbot   (OWASP LLM Top 10 authorized chatbot safety probe)
  4. graystrike_cegis_verify_patch(Microsoft Z3 SMT verified code repair)
  5. graystrike_generate_ebpf_shield (Proof-checked Tetragon/eBPF kernel shield rules)
  6. graystrike_cve_triage        (CISA KEV + FIRST EPSS composite CVE triage)

Supports both:
  - HTTP JSON-RPC 2.0 via `POST /api/v1/mcp`
  - Local stdio MCP transport via `python -m backend.app.services.graystrike_mcp_server`
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from backend.app.services.agent_injection_defense import ProgentPolicyEngine, ProgentToolPolicy
from backend.app.services.agent_runtime_firewall import agent_runtime_firewall
from backend.app.services.ai_chatbot_redteam_scanner import ai_chatbot_redteam_scanner
from backend.app.services.cegis_repair_engine import cegis_engine
from backend.app.services.cve_intel_service import cve_intel_service
from backend.app.services.ebpf_runtime_shield import ebpf_runtime_shield
from backend.app.services.unified_audit_service import AuditRequest, UnifiedAuditService


MCP_PROTOCOL_VERSION = "2024-11-05"

SAFE_MCP_POLICY = ProgentToolPolicy(
    policy_id="graystrike-safe-mcp-v1",
    allowed_tools=frozenset({
        "graystrike_health_check",
        "graystrike_guard_action",
        "graystrike_redteam_chatbot",
        "graystrike_cegis_verify_patch",
        "graystrike_generate_ebpf_shield",
        "graystrike_cve_triage",
    }),
    allowed_domains=frozenset(),
    max_crawl_pages=10,
    allow_network_egress=True,
    allow_code_write=False,
    allow_auto_merge=False,
)

GRAYSTRIKE_MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "graystrike_health_check",
        "description": "Run a safe, SSRF-guarded website security health check (headers, TLS, CORS, SPF/DMARC, Cyber Essentials readiness). Use scan_mode='public' or 'demo' unless domain ownership is verified.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_url": {"type": "string", "description": "Website URL to check, e.g. https://example.com"},
                "scan_mode": {"type": "string", "enum": ["public", "demo", "live"], "default": "public"},
            },
            "required": ["target_url"],
        },
    },
    {
        "name": "graystrike_guard_action",
        "description": "Evaluate an AI chatbot message or MCP/automation tool call through GrayStrike's 6-layer Runtime Firewall (Spotlighting, CaMeL, Progent, Taint Policy, SSRFGuard, Secret Guard).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "inbound_message": {"type": "string"},
                "message_source": {
                    "type": "string",
                    "enum": ["trusted_user", "untrusted_chat", "untrusted_web", "untrusted_webhook"],
                    "default": "untrusted_chat",
                },
                "proposed_tool": {"type": "string"},
                "tool_arguments": {"type": "object"},
            },
            "required": ["agent_id", "inbound_message"],
        },
    },
    {
        "name": "graystrike_redteam_chatbot",
        "description": "Run bounded OWASP LLM Top 10 probes (Prompt Injection, System Prompt Leakage, Secret Disclosure, Unauthenticated Access) against an authorized chatbot endpoint or demo mode.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "endpoint_url": {"type": "string"},
                "scan_mode": {"type": "string", "enum": ["demo", "live"], "default": "demo"},
            },
            "required": ["endpoint_url"],
        },
    },
    {
        "name": "graystrike_cegis_verify_patch",
        "description": "Synthesize and formally verify a vulnerability patch using Neuro-Symbolic CEGIS and Microsoft Z3 SMT Solver.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vulnerable_code": {"type": "string", "description": "Vulnerable JS/Python snippet to repair and verify"},
            },
            "required": ["vulnerable_code"],
        },
    },
    {
        "name": "graystrike_generate_ebpf_shield",
        "description": "Generate formally proof-checked eBPF/Tetragon kernel runtime safety policies for CWEs (e.g. CWE-78, CWE-918, CWE-22).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwe_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["cwe_ids"],
        },
    },
    {
        "name": "graystrike_cve_triage",
        "description": "Calculate composite exploit risk score using CISA KEV hard override and FIRST EPSS probability.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier such as CVE-2021-44228"},
            },
            "required": ["cve_id"],
        },
    },
]


class GrayStrikeMCPServer:
    """Safe Defensive MCP JSON-RPC 2.0 Server guarded by Progent least-privilege rules."""

    def __init__(self) -> None:
        self.audit_service = UnifiedAuditService()

    def dispatch_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        # Progent deterministic allowlist check before invoking any MCP tool
        policy_check = ProgentPolicyEngine.enforce_tool_call(
            tool_name=tool_name,
            arguments={"write_repo": False, "auto_merge": False},
            policy=SAFE_MCP_POLICY,
        )
        if not policy_check["allowed"]:
            raise PermissionError(f"Blocked by Progent MCP policy: {policy_check['decision']}")

        if tool_name == "graystrike_health_check":
            target_url = str(arguments.get("target_url") or "").strip()
            mode = str(arguments.get("scan_mode") or "public").lower()
            if mode not in {"public", "demo", "live"}:
                mode = "public"
            res = self.audit_service.run_url_security_audit(
                AuditRequest(
                    target_url=target_url,
                    scan_mode=mode,  # type: ignore[arg-type]
                    require_verified_domain=(mode == "live"),
                )
            )
            return {
                "status": res.get("status"),
                "target_domain": res.get("target_domain"),
                "security_score": res.get("security_score"),
                "risk_band": res.get("risk_band"),
                "findings_count": res.get("findings_count"),
                "findings": [
                    {
                        "cwe": f.get("cwe"),
                        "severity": f.get("severity"),
                        "title": (f.get("business_summary") or {}).get("plain_title") or f.get("title"),
                        "copy_fix": (f.get("business_summary") or {}).get("copy_fix"),
                    }
                    for f in (res.get("findings") or [])[:10]
                ],
            }

        if tool_name == "graystrike_guard_action":
            return agent_runtime_firewall.evaluate_agent_action(
                agent_id=str(arguments.get("agent_id") or "mcp-client"),
                inbound_message=str(arguments.get("inbound_message") or ""),
                message_source=str(arguments.get("message_source") or "untrusted_chat"),
                proposed_tool=arguments.get("proposed_tool"),
                tool_arguments=arguments.get("tool_arguments") or {},
            )

        if tool_name == "graystrike_redteam_chatbot":
            mode = "live" if str(arguments.get("scan_mode") or "demo").lower() == "live" else "demo"
            return ai_chatbot_redteam_scanner.scan_endpoint(
                endpoint_url=str(arguments.get("endpoint_url") or ""),
                scan_mode=mode,  # type: ignore[arg-type]
                require_verified_domain=(mode == "live"),
            )

        if tool_name == "graystrike_cegis_verify_patch":
            return cegis_engine.repair_code(str(arguments.get("vulnerable_code") or ""))

        if tool_name == "graystrike_generate_ebpf_shield":
            cwes = arguments.get("cwe_ids") or ["CWE-78", "CWE-918", "CWE-22"]
            return ebpf_runtime_shield.synthesize_verified_policies([str(c) for c in cwes])

        if tool_name == "graystrike_cve_triage":
            return cve_intel_service.triage_cve(str(arguments.get("cve_id") or ""))

        raise ValueError(f"Unknown MCP tool '{tool_name}'")

    def handle_jsonrpc(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "graystrike-safe-mcp", "version": "1.0.0"},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": GRAYSTRIKE_MCP_TOOLS},
            }

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            try:
                out = self.dispatch_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out, indent=2, default=str)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' not found"},
        }

    @staticmethod
    def generate_ide_mcp_config(api_base_url: str = "http://127.0.0.1:8001") -> Dict[str, Any]:
        return {
            "cursor_or_claude_http_mcp": {
                "mcpServers": {
                    "graystrike-defense": {
                        "url": f"{api_base_url.rstrip('/')}/api/v1/mcp",
                        "transport": "http",
                    }
                }
            },
            "claude_desktop_stdio_mcp": {
                "mcpServers": {
                    "graystrike-defense": {
                        "command": "python",
                        "args": ["-m", "backend.app.services.graystrike_mcp_server"],
                    }
                }
            },
            "tools": GRAYSTRIKE_MCP_TOOLS,
        }


graystrike_mcp_server = GrayStrikeMCPServer()


def main_stdio() -> None:  # pragma: no cover
    """Runs GrayStrike Safe MCP Server over newline-delimited JSON-RPC stdio."""
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
            resp = graystrike_mcp_server.handle_jsonrpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":  # pragma: no cover
    main_stdio()

"""
1-Click Cloud WAF Shield Service (No-Code Virtual Patching)
Generates edge virtual-patching rules (Cloudflare WAF, Nginx, AWS WAF) for discovered CWEs
so non-technical business owners can protect production sites without editing source code.
"""

from typing import Dict, Any, List, Optional, Literal
import os
import time
import uuid
import httpx

from backend.app.services.persistence_store import persistence_store
from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError
from backend.app.services.ebpf_runtime_shield import ebpf_runtime_shield


class CloudWAFShieldService:
    """
    Synthesizes edge WAF / reverse-proxy mitigation rules and manages shield activation state.
    """

    RULE_TEMPLATES: Dict[str, Dict[str, str]] = {
        "CWE-89": {
            "name": "Block SQL Injection Sinks",
            "cloudflare_expr": '(http.request.uri.query matches "(?i)(union\\\\s+select|or\\\\s+1=1|\'--|%27)")',
            "nginx_rule": 'if ($args ~* "(union.*select|or%201=1|%27)") { return 403; }',
            "action": "BLOCK",
        },
        "CWE-78": {
            "name": "Block OS Command Chaining",
            "cloudflare_expr": '(http.request.uri.query matches "(;|&&|\\\\|\\\\||`|>\\\\s*/etc/)")',
            "nginx_rule": 'if ($args ~* "(;|&&|\\|\\||`|/etc/passwd)") { return 403; }',
            "action": "BLOCK",
        },
        "CWE-942": {
            "name": "Enforce Strict CORS Origin Allowlist",
            "cloudflare_expr": '(http.request.headers["origin"][0] ne "" and not http.request.headers["origin"][0] in {"https://__DOMAIN__"})',
            "nginx_rule": 'more_clear_headers "Access-Control-Allow-Origin"; add_header Access-Control-Allow-Origin "https://__DOMAIN__" always;',
            "action": "STRIP_UNTRUSTED_CORS",
        },
        "CWE-319": {
            "name": "Force HTTPS & Strict-Transport-Security",
            "cloudflare_expr": '(not ssl)',
            "nginx_rule": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
            "action": "REDIRECT_HTTPS_AND_HSTS",
        },
        "CWE-1021": {
            "name": "Enforce Clickjacking Protection",
            "cloudflare_expr": '(http.request.method in {"GET" "POST"})',
            "nginx_rule": 'add_header X-Frame-Options "DENY" always; add_header Content-Security-Policy "frame-ancestors \'none\';" always;',
            "action": "INJECT_RESPONSE_HEADER",
        },
        "CWE-16": {
            "name": "Prevent MIME-Type Sniffing",
            "cloudflare_expr": '(http.request.method in {"GET" "POST"})',
            "nginx_rule": 'add_header X-Content-Type-Options "nosniff" always;',
            "action": "INJECT_RESPONSE_HEADER",
        },
        "CWE-614": {
            "name": "Harden Session Cookie Attributes",
            "cloudflare_expr": '(any(http.response.headers["set-cookie"][*] contains "session"))',
            "nginx_rule": 'proxy_cookie_flags ~ secure httponly samesite=lax;',
            "action": "ENFORCE_COOKIE_FLAGS",
        },
    }

    def __init__(self):
        self.active_shields: Dict[str, Dict[str, Any]] = {}

    def activate_shield(
        self,
        target_url_or_domain: str,
        cwe_ids: Optional[List[str]] = None,
        provider: Literal["cloudflare", "nginx"] = "cloudflare",
        cloudflare_api_token: Optional[str] = None,
        cloudflare_zone_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Generates virtual-patching rules and pushes to Cloudflare WAF API when zone/token are supplied."""
        validated = SSRFGuard.validate_url(target_url_or_domain, resolve_dns=False)
        domain = validated.hostname

        requested_cwes = cwe_ids or ["CWE-89", "CWE-78", "CWE-942", "CWE-319", "CWE-1021"]
        rules_generated: List[Dict[str, str]] = []

        for raw_cwe in requested_cwes:
            cwe = raw_cwe.strip().upper()
            template = self.RULE_TEMPLATES.get(cwe)
            if not template:
                continue
            expr_key = "cloudflare_expr" if provider == "cloudflare" else "nginx_rule"
            rule_body = template[expr_key].replace("__DOMAIN__", domain)
            rules_generated.append({
                "cwe": cwe,
                "rule_name": template["name"],
                "action": template["action"],
                "rule_snippet": rule_body,
            })

        token = (cloudflare_api_token or os.getenv("CLOUDFLARE_API_TOKEN", "")).strip()
        zone_id = (cloudflare_zone_id or os.getenv("CLOUDFLARE_ZONE_ID", "")).strip()
        remote_deployed = False
        deployment_mode = "MANUAL_RULE_EXPORT"
        remote_ruleset_id: Optional[str] = None
        remote_error: Optional[str] = None

        if provider == "cloudflare" and token and zone_id and rules_generated:
            cf_endpoint = (
                f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets/phases/"
                "http_request_firewall_custom/entrypoint"
            )
            cf_rules = [
                {
                    "action": "block" if r["action"] == "BLOCK" else "log",
                    "expression": r["rule_snippet"],
                    "description": f"GrayStrike {r['cwe']}: {r['rule_name']}",
                    "enabled": True,
                }
                for r in rules_generated
            ]
            try:
                with httpx.Client(timeout=8.0) as client:
                    resp = client.put(
                        cf_endpoint,
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                        },
                        json={"rules": cf_rules},
                    )
                body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                if resp.status_code < 300 and body.get("success"):
                    remote_deployed = True
                    deployment_mode = "CLOUDFLARE_API_LIVE_PUSH"
                    remote_ruleset_id = (body.get("result") or {}).get("id")
                else:
                    deployment_mode = "CLOUDFLARE_API_ERROR_FALLBACK"
                    remote_error = f"Cloudflare API returned HTTP {resp.status_code}"
            except Exception as exc:
                deployment_mode = "CLOUDFLARE_API_ERROR_FALLBACK"
                remote_error = f"Cloudflare API push failed: {exc}"

        shield_id = f"shd_{uuid.uuid4().hex[:10]}"
        ebpf_policies = ebpf_runtime_shield.synthesize_verified_policies(requested_cwes)
        shield_record = {
            "status": "SHIELD_ACTIVE",
            "shield_id": shield_id,
            "domain": domain,
            "provider": provider,
            "protection_mode": "ZERO_CODE_VIRTUAL_PATCHING",
            "deployment_mode": deployment_mode,
            "remote_deployed": remote_deployed,
            "remote_ruleset_id": remote_ruleset_id,
            "remote_zone_id": zone_id if remote_deployed else None,
            "remote_error": remote_error,
            "active_waf_rules": len(rules_generated),
            "rules": rules_generated,
            "ebpf_runtime_shield": ebpf_policies,
            "rollback_supported": True,
            "activated_at": time.time(),
            "deployment_note": (
                "Live rules deployed to Cloudflare WAF Ruleset API."
                if remote_deployed
                else "Deploy the generated edge rules in Cloudflare WAF Rules / Nginx server block — zero app code edits required."
            ),
        }
        self.active_shields[domain] = shield_record
        persistence_store.save_shield(shield_record)
        return shield_record

    def deactivate_shield(
        self,
        target_url_or_domain: str,
        cloudflare_api_token: Optional[str] = None,
        cloudflare_zone_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        validated = SSRFGuard.validate_url(target_url_or_domain, resolve_dns=False)
        domain = validated.hostname
        removed = self.active_shields.pop(domain, None) or persistence_store.delete_shield(domain)
        if removed is not None:
            persistence_store.delete_shield(domain)

        remote_cleared = False
        token = (cloudflare_api_token or os.getenv("CLOUDFLARE_API_TOKEN", "")).strip()
        zone_id = (cloudflare_zone_id or (removed or {}).get("remote_zone_id") or os.getenv("CLOUDFLARE_ZONE_ID", "")).strip()
        if removed and removed.get("remote_deployed") and token and zone_id:
            try:
                cf_endpoint = (
                    f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets/phases/"
                    "http_request_firewall_custom/entrypoint"
                )
                with httpx.Client(timeout=8.0) as client:
                    resp = client.put(
                        cf_endpoint,
                        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                        json={"rules": []},
                    )
                remote_cleared = resp.status_code < 300
            except Exception:
                remote_cleared = False

        return {
            "status": "SHIELD_DEACTIVATED",
            "domain": domain,
            "was_active": removed is not None,
            "remote_cleared": remote_cleared,
        }

    def get_shield_status(self, target_url_or_domain: str) -> Optional[Dict[str, Any]]:
        validated = SSRFGuard.validate_url(target_url_or_domain, resolve_dns=False)
        domain = validated.hostname
        return self.active_shields.get(domain) or persistence_store.get_shield(domain)


cloud_waf_shield_service = CloudWAFShieldService()

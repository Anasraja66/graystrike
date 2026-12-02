"""
1-Click Cloud WAF Shield Service (No-Code Virtual Patching)
Generates edge virtual-patching rules (Cloudflare WAF, Nginx, AWS WAF) for discovered CWEs
so non-technical business owners can protect production sites without editing source code.
"""

from typing import Dict, Any, List, Optional, Literal
import time
import uuid

from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError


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
    ) -> Dict[str, Any]:
        """Generates virtual-patching rules for the target domain and activates a tracked shield state."""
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

        shield_id = f"shd_{uuid.uuid4().hex[:10]}"
        shield_record = {
            "status": "SHIELD_ACTIVE",
            "shield_id": shield_id,
            "domain": domain,
            "provider": provider,
            "protection_mode": "ZERO_CODE_VIRTUAL_PATCHING",
            "active_waf_rules": len(rules_generated),
            "rules": rules_generated,
            "rollback_supported": True,
            "activated_at": time.time(),
            "deployment_note": "Deploy the generated edge rules in Cloudflare WAF Rules / Nginx server block — zero app code edits required.",
        }
        self.active_shields[domain] = shield_record
        return shield_record

    def deactivate_shield(self, target_url_or_domain: str) -> Dict[str, Any]:
        validated = SSRFGuard.validate_url(target_url_or_domain, resolve_dns=False)
        domain = validated.hostname
        removed = self.active_shields.pop(domain, None)
        return {
            "status": "SHIELD_DEACTIVATED",
            "domain": domain,
            "was_active": removed is not None,
        }


cloud_waf_shield_service = CloudWAFShieldService()

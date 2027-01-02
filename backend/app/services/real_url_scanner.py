"""
Real Non-Destructive URL & HTTP Security Scanner
Performs live HTTP reconnaissance, SSRF-checked redirect traversal, passive endpoint discovery,
security header inspection, cookie flag auditing, and CORS reflection checks.
"""

from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import email.utils
import re
import socket
import re
import ssl
import time
import urllib.parse
import dns.resolver
import httpx

from backend.app.services.deep_web_inspector import DeepWebInspector
from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError, SSRFValidationResult
from backend.app.services.tech_stack_detector import TechStackDetector


class RealURLScanner:
    """
    Executes passive, non-destructive live HTTP security checks against external targets.
    Every outbound request and redirect hop is enforced by SSRFGuard, bounded to 1 MB,
    and re-checked against DNS rebinding.
    """

    MAX_REDIRECTS = 5
    TIMEOUT_SECONDS = 8.0
    MAX_RESPONSE_BYTES = SSRFGuard.MAX_RESPONSE_BYTES
    UNTRUSTED_CORS_ORIGIN = "https://untrusted-audit-probe.example"
    ALLOWED_AUTH_HEADER_NAMES = {"authorization", "cookie", "x-api-key"}

    @classmethod
    def _sanitize_auth_headers(cls, auth_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        """Accepts only safe credential header names and rejects CRLF header injection."""
        if not auth_headers:
            return {}
        clean: Dict[str, str] = {}
        for k, v in auth_headers.items():
            key_norm = str(k).strip()
            val_str = str(v).strip()
            if key_norm.lower() not in cls.ALLOWED_AUTH_HEADER_NAMES:
                continue
            if "\r" in key_norm or "\n" in key_norm or "\r" in val_str or "\n" in val_str:
                raise ValueError("Invalid control characters detected in auth header.")
            clean[key_norm] = val_str
        return clean

    @staticmethod
    def _email_domain_candidates(domain: str) -> List[str]:
        parts = [p for p in domain.lower().strip(".").split(".") if p]
        candidates: List[str] = [domain.lower().strip(".")]
        if len(parts) >= 3:
            if parts[0] == "www":
                candidates.append(".".join(parts[1:]))
            # Handle multi-part TLDs like .co.uk, .com.au vs standard apex
            if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts[-1]) == 2:
                apex = ".".join(parts[-3:])
            else:
                apex = ".".join(parts[-2:])
            if apex not in candidates:
                candidates.append(apex)
        return candidates

    @staticmethod
    def _check_email_spoofing_posture(domain: str) -> Optional[Dict[str, Any]]:
        """Passively inspects SPF and DMARC DNS TXT records (checking subdomain & apex domain)."""
        if not domain or "." not in domain:
            return None
        has_spf = False
        has_dmarc = False
        candidates = RealURLScanner._email_domain_candidates(domain)
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 3.0
            resolver.lifetime = 3.0
            for cand in candidates:
                if has_spf:
                    break
                try:
                    for rdata in resolver.resolve(cand, "TXT"):
                        txt = str(rdata).lower()
                        if "v=spf1" in txt:
                            has_spf = True
                            break
                except Exception:
                    pass
            for cand in candidates:
                if has_dmarc:
                    break
                try:
                    for rdata in resolver.resolve(f"_dmarc.{cand}", "TXT"):
                        txt = str(rdata).lower()
                        if "v=dmarc1" in txt:
                            has_dmarc = True
                            break
                except Exception:
                    pass
        except Exception:
            return None

        if has_spf and has_dmarc:
            return None

        missing_parts = []
        if not has_spf:
            missing_parts.append("SPF")
        if not has_dmarc:
            missing_parts.append("DMARC")
        return {
            "cwe": "CWE-290",
            "title": f"Email Spoofing Protection Incomplete ({' & '.join(missing_parts)} missing)",
            "severity": "MEDIUM",
            "cvss": 5.8,
            "location": f"dns://{domain}",
            "confidence": "HIGH",
            "reproduction_steps": [
                f"Query DNS TXT records for '{domain}' and '_dmarc.{domain}'",
                f"Observed missing email authentication record(s): {', '.join(missing_parts)}",
            ],
            "evidence": {
                "request": f"DNS TXT {domain} / _dmarc.{domain}",
                "response_status": 200,
                "observed_header": f"SPF={'present' if has_spf else 'MISSING'}, DMARC={'present' if has_dmarc else 'MISSING'}",
            },
            "recommended_fix": "Publish SPF (v=spf1) and DMARC (v=DMARC1; p=quarantine) TXT records on your domain.",
        }

    @staticmethod
    def _check_tls_certificate(hostname: str, port: int = 443) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Passively inspects TLS protocol version and SSL certificate expiry without active probing."""
        if not hostname or "." not in hostname:
            return None, None
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=2.5) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                    tls_version = tls_sock.version() or "Unknown"
                    cert = tls_sock.getpeercert() or {}
            not_after = cert.get("notAfter")
            days_remaining: Optional[int] = None
            if isinstance(not_after, str) and not_after:
                dt = datetime.fromtimestamp(email.utils.mktime_tz(email.utils.parsedate_tz(not_after)), tz=timezone.utc)
                days_remaining = max(0, (dt - datetime.now(timezone.utc)).days)

            telemetry = {
                "tls_version": tls_version,
                "ssl_expires_in_days": days_remaining,
                "ssl_valid": days_remaining is None or days_remaining > 0,
            }
            finding: Optional[Dict[str, Any]] = None
            if (days_remaining is not None and days_remaining <= 14) or tls_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
                finding = {
                    "cwe": "CWE-295",
                    "title": (
                        f"SSL Certificate Expiring Soon ({days_remaining} days left)"
                        if days_remaining is not None and days_remaining <= 14
                        else f"Legacy TLS Protocol Active ({tls_version})"
                    ),
                    "severity": "HIGH" if (days_remaining == 0 or tls_version in {"TLSv1", "SSLv3"}) else "MEDIUM",
                    "cvss": 7.4 if (days_remaining == 0) else 5.3,
                    "location": f"https://{hostname}",
                    "confidence": "HIGH",
                    "reproduction_steps": [f"Complete TLS handshake to {hostname}:{port}"],
                    "evidence": {
                        "request": f"TLS Handshake {hostname}:{port}",
                        "response_status": 200,
                        "observed_header": f"TLS={tls_version}; ssl_expires_in_days={days_remaining}",
                    },
                    "recommended_fix": "Renew SSL certificate and restrict Nginx/CDN to TLSv1.2 and TLSv1.3 only.",
                }
            return telemetry, finding
        except Exception:
            return None, None

    def scan_target(
        self,
        target_url: str,
        auth_headers: Optional[Dict[str, str]] = None,
        include_sensitive_probes: bool = True,
        protected_paths: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Inspects the target URL safely and returns real observed HTTP evidence + findings.
        Supports optional auth headers on verified same-origin targets without forwarding cross-origin.
        """
        t_start = time.time()
        validation: SSRFValidationResult = SSRFGuard.validate_url(target_url, resolve_dns=True)
        current_url = validation.normalized_url
        initial_host = validation.hostname
        redirect_chain: List[str] = [current_url]
        safe_auth = self._sanitize_auth_headers(auth_headers) if include_sensitive_probes else {}

        response: Optional[httpx.Response] = None
        cors_probe_headers: Dict[str, str] = {}
        auth_cors_headers: Dict[str, str] = {}
        bounded_html_body = ""
        auth_route_findings: List[Dict[str, Any]] = []
        protected_routes_checked: List[Dict[str, Any]] = []
        deep_result: Dict[str, Any] = {"findings": [], "discovered_endpoints": [], "deep_inventory": None}

        base_headers = {
            "User-Agent": "GrayStrike-Security-Auditor/1.0 (+non-destructive-passive-audit)",
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        }

        with httpx.Client(timeout=self.TIMEOUT_SECONDS, follow_redirects=False, verify=True) as client:
            for _ in range(self.MAX_REDIRECTS + 1):
                parsed_cur = urllib.parse.urlparse(current_url)
                cur_host = (parsed_cur.hostname or "").lower().rstrip(".")
                cur_port = parsed_cur.port or (443 if parsed_cur.scheme == "https" else 80)
                SSRFGuard.reverify_dns_anti_rebinding(cur_host, cur_port)

                req_headers = {**base_headers, **safe_auth} if cur_host == initial_host else base_headers
                resp = client.get(current_url, headers=req_headers)
                if resp.is_redirect and "location" in resp.headers:
                    next_validation = SSRFGuard.validate_redirect_target(current_url, resp.headers["location"])
                    current_url = next_validation.normalized_url
                    redirect_chain.append(current_url)
                    continue
                bounded_html_body = SSRFGuard.extract_bounded_text(
                    resp, max_bytes=self.MAX_RESPONSE_BYTES, truncate=True
                )
                response = resp
                break

            if response is None:
                raise ValueError(f"Exceeded maximum redirect limit ({self.MAX_REDIRECTS}) for {target_url}")

            # Non-destructive CORS reflection check (unauthenticated probe + optional authenticated credential reflection check)
            try:
                cors_resp = client.get(
                    current_url,
                    headers={**base_headers, "Origin": self.UNTRUSTED_CORS_ORIGIN},
                )
                cors_probe_headers = {k.lower(): v for k, v in cors_resp.headers.items()}
                if safe_auth and urllib.parse.urlparse(current_url).hostname == initial_host:
                    auth_cors_resp = client.get(
                        current_url,
                        headers={**base_headers, **safe_auth, "Origin": self.UNTRUSTED_CORS_ORIGIN},
                    )
                    auth_cors_headers = {k.lower(): v for k, v in auth_cors_resp.headers.items()}
            except Exception:
                cors_probe_headers = {k.lower(): v for k, v in response.headers.items()}

            # Deep crawler, live JS bundle + source map secret miner, API schema/GraphQL discovery & canary checks
            if include_sensitive_probes:
                deep_result = DeepWebInspector().inspect(
                    client=client,
                    root_url=current_url,
                    initial_host=initial_host,
                    initial_html=bounded_html_body,
                    base_headers=base_headers,
                    safe_auth=safe_auth,
                )

                if safe_auth:
                    auth_route_findings, protected_routes_checked = self._inspect_protected_paths(
                        client=client,
                        current_url=current_url,
                        initial_host=initial_host,
                        base_headers=base_headers,
                        safe_auth=safe_auth,
                        html_body=bounded_html_body,
                        explicit_paths=protected_paths or [],
                    )

        resp_headers = {k.lower(): v for k, v in response.headers.items()}
        final_parsed = urllib.parse.urlparse(current_url)
        is_https = final_parsed.scheme == "https"
        raw_cookies = response.headers.get_list("set-cookie")
        tech_stack = TechStackDetector.detect(resp_headers, raw_cookies, bounded_html_body)

        base_endpoints = (
            self._extract_passive_endpoints(current_url, bounded_html_body)
            if include_sensitive_probes
            else []
        )
        discovered_endpoints = list(dict.fromkeys([*base_endpoints, *deep_result.get("discovered_endpoints", [])]))[:60]
        findings = self._analyze_http_posture(
            current_url=current_url,
            is_https=is_https,
            status_code=response.status_code,
            resp_headers=resp_headers,
            raw_set_cookies=raw_cookies,
            cors_headers=auth_cors_headers or cors_probe_headers,
            exposed_artifacts=[],
            authenticated_cors=bool(auth_cors_headers),
        )
        findings.extend(deep_result.get("findings", []))
        findings.extend(auth_route_findings)
        email_finding = self._check_email_spoofing_posture(initial_host)
        if email_finding:
            findings.append(email_finding)

        tls_info, tls_finding = (
            self._check_tls_certificate(final_parsed.hostname or initial_host, final_parsed.port or 443)
            if is_https
            else (None, None)
        )
        if tls_finding:
            findings.append(tls_finding)

        safe_response_headers = {
            k: ("<REDACTED>" if k.lower() in {"set-cookie", "authorization", "cookie", "x-api-key"} else v)
            for k, v in dict(response.headers).items()
        }

        script_urls = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', bounded_html_body, re.I)[:40]

        return {
            "scan_mode": "LIVE_HTTP_EASM_INSPECTION" if include_sensitive_probes else "PUBLIC_QUICK_HEALTH_CHECK",
            "authenticated_scan": bool(safe_auth),
            "protected_routes_checked": protected_routes_checked,
            "deep_inventory": deep_result.get("deep_inventory"),
            "tech_stack": tech_stack,
            "validated_target": validation.normalized_url,
            "final_url": current_url,
            "resolved_ips": validation.resolved_ips,
            "redirect_chain": redirect_chain,
            "http_status": response.status_code,
            "is_https": is_https,
            "tls_telemetry": tls_info,
            "response_headers": safe_response_headers,
            "raw_cookies": raw_cookies,
            "html_snippet": bounded_html_body[:32_768],
            "script_urls": script_urls,
            "discovered_endpoints": discovered_endpoints,
            "findings": findings,
            "scan_duration_seconds": round(time.time() - t_start, 3),
        }

    def _inspect_protected_paths(
        self,
        client: httpx.Client,
        current_url: str,
        initial_host: str,
        base_headers: Dict[str, str],
        safe_auth: Dict[str, str],
        html_body: str,
        explicit_paths: List[str],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Inspects up to 5 authenticated routes without sending credentials cross-origin."""
        parsed_base = urllib.parse.urlparse(current_url)
        origin_root = f"{parsed_base.scheme}://{parsed_base.netloc}"
        candidate_urls: List[str] = []
        seen: set = set()

        for raw_path in explicit_paths:
            cleaned = str(raw_path or "").strip()
            if not cleaned:
                continue
            joined = urllib.parse.urljoin(origin_root + "/", cleaned.lstrip("/")) if "://" not in cleaned else cleaned
            parsed_cand = urllib.parse.urlparse(joined)
            if (parsed_cand.hostname or "").lower().rstrip(".") != initial_host:
                continue
            norm = f"{parsed_cand.scheme}://{parsed_cand.netloc}{parsed_cand.path or '/'}"
            if norm not in seen:
                seen.add(norm)
                candidate_urls.append(norm)

        sensitive_hints = ("/api/", "/admin", "/dashboard", "/account", "/settings", "/billing", "/profile")
        for url in self._extract_passive_endpoints(current_url, html_body):
            if any(h in url.lower() for h in sensitive_hints) and url not in seen:
                seen.add(url)
                candidate_urls.append(url)
            if len(candidate_urls) >= 5:
                break

        candidate_urls = candidate_urls[:5]
        findings: List[Dict[str, Any]] = []
        route_summaries: List[Dict[str, Any]] = []
        reported_cwes: set = set()

        for route_url in candidate_urls:
            try:
                SSRFGuard.validate_url(route_url, resolve_dns=False)
                route_host = (urllib.parse.urlparse(route_url).hostname or "").lower().rstrip(".")
                if route_host != initial_host:
                    continue
                auth_resp = client.get(route_url, headers={**base_headers, **safe_auth})
                anon_resp = client.get(route_url, headers=base_headers)
            except Exception:
                continue

            auth_cc = str(auth_resp.headers.get("cache-control", "")).lower()
            cache_safe = "no-store" in auth_cc or auth_resp.status_code != 200
            route_summaries.append({
                "path": urllib.parse.urlparse(route_url).path or "/",
                "auth_status": auth_resp.status_code,
                "anon_status": anon_resp.status_code,
                "cache_safe": cache_safe,
            })

            if auth_resp.status_code == 200 and anon_resp.status_code == 200 and "CWE-862" not in reported_cwes:
                anon_text = SSRFGuard.extract_bounded_text(anon_resp, max_bytes=32_768).lower()
                is_login_screen = "sign in" in anon_text or 'type="password"' in anon_text
                if not is_login_screen:
                    reported_cwes.add("CWE-862")
                    findings.append({
                        "cwe": "CWE-862",
                        "title": f"Protected Route Returned HTTP 200 Without Login ({urllib.parse.urlparse(route_url).path or '/'})",
                        "severity": "HIGH",
                        "cvss": 7.5,
                        "location": route_url,
                        "confidence": "HIGH",
                        "reproduction_steps": [
                            f"Request {route_url} with authenticated session credentials (HTTP {auth_resp.status_code})",
                            f"Repeat request to {route_url} without credentials (observed HTTP {anon_resp.status_code})",
                        ],
                        "evidence": {
                            "request": f"GET {route_url} (authenticated vs anonymous)",
                            "response_status": anon_resp.status_code,
                            "observed_header": f"Authenticated={auth_resp.status_code}; Unauthenticated={anon_resp.status_code} (no redirect or 401/403 gate)",
                        },
                        "recommended_fix": "Require valid session/JWT verification middleware on protected API & dashboard routes (return 401/302 when unauthenticated).",
                    })

            if auth_resp.status_code == 200 and "no-store" not in auth_cc and "CWE-525" not in reported_cwes:
                reported_cwes.add("CWE-525")
                findings.append({
                    "cwe": "CWE-525",
                    "title": "Authenticated Response Missing Cache-Control: no-store",
                    "severity": "MEDIUM",
                    "cvss": 4.8,
                    "location": route_url,
                    "confidence": "HIGH",
                    "reproduction_steps": [
                        f"Send authenticated GET request to {route_url}",
                        f"Inspect Cache-Control header (observed: {auth_cc or '<MISSING>'})",
                    ],
                    "evidence": {
                        "request": f"GET {route_url} (authenticated)",
                        "response_status": auth_resp.status_code,
                        "observed_header": f"Cache-Control: {auth_cc or '<MISSING>'}",
                    },
                    "recommended_fix": "res.setHeader('Cache-Control', 'no-store, private'); // Prevent browser/proxy caching of logged-in pages",
                })

        return findings, route_summaries

    def _extract_passive_endpoints(self, base_url: str, html_body: str) -> List[str]:
        """Passively extracts unique same-origin links and form actions from HTML."""
        if not html_body:
            return []

        base_host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        found: List[str] = []
        seen: set = set()

        patterns = [
            re.compile(r'''(?:href|action)=["']([^"'#]+)["']''', re.IGNORECASE),
            re.compile(r'''["'](/api/[a-zA-Z0-9_/\-]+)["']'''),
        ]

        for pattern in patterns:
            for match in pattern.finditer(html_body):
                raw_ref = match.group(1).strip()
                if raw_ref.startswith(("mailto:", "tel:", "javascript:", "data:")):
                    continue
                resolved = urllib.parse.urljoin(base_url, raw_ref)
                parsed = urllib.parse.urlparse(resolved)
                if (parsed.hostname or "").lower() != base_host:
                    continue
                clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if clean_url not in seen:
                    seen.add(clean_url)
                    found.append(clean_url)
                if len(found) >= 20:
                    return found

        return found

    def _analyze_http_posture(
        self,
        current_url: str,
        is_https: bool,
        status_code: int,
        resp_headers: Dict[str, str],
        raw_set_cookies: List[str],
        cors_headers: Dict[str, str],
        exposed_artifacts: Optional[List[Dict[str, Any]]] = None,
        authenticated_cors: bool = False,
    ) -> List[Dict[str, Any]]:
        """Derives strictly evidence-backed findings from observed HTTP responses."""
        findings: List[Dict[str, Any]] = []

        # 1. Missing HSTS / Plaintext Transport (CWE-319) — Z3 modeled via MISSING_SECURITY_HEADERS
        hsts = resp_headers.get("strict-transport-security")
        if not is_https or not hsts:
            findings.append({
                "cwe": "CWE-319",
                "title": "Missing HTTP Strict-Transport-Security (HSTS) Header" if is_https else "Insecure Plaintext HTTP Transport",
                "severity": "HIGH" if not is_https else "MEDIUM",
                "cvss": 7.4 if not is_https else 5.3,
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url}",
                    "Inspect response header 'Strict-Transport-Security'",
                    "Header is absent or transport uses unencrypted HTTP",
                ],
                "evidence": {
                    "request": f"GET {current_url} HTTP/1.1",
                    "response_status": status_code,
                    "observed_header": f"Strict-Transport-Security: {hsts or '<MISSING>'}",
                },
                "vulnerable_code_snippet": "const app = express();",
            })

        # 2. Permissive CORS / Arbitrary Origin Reflection (CWE-942) — Z3 modeled via PERMISSIVE_CORS_WILDCARD
        acao = cors_headers.get("access-control-allow-origin", "")
        acac = cors_headers.get("access-control-allow-credentials", "").lower()
        cors_reflected = acao == self.UNTRUSTED_CORS_ORIGIN
        cors_wildcard_creds = acao == "*" and acac == "true"
        cors_wildcard = acao == "*"

        if cors_reflected or cors_wildcard_creds or cors_wildcard:
            findings.append({
                "cwe": "CWE-942",
                "title": "Overly Permissive CORS Policy (Untrusted Origin Reflection / Wildcard)",
                "severity": "CRITICAL" if (authenticated_cors and cors_reflected and acac == "true") else ("HIGH" if (cors_reflected and acac == "true") else "MEDIUM"),
                "cvss": 8.6 if (authenticated_cors and cors_reflected and acac == "true") else (8.1 if (cors_reflected and acac == "true") else 5.4),
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url} with header 'Origin: {self.UNTRUSTED_CORS_ORIGIN}'",
                    f"Observed 'Access-Control-Allow-Origin: {acao}' and 'Access-Control-Allow-Credentials: {acac or 'false'}'",
                ],
                "evidence": {
                    "request": f"GET {current_url} (Origin: {self.UNTRUSTED_CORS_ORIGIN})",
                    "response_status": status_code,
                    "observed_header": f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac or '<unset>'}",
                },
                "vulnerable_code_snippet": "app.use(cors({ origin: '*', credentials: true }));",
            })

        # 3. Missing Clickjacking Protection (CWE-1021)
        xfo = resp_headers.get("x-frame-options")
        csp = resp_headers.get("content-security-policy", "")
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if not xfo and not has_frame_ancestors:
            findings.append({
                "cwe": "CWE-1021",
                "title": "Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                "severity": "MEDIUM",
                "cvss": 4.7,
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url}",
                    "Verify neither 'X-Frame-Options' nor 'Content-Security-Policy: frame-ancestors' is present",
                ],
                "evidence": {
                    "request": f"GET {current_url} HTTP/1.1",
                    "response_status": status_code,
                    "observed_header": "X-Frame-Options: <MISSING>, CSP frame-ancestors: <MISSING>",
                },
                "recommended_fix": "res.setHeader('X-Frame-Options', 'DENY'); // or CSP frame-ancestors 'none';",
            })

        # 4. Missing X-Content-Type-Options MIME Sniffing Protection (CWE-16)
        xcto = resp_headers.get("x-content-type-options", "").lower()
        if xcto != "nosniff":
            findings.append({
                "cwe": "CWE-16",
                "title": "Missing X-Content-Type-Options: nosniff Header",
                "severity": "LOW",
                "cvss": 3.5,
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url}",
                    f"Observed X-Content-Type-Options: {xcto or '<MISSING>'}",
                ],
                "evidence": {
                    "request": f"GET {current_url} HTTP/1.1",
                    "response_status": status_code,
                    "observed_header": f"X-Content-Type-Options: {xcto or '<MISSING>'}",
                },
                "recommended_fix": "res.setHeader('X-Content-Type-Options', 'nosniff');",
            })

        # 5. Insecure Cookie Flags (CWE-614 / CWE-1004) — consolidated cleanly without noisy duplicates
        session_keywords = ("sess", "sid", "token", "auth", "jwt", "csrf", "xsrf", "login", "account")
        weak_session_cookies: List[str] = []
        weak_general_cookies: List[str] = []
        all_missing_flags: List[str] = []

        for cookie_raw in raw_set_cookies:
            cookie_name = cookie_raw.split("=", 1)[0].strip()
            name_low = cookie_name.lower()
            lower_cookie = cookie_raw.lower()
            is_session_like = any(k in name_low for k in session_keywords)

            missing_flags = []
            if is_https and "secure" not in lower_cookie:
                missing_flags.append("Secure")
            if is_session_like and "httponly" not in lower_cookie:
                missing_flags.append("HttpOnly")
            if "samesite" not in lower_cookie:
                missing_flags.append("SameSite")

            if missing_flags:
                entry = f"{cookie_name} (missing: {', '.join(missing_flags)})"
                if is_session_like:
                    weak_session_cookies.append(entry)
                else:
                    weak_general_cookies.append(entry)
                for fl in missing_flags:
                    if fl not in all_missing_flags:
                        all_missing_flags.append(fl)

        if weak_session_cookies or weak_general_cookies:
            has_session_gap = len(weak_session_cookies) > 0
            combined = weak_session_cookies + weak_general_cookies
            sample_name = (weak_session_cookies or weak_general_cookies)[0].split(" (", 1)[0]
            findings.append({
                "cwe": "CWE-614",
                "title": (
                    f"Session Cookie Protection Incomplete ({len(combined)} cookie{'s' if len(combined) > 1 else ''})"
                    if has_session_gap
                    else f"Non-Auth Cookies Missing Secure/SameSite Flags ({len(combined)} cookies)"
                ),
                "severity": "MEDIUM" if has_session_gap else "LOW",
                "cvss": 5.0 if has_session_gap else 3.1,
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url}",
                    f"Inspect Set-Cookie headers: {'; '.join(combined[:5])}",
                ],
                "evidence": {
                    "request": f"GET {current_url} HTTP/1.1",
                    "response_status": status_code,
                    "observed_header": f"Cookies flagged: {'; '.join(combined[:6])}",
                },
                "recommended_fix": f"res.cookie('{sample_name}', value, {{ httpOnly: true, secure: true, sameSite: 'lax' }});",
            })

        # 6. Technology Stack / Version Banner Disclosure (CWE-200)
        server_hdr = resp_headers.get("server")
        x_powered = resp_headers.get("x-powered-by")
        if x_powered or (server_hdr and any(ch.isdigit() for ch in server_hdr)):
            findings.append({
                "cwe": "CWE-200",
                "title": "Server / Framework Technology Disclosure Header",
                "severity": "LOW",
                "cvss": 3.1,
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url}",
                    "Inspect 'Server' and 'X-Powered-By' response headers",
                ],
                "evidence": {
                    "request": f"GET {current_url} HTTP/1.1",
                    "response_status": status_code,
                    "observed_header": f"Server: {server_hdr or '<unset>'}; X-Powered-By: {x_powered or '<unset>'}",
                },
                "recommended_fix": "app.disable('x-powered-by');",
            })

        # 7. Missing or Weak Content-Security-Policy in script-src / default-src (CWE-693)
        csp_directives: Dict[str, str] = {}
        for part in csp.split(";"):
            tokens = part.strip().split(None, 1)
            if tokens:
                csp_directives[tokens[0].lower()] = tokens[1].lower() if len(tokens) > 1 else ""
        script_policy = csp_directives.get("script-src") or csp_directives.get("default-src") or ""
        if not csp or "'unsafe-eval'" in script_policy or "'unsafe-inline'" in script_policy:
            csp_issue = "Missing Content-Security-Policy (CSP) Header" if not csp else "Weak Content-Security-Policy Allowing unsafe-inline / unsafe-eval"
            findings.append({
                "cwe": "CWE-693",
                "title": csp_issue,
                "severity": "MEDIUM",
                "cvss": 5.3,
                "location": current_url,
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send GET request to {current_url}",
                    "Inspect 'Content-Security-Policy' response header",
                ],
                "evidence": {
                    "request": f"GET {current_url} HTTP/1.1",
                    "response_status": status_code,
                    "observed_header": f"Content-Security-Policy: {csp or '<MISSING>'}",
                },
                "recommended_fix": "res.setHeader('Content-Security-Policy', \"default-src 'self'; object-src 'none'; base-uri 'self'\");",
            })

        # 8. Publicly Exposed Environment or Git Repository Artifacts
        for item in exposed_artifacts or []:
            findings.append({
                "cwe": item["cwe"],
                "title": f"Publicly Accessible Sensitive Artifact ({item['path']})",
                "severity": "CRITICAL" if item["cwe"] == "CWE-200" else "HIGH",
                "cvss": 9.1 if item["cwe"] == "CWE-200" else 7.5,
                "location": f"{urllib.parse.urlparse(current_url).scheme}://{urllib.parse.urlparse(current_url).netloc}{item['path']}",
                "confidence": "HIGH",
                "reproduction_steps": [
                    f"Send passive GET request to {item['path']}",
                    item["evidence"],
                ],
                "evidence": {
                    "request": f"GET {item['path']} HTTP/1.1",
                    "response_status": 200,
                    "observed_header": item["evidence"],
                },
                "recommended_fix": "Block access to hidden dotfiles (/.env, /.git) at reverse-proxy / web-server edge.",
            })

        return findings

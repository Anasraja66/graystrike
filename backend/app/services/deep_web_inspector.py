"""
Deep Web Application Inspector (SSRF-Guarded, Bounded, Non-Destructive).
Runs during Verified Full Site Scans (`scan_mode='live'`) to extract every accessible
surface inside a web app:
1. Same-origin bounded BFS HTML route crawler & form analyzer (missing CSRF, insecure password forms).
2. Live JavaScript bundle & `.js.map` source-map miner running ThreatIntelSecretScanner + API route extraction.
3. Extended API schema & hidden artifact discovery (/robots.txt, /sitemap.xml, /openapi.json, /swagger.json,
   /graphql introspection, /wp-json/wp/v2/users, /.env, /.git/HEAD).
4. Bounded non-destructive parameter probes (benign reflection canary & open-redirect check).
"""

from __future__ import annotations

from collections import deque
import json
import re
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple
import httpx

from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError
from backend.app.services.threat_intel_secret_scanner import ThreatIntelSecretScanner


class DeepWebInspector:
    """Bounded, same-origin deep inspector for full-app visibility."""

    MAX_CRAWL_PAGES = 10
    MAX_JS_BUNDLES = 6
    MAX_JS_BYTES = 262_144
    MAX_HTML_BYTES = 262_144
    MAX_WALL_SECONDS = 10.0

    API_ROUTE_PATTERN = re.compile(
        r'''["']((?:/api|/rest/v1|/v1|/v2|/graphql)[a-zA-Z0-9_/\-{}.?=]*)["']'''
    )
    SCRIPT_SRC_PATTERN = re.compile(
        r'''<script[^>]+src=["']([^"']+)["']''',
        re.IGNORECASE,
    )
    HREF_ACTION_PATTERN = re.compile(
        r'''(?:href|action)=["']([^"'#]+)["']''',
        re.IGNORECASE,
    )
    FORM_PATTERN = re.compile(
        r'''<form([^>]*)>(.*?)</form>''',
        re.IGNORECASE | re.DOTALL,
    )

    def __init__(self) -> None:
        self.secret_scanner = ThreatIntelSecretScanner()

    def inspect(
        self,
        client: httpx.Client,
        root_url: str,
        initial_host: str,
        initial_html: str,
        base_headers: Dict[str, str],
        safe_auth: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Executes bounded deep inspection on verified same-origin targets."""
        t0 = time.time()
        parsed_root = urllib.parse.urlparse(root_url)
        origin_root = f"{parsed_root.scheme}://{parsed_root.netloc}"
        req_headers = {**base_headers, **(safe_auth or {})}

        findings: List[Dict[str, Any]] = []
        reported_keys: Set[str] = set()
        discovered_routes: Set[str] = {root_url}
        discovered_apis: Set[str] = set()
        js_bundle_urls: List[str] = []
        seen_js: Set[str] = set()
        pages_crawled = 1 if initial_html else 0
        forms_checked = 0
        source_maps_exposed = 0
        secrets_in_js_count = 0

        def _is_same_origin(candidate: str) -> Optional[str]:
            if not candidate or candidate.startswith(("mailto:", "tel:", "javascript:", "data:")):
                return None
            joined = urllib.parse.urljoin(root_url, candidate)
            parsed = urllib.parse.urlparse(joined)
            if parsed.scheme not in {"http", "https"}:
                return None
            if (parsed.hostname or "").lower().rstrip(".") != initial_host:
                return None
            clean_query = f"?{parsed.query}" if parsed.query else ""
            return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}{clean_query}"

        def _collect_from_html(page_url: str, html_text: str) -> List[str]:
            nonlocal forms_checked
            new_pages: List[str] = []
            for m in self.HREF_ACTION_PATTERN.finditer(html_text):
                norm = _is_same_origin(m.group(1).strip())
                if not norm:
                    continue
                if norm not in discovered_routes:
                    discovered_routes.add(norm)
                    if not norm.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".ico", ".woff2", ".pdf")):
                        new_pages.append(norm)
            for m in self.API_ROUTE_PATTERN.finditer(html_text):
                discovered_apis.add(m.group(1).strip())
            for m in self.SCRIPT_SRC_PATTERN.finditer(html_text):
                norm_js = _is_same_origin(m.group(1).strip())
                if norm_js and norm_js not in seen_js and len(js_bundle_urls) < self.MAX_JS_BUNDLES:
                    seen_js.add(norm_js)
                    js_bundle_urls.append(norm_js)

            for fm in self.FORM_PATTERN.finditer(html_text):
                forms_checked += 1
                attrs = fm.group(1).lower()
                inner = fm.group(2).lower()
                is_post = 'method="post"' in attrs or "method='post'" in attrs or "method=post" in attrs
                has_csrf = any(tok in inner for tok in ("csrf", "_token", "authenticity_token", "xsrf"))
                if is_post and not has_csrf and "CWE-352" not in reported_keys:
                    reported_keys.add("CWE-352")
                    findings.append({
                        "cwe": "CWE-352",
                        "title": f"POST Form Missing Anti-CSRF Token ({urllib.parse.urlparse(page_url).path or '/'})",
                        "severity": "MEDIUM",
                        "cvss": 5.4,
                        "location": page_url,
                        "confidence": "MEDIUM",
                        "reproduction_steps": [
                            f"Inspect HTML <form method='POST'> on {page_url}",
                            "No hidden CSRF/XSRF token input detected inside form body",
                        ],
                        "evidence": {
                            "request": f"GET {page_url}",
                            "response_status": 200,
                            "observed_header": "HTML POST form without csrf/_token hidden field",
                        },
                        "recommended_fix": "Include server-validated CSRF tokens in state-changing POST forms and enforce SameSite=Lax cookies.",
                    })
            return new_pages

        # 1. Seed crawl queue from landing HTML
        queue: deque[str] = deque()
        for link in _collect_from_html(root_url, initial_html):
            if link != root_url:
                queue.append(link)

        # 2. Check hidden dotfiles (/.env, /.git/HEAD) & exposed API schemas (/openapi.json, /swagger.json, WP users)
        sensitive_probes = (
            ("/.env", "ENV_FILE"),
            ("/.git/HEAD", "GIT_HEAD"),
            ("/openapi.json", "OPENAPI"),
            ("/swagger.json", "OPENAPI"),
            ("/wp-json/wp/v2/users", "WP_USERS"),
        )
        for probe_path, probe_kind in sensitive_probes:
            if time.time() - t0 > self.MAX_WALL_SECONDS:
                break
            try:
                p_url = f"{origin_root}{probe_path}"
                SSRFGuard.validate_url(p_url, resolve_dns=False)
                p_resp = client.get(p_url, headers=base_headers, timeout=2.5)
                if p_resp.status_code != 200:
                    continue
                preview = SSRFGuard.extract_bounded_text(p_resp, max_bytes=65_536).strip()
                if probe_kind == "ENV_FILE" and "<html" not in preview.lower() and re.search(
                    r"^[A-Z0-9_]{3,}=[^\r\n]+", preview, re.MULTILINE
                ):
                    findings.append({
                        "cwe": "CWE-200",
                        "title": "Publicly Accessible Sensitive Artifact (/.env)",
                        "severity": "CRITICAL",
                        "cvss": 9.1,
                        "location": p_url,
                        "confidence": "HIGH",
                        "reproduction_steps": [f"Send GET {p_url}", "Observed KEY=VALUE environment entries"],
                        "evidence": {"request": f"GET {probe_path}", "response_status": 200, "observed_header": "200 OK with dotenv KEY=VALUE entries"},
                        "recommended_fix": "Block access to hidden dotfiles (/.env, /.git) at reverse-proxy / web-server edge.",
                    })
                elif probe_kind == "GIT_HEAD" and preview.startswith("ref: refs/"):
                    findings.append({
                        "cwe": "CWE-538",
                        "title": "Publicly Accessible Sensitive Artifact (/.git/HEAD)",
                        "severity": "HIGH",
                        "cvss": 7.5,
                        "location": p_url,
                        "confidence": "HIGH",
                        "reproduction_steps": [f"Send GET {p_url}", "Observed git HEAD reference metadata"],
                        "evidence": {"request": f"GET {probe_path}", "response_status": 200, "observed_header": "200 OK exposing 'ref: refs/' git HEAD metadata"},
                        "recommended_fix": "location ~ /\\.git { deny all; return 404; }",
                    })
                elif probe_kind == "OPENAPI" and ('"openapi"' in preview or '"swagger"' in preview):
                    try:
                        spec = json.loads(preview)
                        for api_path in list((spec.get("paths") or {}).keys())[:25]:
                            discovered_apis.add(str(api_path))
                    except Exception:
                        pass
                    if "OPENAPI_EXPOSED" not in reported_keys:
                        reported_keys.add("OPENAPI_EXPOSED")
                        findings.append({
                            "cwe": "CWE-200",
                            "title": f"Public API Schema Documentation Exposed ({probe_path})",
                            "severity": "LOW",
                            "cvss": 3.7,
                            "location": p_url,
                            "confidence": "HIGH",
                            "reproduction_steps": [f"Send GET {p_url}", "OpenAPI/Swagger paths blueprint returned HTTP 200 publicly"],
                            "evidence": {"request": f"GET {probe_path}", "response_status": 200, "observed_header": f"OpenAPI specification readable publicly ({len(discovered_apis)} routes mapped)"},
                            "recommended_fix": "Restrict Swagger / OpenAPI JSON endpoints behind admin auth or disable in production.",
                        })
                elif probe_kind == "WP_USERS" and preview.startswith("[") and '"slug"' in preview:
                    findings.append({
                        "cwe": "CWE-200",
                        "title": "WordPress User Enumeration API Exposed (/wp-json/wp/v2/users)",
                        "severity": "MEDIUM",
                        "cvss": 5.3,
                        "location": p_url,
                        "confidence": "HIGH",
                        "reproduction_steps": [f"Send GET {p_url}", "Returned public JSON list of WordPress admin usernames/slugs"],
                        "evidence": {"request": f"GET {probe_path}", "response_status": 200, "observed_header": "WordPress REST users endpoint returned HTTP 200"},
                        "recommended_fix": "Disable anonymous access to /wp-json/wp/v2/users via security plugin or Nginx/WordPress filter.",
                    })
            except StopIteration:
                break
            except Exception:
                continue

        # 3. Check /robots.txt & /sitemap.xml to enrich crawl queue
        for meta_path in ("/robots.txt", "/sitemap.xml"):
            if time.time() - t0 > self.MAX_WALL_SECONDS:
                break
            try:
                m_url = f"{origin_root}{meta_path}"
                SSRFGuard.validate_url(m_url, resolve_dns=False)
                r = client.get(m_url, headers=base_headers, timeout=2.5)
                if r.status_code == 200:
                    body = SSRFGuard.extract_bounded_text(r, max_bytes=65_536)
                    for m in re.finditer(r"(?:Disallow|Allow):\s*(/[^\s#*]+)", body):
                        cand = _is_same_origin(m.group(1))
                        if cand and cand not in discovered_routes:
                            discovered_routes.add(cand)
                            queue.append(cand)
                    for m in re.finditer(r"<loc>(https?://[^<]+)</loc>", body, re.IGNORECASE):
                        cand = _is_same_origin(m.group(1).strip())
                        if cand and cand not in discovered_routes:
                            discovered_routes.add(cand)
                            queue.append(cand)
            except StopIteration:
                break
            except Exception:
                continue

        # 4. Same-origin BFS crawl across up to MAX_CRAWL_PAGES pages
        visited_pages: Set[str] = {root_url}
        while queue and pages_crawled < self.MAX_CRAWL_PAGES and (time.time() - t0) < self.MAX_WALL_SECONDS:
            next_url = queue.popleft()
            if next_url in visited_pages:
                continue
            visited_pages.add(next_url)
            try:
                SSRFGuard.validate_url(next_url, resolve_dns=False)
                resp = client.get(next_url, headers=req_headers, timeout=2.5)
                ctype = str(resp.headers.get("content-type", "")).lower()
                if resp.status_code == 200 and "text/html" in ctype:
                    pages_crawled += 1
                    page_html = SSRFGuard.extract_bounded_text(resp, max_bytes=self.MAX_HTML_BYTES)
                    for discovered_link in _collect_from_html(next_url, page_html):
                        if discovered_link not in visited_pages:
                            queue.append(discovered_link)
            except StopIteration:
                break
            except Exception:
                continue

        # GraphQL introspection check
        if time.time() - t0 < self.MAX_WALL_SECONDS:
            for gql_path in ("/graphql", "/api/graphql"):
                try:
                    gql_url = f"{origin_root}{gql_path}"
                    SSRFGuard.validate_url(gql_url, resolve_dns=False)
                    gql_resp = client.post(
                        gql_url,
                        headers={**base_headers, "Content-Type": "application/json"},
                        json={"query": "{__schema{types{name}}}"},
                        timeout=2.5,
                    )
                    if gql_resp.status_code == 200 and "__schema" in SSRFGuard.extract_bounded_text(gql_resp, max_bytes=32_768):
                        discovered_apis.add(gql_path)
                        findings.append({
                            "cwe": "CWE-200",
                            "title": f"GraphQL Introspection Enabled Publicly ({gql_path})",
                            "severity": "MEDIUM",
                            "cvss": 5.3,
                            "location": gql_url,
                            "confidence": "HIGH",
                            "reproduction_steps": [f"Send GraphQL __schema query to {gql_url}", "Returned full GraphQL type schema publicly"],
                            "evidence": {"request": f"POST {gql_path} ({{__schema}})", "response_status": 200, "observed_header": "GraphQL schema introspection active"},
                            "recommended_fix": "Disable GraphQL introspection in production environments.",
                        })
                        break
                except Exception:
                    continue

        # 5. Live JS Bundle Secret & Source Map Miner
        for js_url in js_bundle_urls[: self.MAX_JS_BUNDLES]:
            if time.time() - t0 > self.MAX_WALL_SECONDS:
                break
            try:
                SSRFGuard.validate_url(js_url, resolve_dns=False)
                js_resp = client.get(js_url, headers=base_headers, timeout=2.5)
                if js_resp.status_code != 200:
                    continue
                js_text = SSRFGuard.extract_bounded_text(js_resp, max_bytes=self.MAX_JS_BYTES)
                for m in self.API_ROUTE_PATTERN.finditer(js_text):
                    discovered_apis.add(m.group(1).strip())

                secret_scan = self.secret_scanner.scan_content(js_text)
                if secret_scan.get("has_secrets") and "JS_SECRET" not in reported_keys:
                    reported_keys.add("JS_SECRET")
                    first_secret = secret_scan["findings"][0]
                    secrets_in_js_count += int(secret_scan.get("secret_count", 1))
                    findings.append({
                        "cwe": "CWE-798",
                        "title": f"API Key or Secret Exposed in Live JS Bundle ({first_secret['type']})",
                        "severity": "CRITICAL",
                        "cvss": 9.3,
                        "location": js_url,
                        "confidence": "HIGH",
                        "reproduction_steps": [
                            f"Fetch public JavaScript asset {js_url}",
                            f"Detected {first_secret['type']} pattern ({first_secret['masked_token']}, entropy={first_secret['entropy']})",
                        ],
                        "evidence": {
                            "request": f"GET {urllib.parse.urlparse(js_url).path}",
                            "response_status": 200,
                            "observed_header": f"Secret type={first_secret['type']} masked={first_secret['masked_token']}",
                        },
                        "recommended_fix": "Remove hardcoded secrets from client-side JS bundles immediately, move to server env vars, and rotate exposed keys.",
                    })

                map_match = re.search(r"//[#@]\s*sourceMappingURL=([^\s]+)", js_text)
                map_candidate = (
                    _is_same_origin(urllib.parse.urljoin(js_url, map_match.group(1).strip()))
                    if map_match
                    else (f"{js_url}.map" if js_url.endswith(".js") else None)
                )
                if map_candidate and "CWE-540" not in reported_keys:
                    SSRFGuard.validate_url(map_candidate, resolve_dns=False)
                    map_resp = client.get(map_candidate, headers=base_headers, timeout=2.0)
                    if map_resp.status_code == 200:
                        map_preview = SSRFGuard.extract_bounded_text(map_resp, max_bytes=16_384)
                        if '"mappings"' in map_preview and '"sources"' in map_preview:
                            reported_keys.add("CWE-540")
                            source_maps_exposed += 1
                            findings.append({
                                "cwe": "CWE-540",
                                "title": "Public JavaScript Source Map (.js.map) Exposes App Source Code",
                                "severity": "MEDIUM",
                                "cvss": 5.3,
                                "location": map_candidate,
                                "confidence": "HIGH",
                                "reproduction_steps": [
                                    f"Request {map_candidate}",
                                    "Server returned source map JSON containing original sources and mappings",
                                ],
                                "evidence": {
                                    "request": f"GET {urllib.parse.urlparse(map_candidate).path}",
                                    "response_status": 200,
                                    "observed_header": "Exposed .js.map with 'sources' and 'mappings'",
                                },
                                "recommended_fix": "Disable productionBrowserSourceMaps or block *.map files on your CDN/web server.",
                            })
            except Exception:
                continue

        # 6. Bounded Non-Destructive Canary / Open Redirect Parameter Probes (max 3 URLs with query params)
        canary = "gsprobe9x7z"
        param_urls = [u for u in discovered_routes if "?" in u and "=" in u][:3]
        for p_url in param_urls:
            if time.time() - t0 > self.MAX_WALL_SECONDS:
                break
            try:
                parsed_p = urllib.parse.urlparse(p_url)
                qs = urllib.parse.parse_qs(parsed_p.query, keep_blank_values=True)
                if not qs:
                    continue
                first_param = next(iter(qs.keys()))
                # Open-redirect test on redirect-style params
                if first_param.lower() in {"next", "redirect", "redirect_uri", "return", "return_to", "url"} and "CWE-601" not in reported_keys:
                    test_qs = {**qs, first_param: ["https://untrusted-audit-probe.example/ok"]}
                    test_url = urllib.parse.urlunparse(parsed_p._replace(query=urllib.parse.urlencode(test_qs, doseq=True)))
                    SSRFGuard.validate_url(test_url, resolve_dns=False)
                    r_redir = client.get(test_url, headers=base_headers, timeout=2.0)
                    loc = str(r_redir.headers.get("location", ""))
                    if r_redir.is_redirect and "untrusted-audit-probe.example" in loc:
                        reported_keys.add("CWE-601")
                        findings.append({
                            "cwe": "CWE-601",
                            "title": f"Open Redirect via Unvalidated '{first_param}' Parameter",
                            "severity": "MEDIUM",
                            "cvss": 6.1,
                            "location": p_url,
                            "confidence": "HIGH",
                            "reproduction_steps": [f"Send GET {test_url}", f"Observed external redirect Location: {loc}"],
                            "evidence": {"request": f"GET {parsed_p.path}?{first_param}=...", "response_status": r_redir.status_code, "observed_header": f"Location: {loc}"},
                            "recommended_fix": "Allowlist relative redirect paths or verified same-origin domains before redirecting.",
                        })

                # Unescaped HTML reflection probe
                if "CWE-79" not in reported_keys:
                    test_qs_xss = {**qs, first_param: [f"{canary}<gs>"]}
                    test_xss_url = urllib.parse.urlunparse(parsed_p._replace(query=urllib.parse.urlencode(test_qs_xss, doseq=True)))
                    SSRFGuard.validate_url(test_xss_url, resolve_dns=False)
                    r_xss = client.get(test_xss_url, headers=base_headers, timeout=2.0)
                    ctype_xss = str(r_xss.headers.get("content-type", "")).lower()
                    if r_xss.status_code == 200 and "text/html" in ctype_xss:
                        xss_body = SSRFGuard.extract_bounded_text(r_xss, max_bytes=65_536)
                        if f"{canary}<gs>" in xss_body:
                            reported_keys.add("CWE-79")
                            findings.append({
                                "cwe": "CWE-79",
                                "title": f"Unescaped Reflected Input Detected in '{first_param}' Parameter",
                                "severity": "HIGH",
                                "cvss": 7.1,
                                "location": p_url,
                                "confidence": "HIGH",
                                "reproduction_steps": [f"Send benign canary marker in '{first_param}'", "Observed raw unescaped angle brackets reflected into HTML response"],
                                "evidence": {"request": f"GET {parsed_p.path}?{first_param}={canary}<gs>", "response_status": 200, "observed_header": "Raw unescaped canary reflection in text/html"},
                                "recommended_fix": "HTML-encode all dynamic query values before rendering in templates or enforce React/JSX text escaping.",
                            })
            except Exception:
                continue

        all_endpoints = sorted(discovered_routes | {f"{origin_root}{a}" if a.startswith("/") else a for a in discovered_apis})[:50]
        return {
            "findings": findings,
            "discovered_endpoints": all_endpoints,
            "deep_inventory": {
                "pages_crawled": pages_crawled,
                "forms_checked": forms_checked,
                "js_bundles_scanned": len(js_bundle_urls),
                "source_maps_exposed": source_maps_exposed,
                "secrets_in_js": secrets_in_js_count,
                "api_routes_mapped": len(discovered_apis),
                "scan_duration_ms": round((time.time() - t0) * 1000, 1),
            },
        }

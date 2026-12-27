"""
Live Technology Stack Fingerprinter & Stack-Tailored Fix Generator.
Passively identifies web frameworks, web servers, and edge proxies from already-observed
HTTP headers, cookies, and HTML signals (zero extra network calls) and tailors exact
copy-paste fixes for WordPress/Apache, Laravel/PHP, Django/Python, Next.js, Nginx, Cloudflare, and Node/Express.
"""

from __future__ import annotations

from typing import Any, Dict, List


class TechStackDetector:
    """Identifies the site's framework/server stack and generates stack-specific fixes."""

    STACK_DISPLAY: Dict[str, str] = {
        "wordpress": "WordPress (PHP)",
        "laravel": "Laravel (PHP)",
        "nextjs": "Next.js",
        "django": "Django (Python)",
        "shopify": "Shopify",
        "express": "Node.js / Express",
        "php": "PHP Web App",
        "python": "Python Web App",
        "generic": "Custom Web App",
    }

    SERVER_DISPLAY: Dict[str, str] = {
        "nginx": "Nginx",
        "apache": "Apache",
        "cloudflare": "Cloudflare",
        "caddy": "Caddy",
        "iis": "IIS",
        "unknown": "",
    }

    # Stack-specific snippets mapped uniformly by (stack_profile, cwe)
    _FIX_TABLE: Dict[str, Dict[str, str]] = {
        "wordpress": {
            "CWE-319": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"  # .htaccess',
            "CWE-693": 'Header always set Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'self\'"  # .htaccess',
            "CWE-1021": 'Header always set X-Frame-Options "SAMEORIGIN"  # .htaccess',
            "CWE-16": 'Header always set X-Content-Type-Options "nosniff"  # .htaccess',
            "CWE-200": 'Header always unset X-Powered-By  # .htaccess + Nginx: server_tokens off;',
            "CWE-538": '<FilesMatch "^\\.(env|git)"> Require all denied </FilesMatch>  # .htaccess',
            "CWE-614": "@ini_set('session.cookie_httponly', 1); @ini_set('session.cookie_secure', 1);  // wp-config.php",
            "CWE-352": "wp_nonce_field('gs_form_action', '_wpnonce');  // Verify with check_admin_referer()",
        },
        "laravel": {
            "CWE-319": "$response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');  // Laravel Middleware",
            "CWE-693": "$response->headers->set('Content-Security-Policy', \"default-src 'self'; object-src 'none'\");  // SecurityHeaders Middleware",
            "CWE-1021": "$response->headers->set('X-Frame-Options', 'SAMEORIGIN');  // SecurityHeaders Middleware",
            "CWE-16": "$response->headers->set('X-Content-Type-Options', 'nosniff');  // SecurityHeaders Middleware",
            "CWE-200": "header_remove('X-Powered-By');  // Laravel public/index.php + expose_php = Off in php.ini",
            "CWE-614": "'http_only' => true, 'secure' => true, 'same_site' => 'lax',  // config/session.php",
            "CWE-352": "@csrf  {{-- Include inside every Laravel <form method='POST'> --}}  // VerifyCsrfToken",
            "CWE-942": "'allowed_origins' => ['https://__DOMAIN__'], 'supports_credentials' => true,  // config/cors.php",
        },
        "django": {
            "CWE-319": "SECURE_HSTS_SECONDS = 31536000; SECURE_HSTS_INCLUDE_SUBDOMAINS = True; SECURE_SSL_REDIRECT = True  # settings.py",
            "CWE-693": "CSP_DEFAULT_SRC = (\"'self'\",);  # django-csp in settings.py",
            "CWE-1021": "X_FRAME_OPTIONS = 'SAMEORIGIN'  # settings.py",
            "CWE-16": "SECURE_CONTENT_TYPE_NOSNIFF = True  # settings.py",
            "CWE-614": "SESSION_COOKIE_SECURE = True; SESSION_COOKIE_HTTPONLY = True; CSRF_COOKIE_SECURE = True  # settings.py",
            "CWE-352": "{% csrf_token %}  <!-- Inside every Django POST form -->",
            "CWE-942": "CORS_ALLOWED_ORIGINS = ['https://__DOMAIN__']; CORS_ALLOW_CREDENTIALS = True  # settings.py",
        },
        "nextjs": {
            "CWE-319": "{ key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains; preload' }  // next.config.ts headers()",
            "CWE-693": "{ key: 'Content-Security-Policy', value: \"default-src 'self'; object-src 'none'; frame-ancestors 'self'\" }  // next.config.ts",
            "CWE-1021": "{ key: 'X-Frame-Options', value: 'SAMEORIGIN' }  // next.config.ts headers()",
            "CWE-16": "{ key: 'X-Content-Type-Options', value: 'nosniff' }  // next.config.ts headers()",
            "CWE-200": "poweredByHeader: false,  // next.config.ts (hides X-Powered-By: Next.js)",
            "CWE-540": "productionBrowserSourceMaps: false,  // next.config.ts",
        },
        "nginx": {
            "CWE-319": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;  # Nginx',
            "CWE-693": 'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'self\'" always;  # Nginx',
            "CWE-1021": 'add_header X-Frame-Options "SAMEORIGIN" always;  # Nginx',
            "CWE-16": 'add_header X-Content-Type-Options "nosniff" always;  # Nginx',
            "CWE-200": "server_tokens off;  # Nginx http/server block",
            "CWE-538": "location ~ /\\.(env|git) { deny all; return 404; }  # Nginx",
            "CWE-540": "location ~* \\.map$ { deny all; return 404; }  # Nginx",
        },
    }

    @classmethod
    def detect(
        cls,
        resp_headers: Dict[str, str],
        raw_set_cookies: List[str],
        html_body: str = "",
    ) -> Dict[str, Any]:
        """Infers framework, web server, and edge proxy cleanly from passive response telemetry."""
        headers_low = {str(k).lower(): str(v) for k, v in (resp_headers or {}).items()}
        server = headers_low.get("server", "").lower()
        x_powered = headers_low.get("x-powered-by", "").lower()
        cookies_blob = " ".join(raw_set_cookies or []).lower()
        html_low = (html_body or "")[:65_536].lower()
        signals: List[str] = []

        edge_proxy = "none"
        if "cf-ray" in headers_low or "cloudflare" in server:
            edge_proxy = "cloudflare"
            signals.append("Edge: Cloudflare")
        elif "x-vercel-id" in headers_low or "vercel" in server:
            edge_proxy = "vercel"
            signals.append("Edge: Vercel")

        web_server = "unknown"
        for srv_key in ("nginx", "apache", "caddy", "iis"):
            if srv_key in server:
                web_server = srv_key
                signals.append(f"Server: {cls.SERVER_DISPLAY[srv_key]}")
                break
        if web_server == "unknown" and edge_proxy == "cloudflare":
            web_server = "cloudflare"

        primary_stack = "generic"
        if "/wp-content/" in html_low or "/wp-includes/" in html_low or "wordpress" in html_low:
            primary_stack = "wordpress"
            signals.append("App: WordPress")
        elif "laravel_session" in cookies_blob or ("xsrf-token" in cookies_blob and "php" in x_powered):
            primary_stack = "laravel"
            signals.append("App: Laravel")
        elif "/_next/static" in html_low or "__next_data__" in html_low or "next.js" in x_powered:
            primary_stack = "nextjs"
            signals.append("App: Next.js")
        elif "csrftoken" in cookies_blob or "csrfmiddlewaretoken" in html_low:
            primary_stack = "django"
            signals.append("App: Django")
        elif "cdn.shopify.com" in html_low or "x-shopify" in " ".join(headers_low.keys()):
            primary_stack = "shopify"
            signals.append("App: Shopify")
        elif "express" in x_powered:
            primary_stack = "express"
            signals.append("App: Node.js / Express")
        elif "php" in x_powered or "phpsessid" in cookies_blob:
            primary_stack = "php"
            signals.append("Runtime: PHP")
        elif "uvicorn" in server or "gunicorn" in server or "werkzeug" in server:
            primary_stack = "python"
            signals.append("Runtime: Python")

        display = cls.STACK_DISPLAY.get(primary_stack, "Custom Web App")
        srv_label = cls.SERVER_DISPLAY.get(web_server, "")
        if primary_stack == "generic" and srv_label:
            display = f"{srv_label} Web App"

        return {
            "primary_stack": primary_stack,
            "display_name": display,
            "web_server": web_server,
            "edge_proxy": edge_proxy,
            "signals_observed": signals[:5],
        }

    @classmethod
    def tailored_fix_for(
        cls,
        cwe: str,
        tech_stack: Optional[Dict[str, Any]],
        domain: str,
        default_fix: str,
    ) -> str:
        """Returns the exact copy-paste remediation for the detected framework or web server."""
        if not tech_stack or not cwe:
            return default_fix.replace("__DOMAIN__", domain)

        primary = str(tech_stack.get("primary_stack", "generic"))
        web_srv = str(tech_stack.get("web_server", "unknown"))

        # Check primary framework first (WordPress/PHP also checks Nginx when served behind Nginx)
        lookup_order = [primary]
        if primary == "php":
            lookup_order.append("wordpress")
        if web_srv == "nginx" and primary in {"generic", "wordpress", "php", "laravel", "python"}:
            lookup_order.append("nginx")
        elif web_srv == "apache":
            lookup_order.append("wordpress")

        for profile in lookup_order:
            table = cls._FIX_TABLE.get(profile)
            if table and cwe in table:
                snippet = table[cwe].replace("__DOMAIN__", domain)
                if tech_stack.get("edge_proxy") == "cloudflare" and cwe in {"CWE-319", "CWE-693", "CWE-1021", "CWE-16"}:
                    return f"{snippet}  (or enable 1-Click Cloud Shield in GrayStrike)"
                return snippet

        return default_fix.replace("__DOMAIN__", domain)

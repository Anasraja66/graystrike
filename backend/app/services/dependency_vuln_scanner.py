"""
Dependency Vulnerability Scanner (npm package.json & Python requirements.txt)
Parses project dependency manifests and checks declared versions against curated known CVE advisories.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple


class DependencyVulnScanner:
    """
    Deterministic dependency manifest scanner for npm (package.json) and pip (requirements.txt).
    """

    # Curated advisory table: ecosystem -> package -> (min_safe_version_tuple, safe_version_str, cve, cwe, severity, summary)
    ADVISORIES: Dict[str, Dict[str, Tuple[Tuple[int, ...], str, str, str, str, str]]] = {
        "npm": {
            "lodash": ((4, 17, 21), "4.17.21", "CVE-2021-23337", "CWE-78", "HIGH", "Command injection & prototype pollution in older lodash"),
            "minimist": ((1, 2, 6), "1.2.6", "CVE-2021-44906", "CWE-1321", "CRITICAL", "Prototype pollution in argument parser"),
            "express": ((4, 19, 2), "4.19.2", "CVE-2024-29041", "CWE-601", "MEDIUM", "Open redirect handling flaw in Express < 4.19.2"),
            "axios": ((1, 6, 0), "1.6.0", "CVE-2023-45857", "CWE-352", "HIGH", "Cross-site request forgery XSRF-TOKEN leakage"),
            "jsonwebtoken": ((9, 0, 0), "9.0.0", "CVE-2022-23529", "CWE-20", "HIGH", "Insecure secretOrPublicKey verification bypass"),
        },
        "pypi": {
            "django": ((4, 2, 11), "4.2.11", "CVE-2024-27351", "CWE-1333", "HIGH", "Regular expression DoS in Truncator"),
            "requests": ((2, 31, 0), "2.31.0", "CVE-2023-32681", "CWE-200", "MEDIUM", "Unintended leak of Proxy-Authorization header on redirect"),
            "pyyaml": ((6, 0, 1), "6.0.1", "CVE-2020-14343", "CWE-502", "CRITICAL", "Arbitrary code execution via full_load/unsafe YAML loader"),
            "pillow": ((10, 2, 0), "10.2.0", "CVE-2023-50447", "CWE-94", "HIGH", "Arbitrary code execution in ImageMath.eval"),
            "cryptography": ((42, 0, 0), "42.0.0", "CVE-2024-26130", "CWE-476", "HIGH", "NULL pointer dereference in PKCS12 parsing"),
        },
        "packagist": {
            "laravel/framework": ((10, 48, 4), "10.48.4", "CVE-2024-29291", "CWE-20", "HIGH", "Validation bypass on nested inputs in older Laravel releases"),
            "symfony/http-foundation": ((6, 4, 4), "6.4.4", "CVE-2024-24568", "CWE-601", "MEDIUM", "Request host/redirect validation weakness"),
            "guzzlehttp/guzzle": ((7, 8, 1), "7.8.1", "CVE-2022-31091", "CWE-200", "HIGH", "Authorization header forwarding on cross-origin redirect"),
            "monolog/monolog": ((3, 6, 0), "3.6.0", "CVE-2023-36000", "CWE-117", "MEDIUM", "Log injection risk with unescaped newline inputs"),
        },
        "go": {
            "golang.org/x/net": ((0, 23, 0), "0.23.0", "CVE-2023-45288", "CWE-400", "HIGH", "HTTP/2 CONTINUATION flood denial of service"),
            "golang.org/x/crypto": ((0, 21, 0), "0.21.0", "CVE-2023-48795", "CWE-354", "MEDIUM", "SSH prefix truncation (Terrapin) weakness"),
            "github.com/gin-gonic/gin": ((1, 9, 1), "1.9.1", "CVE-2023-29401", "CWE-22", "MEDIUM", "Filename traversal risk in uploaded file handling"),
        },
    }

    _REMEDIATION_TEMPLATES: Dict[str, str] = {
        "npm": "npm install {pkg}@^{ver}",
        "pypi": 'pip install "{pkg}>={ver}"',
        "packagist": "composer require {pkg}:^{ver}",
        "go": "go get {pkg}@v{ver}",
    }

    @staticmethod
    def _parse_version(raw_ver: str) -> Optional[Tuple[int, ...]]:
        """Extracts leading numeric version tuple (major, minor, patch) from range specs like ^4.17.15 or ==2.28.1."""
        match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(raw_ver or ""))
        if not match:
            return None
        major = int(match.group(1))
        minor = int(match.group(2) or 0)
        patch = int(match.group(3) or 0)
        return (major, minor, patch)

    def scan_package_json(self, content: str) -> Dict[str, Any]:
        """Parses package.json string and checks dependencies + devDependencies."""
        try:
            manifest = json.loads(content)
        except json.JSONDecodeError as exc:
            return {"status": "INVALID_MANIFEST", "ecosystem": "npm", "error": f"Invalid package.json JSON: {exc}", "findings": []}

        deps: Dict[str, str] = {}
        for section in ("dependencies", "devDependencies"):
            sec_val = manifest.get(section)
            if isinstance(sec_val, dict):
                deps.update(sec_val)

        return self._evaluate_packages("npm", deps)

    def scan_requirements_txt(self, content: str) -> Dict[str, Any]:
        """Parses requirements.txt lines (e.g. django==4.1.0, requests>=2.25.0)."""
        deps: Dict[str, str] = {}
        for raw_line in content.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|<=|>=|~=|<|>)?\s*([^\s;]+)?", line)
            if match:
                pkg = match.group(1).lower()
                ver = match.group(2) or ""
                deps[pkg] = ver

        return self._evaluate_packages("pypi", deps)

    def scan_composer_json(self, content: str) -> Dict[str, Any]:
        """Parses PHP/Laravel composer.json and checks require + require-dev versions."""
        try:
            manifest = json.loads(content)
        except json.JSONDecodeError as exc:
            return {"status": "INVALID_MANIFEST", "ecosystem": "packagist", "error": f"Invalid composer.json JSON: {exc}", "findings": []}

        deps: Dict[str, str] = {}
        for section in ("require", "require-dev"):
            sec_val = manifest.get(section)
            if isinstance(sec_val, dict):
                for pkg, ver in sec_val.items():
                    if str(pkg).lower() != "php" and not str(pkg).lower().startswith("ext-"):
                        deps[str(pkg)] = str(ver)

        return self._evaluate_packages("packagist", deps)

    def scan_go_mod(self, content: str) -> Dict[str, Any]:
        """Parses Go go.mod require entries (single-line or parenthesized blocks)."""
        deps: Dict[str, str] = {}
        for raw_line in content.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line or line in {"(", ")"} or line.startswith(("module ", "go ")):
                continue
            cleaned = line[len("require "):].strip() if line.startswith("require ") else line
            match = re.match(r"^([A-Za-z0-9_.\-/]+)\s+v?(\d+\.\d+(?:\.\d+)?[^\s]*)", cleaned)
            if match:
                deps[match.group(1)] = match.group(2)

        return self._evaluate_packages("go", deps)

    def _evaluate_packages(self, ecosystem: str, deps: Dict[str, str]) -> Dict[str, Any]:
        advisories = self.ADVISORIES.get(ecosystem, {})
        findings: List[Dict[str, Any]] = []

        for pkg_name, ver_spec in deps.items():
            norm_name = pkg_name.lower()
            if norm_name not in advisories:
                continue
            min_safe_tuple, safe_str, cve, cwe, severity, summary = advisories[norm_name]
            parsed = self._parse_version(ver_spec)
            if parsed is None:
                continue

            if parsed < min_safe_tuple:
                cmd_template = self._REMEDIATION_TEMPLATES.get(ecosystem, "update {pkg} to {ver}")
                remediation_cmd = cmd_template.format(pkg=pkg_name, ver=safe_str)
                findings.append({
                    "ecosystem": ecosystem,
                    "package": pkg_name,
                    "installed_version": ver_spec,
                    "safe_version": safe_str,
                    "cve": cve,
                    "cwe": cwe,
                    "severity": severity,
                    "summary": summary,
                    "remediation_command": remediation_cmd,
                })

        return {
            "status": "VULNERABILITIES_FOUND" if findings else "CLEAN",
            "ecosystem": ecosystem,
            "packages_scanned": len(deps),
            "vulnerable_count": len(findings),
            "findings": findings,
        }


dependency_vuln_scanner = DependencyVulnScanner()

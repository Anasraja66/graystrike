"""
Threat Intelligence & High-Entropy Secret Scanner
Intercepts leaked API keys, tokens, and credentials in source code and cloud configurations
"""

import re
import math
from typing import Dict, Any, List


class ThreatIntelSecretScanner:
    """
    Scans codebases and PR diffs for high-entropy secrets and credential leaks.
    """

    PATTERNS = {
        "OPENAI_API_KEY": r"\bsk-[a-zA-Z0-9]{20,48}\b",
        "AWS_ACCESS_KEY_ID": r"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b",
        "GITHUB_PAT": r"\bghp_[a-zA-Z0-9]{36}\b",
        "GENERIC_SECRET_ASSIGNMENT": r"(?i)(api_key|secret_key|auth_token|password)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{16,}['\"]",
        "JWT_TOKEN": r"\beyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b"
    }

    @staticmethod
    def shannon_entropy(data: str) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        for x in set(data):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy

    def scan_content(self, content: str) -> Dict[str, Any]:
        leaks = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            for secret_type, pattern in self.PATTERNS.items():
                matches = re.finditer(pattern, line)
                for match in matches:
                    matched_str = match.group(0)
                    entropy = self.shannon_entropy(matched_str)
                    leaks.append({
                        "line_number": idx,
                        "type": secret_type,
                        "masked_token": matched_str[:4] + "..." + matched_str[-4:] if len(matched_str) > 8 else "***",
                        "entropy": round(entropy, 2),
                        "severity": "CRITICAL"
                    })

        return {
            "has_secrets": len(leaks) > 0,
            "secret_count": len(leaks),
            "findings": leaks,
            "status": "BLOCKED" if leaks else "CLEAN"
        }

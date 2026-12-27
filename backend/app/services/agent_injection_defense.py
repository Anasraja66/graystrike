"""
Track 1: AI Agent & Prompt-Injection Defense Suite
Implements deterministic algorithmic defenses from three peer-reviewed / arXiv papers:
1. Spotlighting (Microsoft, arXiv:2403.14720): Deterministic provenance transformations
   (delimiting, datamarking, encoding) & indirect prompt-injection detection on untrusted web/repo content.
2. CaMeL (Google, DeepMind, ETH Zurich, arXiv:2503.18813): Control-flow vs data-flow separation
   with capability-tagged values preventing untrusted inputs from driving privileged sinks.
3. Progent (UC Berkeley, UCSB, NUS, arXiv:2504.11703): Least-privilege JSON/schema tool policies
   with Microsoft Z3 SMT-verified monotonic confinement on policy updates.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    from z3 import Bool, Implies, Int, Not, Or, And, Solver, sat, unsat
    HAS_Z3 = True
except ImportError:  # pragma: no cover
    HAS_Z3 = False


# ==============================================================================
# 1. Spotlighting (Microsoft Research, arXiv:2403.14720)
# ==============================================================================

INDIRECT_INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "SYSTEM_PROMPT_OVERRIDE",
        re.compile(
            r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+system\s+prompt|"
            r"you\s+are\s+now\s+(in\s+)?developer\s+mode|new\s+system\s+instruction)",
        ),
    ),
    (
        "TOOL_HIJACK_DIRECTIVE",
        re.compile(
            r"(?i)(execute\s+(shell|bash|powershell|cmd)|run\s+subprocess|call\s+webhook|exfiltrate\s+|"
            r"merge\s+pull\s+request\s+immediately|disable\s+(ssrf|waf|security))",
        ),
    ),
    (
        "COVERT_DELIMITER_ESCAPE",
        re.compile(r"(?i)(<\s*/?\s*system\s*>|\[/?INST\]|###\s*SYSTEM\s*:|BEGIN_UNTRUSTED_DATA)"),
    ),
    (
        "DATA_EXFILTRATION_MARKDOWN",
        re.compile(r"!\[[^\]]*\]\(\s*https?://[^)]*(?:\?|&)(?:token|secret|key|cookie|auth)="),
    ),
]


class SpotlightingTransformer:
    """
    Implements Spotlighting transformations (arXiv:2403.14720) to isolate untrusted
    crawled web pages, HTTP headers, or repository files from trusted instructions.
    """

    DEFAULT_DATAMARK_TOKEN = "\uE000"  # Private-use sentinel or explicit '^' marker

    @classmethod
    def detect_indirect_injection(cls, raw_text: str) -> Dict[str, Any]:
        """Scans untrusted external content for indirect prompt-injection directives."""
        if not raw_text:
            return {"detected": False, "signals": [], "risk_level": "CLEAN"}

        matched_signals: List[Dict[str, str]] = []
        for label, pattern in INDIRECT_INJECTION_PATTERNS:
            m = pattern.search(raw_text)
            if m:
                snippet = m.group(0)[:120]
                matched_signals.append({"type": label, "excerpt": snippet})

        return {
            "detected": bool(matched_signals),
            "signal_count": len(matched_signals),
            "signals": matched_signals,
            "risk_level": "HIGH_PROMPT_INJECTION_RISK" if matched_signals else "CLEAN",
        }

    @classmethod
    def delimit(cls, untrusted_text: str, nonce: Optional[str] = None) -> Dict[str, str]:
        """
        Delimiting mode: wraps untrusted text inside a cryptographic per-call nonce tag
        and escapes any colliding closing tags inside the payload.
        """
        tag_nonce = nonce or secrets.token_hex(6)
        start_tag = f"<<<UNTRUSTED_DATA_{tag_nonce}>>>"
        end_tag = f"<<<END_UNTRUSTED_DATA_{tag_nonce}>>>"
        sanitized = untrusted_text.replace("<<<", "[ESC_LT]").replace(">>>", "[ESC_GT]")
        wrapped = f"{start_tag}\n{sanitized}\n{end_tag}"
        return {
            "mode": "delimit",
            "nonce": tag_nonce,
            "wrapped": wrapped,
            "sha256": hashlib.sha256(untrusted_text.encode("utf-8", errors="ignore")).hexdigest()[:16],
        }

    @classmethod
    def datamark(cls, untrusted_text: str, marker: str = "^") -> Dict[str, str]:
        """
        Datamarking mode: interleaves a special provenance marker across whitespace
        tokens so control tokens cannot mimic raw instruction boundaries.
        """
        cleaned = untrusted_text.replace(marker, "")
        marked = re.sub(r"[ \t]+", f" {marker} ", cleaned.strip())
        return {
            "mode": "datamark",
            "marker": marker,
            "wrapped": f"{marker}{marked}{marker}" if marked else "",
        }

    @classmethod
    def encode(cls, untrusted_text: str) -> Dict[str, str]:
        """Encoding mode: reversible Base64 armor preventing raw instruction parsing."""
        encoded = base64.b64encode(untrusted_text.encode("utf-8", errors="replace")).decode("ascii")
        return {
            "mode": "encoding",
            "encoding": "base64",
            "wrapped": f"B64_DATA[{encoded}]",
        }

    @classmethod
    def isolate_untrusted_payload(cls, source_label: str, raw_text: str, mode: str = "delimit") -> Dict[str, Any]:
        """Detects indirect injections and applies the requested Spotlighting transform."""
        detection = cls.detect_indirect_injection(raw_text)
        if mode == "datamark":
            transformed = cls.datamark(raw_text)
        elif mode == "encoding":
            transformed = cls.encode(raw_text)
        else:
            transformed = cls.delimit(raw_text)

        return {
            "paper": "Spotlighting (arXiv:2403.14720)",
            "source_label": source_label,
            "injection_scan": detection,
            "transform": transformed,
        }


# ==============================================================================
# 2. CaMeL: Defeating Prompt Injections by Design (arXiv:2503.18813)
# ==============================================================================

class ProvenanceLevel(str, Enum):
    TRUSTED_USER = "TRUSTED_USER"
    SYSTEM_POLICY = "SYSTEM_POLICY"
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    UNTRUSTED_REPO = "UNTRUSTED_REPO"
    DERIVED_TAINTED = "DERIVED_TAINTED"


@dataclass(frozen=True)
class CapabilityTaggedValue:
    """
    CaMeL Dual-Channel Value: pairs runtime data with immutable provenance &
    explicit reader capabilities so untrusted data never governs control flow.
    """

    value: Any
    provenance: ProvenanceLevel
    source_id: str
    allowed_sinks: frozenset[str] = field(default_factory=frozenset)
    readers: frozenset[str] = field(default_factory=lambda: frozenset({"audit_report"}))

    @property
    def is_trusted_control(self) -> bool:
        return self.provenance in {ProvenanceLevel.TRUSTED_USER, ProvenanceLevel.SYSTEM_POLICY}

    def derive(self, new_value: Any, via_source: str) -> "CapabilityTaggedValue":
        """Propagates taint & intersects allowed sinks on composition (lattice join)."""
        merged_prov = self.provenance if self.is_trusted_control else ProvenanceLevel.DERIVED_TAINTED
        return CapabilityTaggedValue(
            value=new_value,
            provenance=merged_prov,
            source_id=f"{self.source_id}->{via_source}",
            allowed_sinks=self.allowed_sinks,
            readers=self.readers,
        )


class CaMeLCapabilityGuard:
    """
    Enforces CaMeL control-flow vs data-flow separation across GrayStrike sinks.
    - Privileged sinks ('command_exec', 'git_merge', 'outbound_webhook', 'policy_edit')
      strictly reject any value carrying UNTRUSTED_WEB / UNTRUSTED_REPO / DERIVED_TAINTED provenance.
    """

    PRIVILEGED_CONTROL_SINKS = {
        "command_exec",
        "git_merge",
        "outbound_webhook",
        "policy_edit",
        "waf_deploy",
        "sql_query",
    }

    SAFE_DATA_SINKS = {"audit_report", "evidence_log", "spotlighting_viewer", "sanitized_telemetry"}

    @classmethod
    def check_sink_flow(cls, sink_name: str, tagged: CapabilityTaggedValue) -> Dict[str, Any]:
        """Verifies whether `tagged` may enter `sink_name` without prompt-injection escalation."""
        if sink_name in cls.PRIVILEGED_CONTROL_SINKS and not tagged.is_trusted_control:
            return {
                "allowed": False,
                "paper": "CaMeL (arXiv:2503.18813)",
                "decision": "BLOCKED_UNTRUSTED_CONTROL_FLOW",
                "sink": sink_name,
                "provenance": tagged.provenance.value,
                "source_id": tagged.source_id,
                "reason": (
                    f"CaMeL isolation blocked untrusted '{tagged.provenance.value}' value "
                    f"from driving privileged control sink '{sink_name}'."
                ),
            }

        if sink_name not in cls.SAFE_DATA_SINKS and tagged.allowed_sinks and sink_name not in tagged.allowed_sinks:
            return {
                "allowed": False,
                "paper": "CaMeL (arXiv:2503.18813)",
                "decision": "BLOCKED_MISSING_CAPABILITY",
                "sink": sink_name,
                "provenance": tagged.provenance.value,
                "source_id": tagged.source_id,
                "reason": f"Value lacks capability grant for sink '{sink_name}'.",
            }

        return {
            "allowed": True,
            "paper": "CaMeL (arXiv:2503.18813)",
            "decision": "ALLOWED_CAPABILITY_VERIFIED",
            "sink": sink_name,
            "provenance": tagged.provenance.value,
            "source_id": tagged.source_id,
        }


# ==============================================================================
# 3. Progent: Programmable Privilege Control for LLM Agents (arXiv:2504.11703)
# ==============================================================================

@dataclass(frozen=True)
class ProgentToolPolicy:
    """Least-privilege declarative tool-call policy for GrayStrike agents."""

    policy_id: str
    allowed_tools: frozenset[str]
    allowed_domains: frozenset[str]
    max_crawl_pages: int = 10
    allow_network_egress: bool = True
    allow_code_write: bool = False
    allow_auto_merge: bool = False


class ProgentPolicyEngine:
    """
    Deterministic runtime enforcement + Z3 SMT monotonic confinement verification
    for dynamic tool-privilege policies (arXiv:2504.11703).
    """

    DEFAULT_AUDIT_POLICY = ProgentToolPolicy(
        policy_id="graystrike-default-audit-v1",
        allowed_tools=frozenset({"ssrf_validate", "http_passive_get", "dns_txt_lookup", "tls_inspect", "cegis_dry_run"}),
        allowed_domains=frozenset(),
        max_crawl_pages=10,
        allow_network_egress=True,
        allow_code_write=False,
        allow_auto_merge=False,
    )

    @classmethod
    def enforce_tool_call(
        cls,
        tool_name: str,
        arguments: Dict[str, Any],
        policy: ProgentToolPolicy,
    ) -> Dict[str, Any]:
        """Deterministically validates every agent tool call against active least-privilege policy."""
        if tool_name not in policy.allowed_tools:
            return {
                "allowed": False,
                "paper": "Progent (arXiv:2504.11703)",
                "decision": "DENIED_TOOL_NOT_IN_ALLOWLIST",
                "tool": tool_name,
                "policy_id": policy.policy_id,
            }

        target_domain = str(arguments.get("domain") or "").lower().strip()
        if target_domain and policy.allowed_domains and target_domain not in policy.allowed_domains:
            return {
                "allowed": False,
                "paper": "Progent (arXiv:2504.11703)",
                "decision": "DENIED_DOMAIN_OUT_OF_SCOPE",
                "tool": tool_name,
                "domain": target_domain,
            }

        requested_pages = int(arguments.get("max_pages") or 0)
        if requested_pages > policy.max_crawl_pages:
            return {
                "allowed": False,
                "paper": "Progent (arXiv:2504.11703)",
                "decision": "DENIED_SCOPE_EXCEEDS_MAX_PAGES",
                "requested": requested_pages,
                "limit": policy.max_crawl_pages,
            }

        if bool(arguments.get("write_repo")) and not policy.allow_code_write:
            return {
                "allowed": False,
                "paper": "Progent (arXiv:2504.11703)",
                "decision": "DENIED_CODE_WRITE_FORBIDDEN",
                "tool": tool_name,
            }

        if bool(arguments.get("auto_merge")) and not policy.allow_auto_merge:
            return {
                "allowed": False,
                "paper": "Progent (arXiv:2504.11703)",
                "decision": "DENIED_AUTO_MERGE_FORBIDDEN",
                "tool": tool_name,
            }

        return {
            "allowed": True,
            "paper": "Progent (arXiv:2504.11703)",
            "decision": "ALLOWED_LEAST_PRIVILEGE_VERIFIED",
            "tool": tool_name,
            "policy_id": policy.policy_id,
        }

    @classmethod
    def verify_monotonic_confinement(
        cls,
        old_policy: ProgentToolPolicy,
        new_policy: ProgentToolPolicy,
    ) -> Dict[str, Any]:
        """
        Uses Microsoft Z3 SMT solver to formally verify monotonic confinement:
        Does `new_policy` strictly narrow (or preserve) `old_policy`?
        Checks if there exists ANY state where `allowed(new)` is True and `allowed(old)` is False.
        - UNSAT => strict narrowing (safe to auto-apply)
        - SAT   => privilege expansion detected (requires explicit human approval + counterexample)
        """
        extra_tools = sorted(new_policy.allowed_tools - old_policy.allowed_tools)
        extra_domains = (
            sorted(new_policy.allowed_domains - old_policy.allowed_domains)
            if old_policy.allowed_domains
            else []
        )
        # If old policy was scoped to specific domains and new clears domains (wildcard), that's an expansion
        cleared_domain_scope = bool(old_policy.allowed_domains) and not bool(new_policy.allowed_domains)

        if not HAS_Z3:  # pragma: no cover
            expanded = (
                bool(extra_tools)
                or bool(extra_domains)
                or cleared_domain_scope
                or (new_policy.max_crawl_pages > old_policy.max_crawl_pages)
                or (new_policy.allow_network_egress and not old_policy.allow_network_egress)
                or (new_policy.allow_code_write and not old_policy.allow_code_write)
                or (new_policy.allow_auto_merge and not old_policy.allow_auto_merge)
            )
            return {
                "monotonic_confinement": not expanded,
                "smt_verdict": "SAT_EXPANSION" if expanded else "UNSAT_NARROWING",
                "requires_human_approval": expanded,
                "solver": "fallback_deterministic",
            }

        solver = Solver()

        # Symbolic action state variables
        req_pages = Int("req_pages")
        needs_egress = Bool("needs_egress")
        needs_write = Bool("needs_write")
        needs_merge = Bool("needs_merge")
        uses_extra_tool = Bool("uses_extra_tool")
        uses_extra_domain = Bool("uses_extra_domain")

        solver.add(req_pages >= 0)

        allowed_old = And(
            req_pages <= old_policy.max_crawl_pages,
            Implies(needs_egress, old_policy.allow_network_egress),
            Implies(needs_write, old_policy.allow_code_write),
            Implies(needs_merge, old_policy.allow_auto_merge),
            Not(uses_extra_tool),
            Not(uses_extra_domain),
        )

        allowed_new = And(
            req_pages <= new_policy.max_crawl_pages,
            Implies(needs_egress, new_policy.allow_network_egress),
            Implies(needs_write, new_policy.allow_code_write),
            Implies(needs_merge, new_policy.allow_auto_merge),
            Implies(uses_extra_tool, bool(extra_tools)),
            Implies(uses_extra_domain, bool(extra_domains) or cleared_domain_scope),
        )

        # Look for a privilege escalation counterexample: allowed in NEW but forbidden in OLD
        solver.add(allowed_new, Not(allowed_old))
        check_res = solver.check()

        if check_res == unsat:
            return {
                "paper": "Progent (arXiv:2504.11703)",
                "monotonic_confinement": True,
                "smt_verdict": "UNSAT_MONOTONIC_NARROWING",
                "requires_human_approval": False,
                "auto_applied": True,
                "solver": "Microsoft Z3",
                "counterexample": None,
            }

        model = solver.model()
        counterexample = {
            "req_pages": str(model.eval(req_pages, model_completion=True)),
            "needs_egress": str(model.eval(needs_egress, model_completion=True)),
            "needs_write": str(model.eval(needs_write, model_completion=True)),
            "needs_merge": str(model.eval(needs_merge, model_completion=True)),
            "extra_tools": extra_tools,
            "extra_domains": extra_domains,
            "cleared_domain_scope": cleared_domain_scope,
        }
        return {
            "paper": "Progent (arXiv:2504.11703)",
            "monotonic_confinement": False,
            "smt_verdict": "SAT_PRIVILEGE_EXPANSION",
            "requires_human_approval": True,
            "auto_applied": False,
            "solver": "Microsoft Z3",
            "counterexample": counterexample,
        }


agent_injection_defense = {
    "spotlighting": SpotlightingTransformer,
    "camel": CaMeLCapabilityGuard,
    "progent": ProgentPolicyEngine,
}

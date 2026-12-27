"""
Track 2: Web Application Information Flow Control (IFC) & Taint Defense Engine
Implements core protection algorithms from four USENIX Security papers:
1. Nemesis (USENIX Security): Authentication & access-control information flow tracking
   to flag unguarded privileged operations and IDOR / privilege-escalation paths.
2. SIF (USENIX Security): Confidentiality & Integrity security-label lattice checking
   (LOW_UNTRUSTED -> ENDORSED -> HIGH_TRUSTED; PUBLIC -> SECRET_PII) before sinks.
3. Taint-Enhanced Policy Enforcement (USENIX Security): Joint principal-authorization +
   argument-taint policy enforcement blocking injection even from authenticated callers.
4. Dynamic Data Flow Analysis with Static Pre-Pass (USENIX Security): Static pruning of
   provably constant/parameterized paths to minimize runtime taint-tracking overhead.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple


# ==============================================================================
# 1. SIF Confidentiality & Integrity Lattice (USENIX Security)
# ==============================================================================

class IntegrityLevel(IntEnum):
    LOW_UNTRUSTED = 0
    ENDORSED_SANITIZED = 1
    HIGH_TRUSTED = 2


class ConfidentialityLevel(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    SECRET_PII = 2


@dataclass(frozen=True)
class SIFLabel:
    integrity: IntegrityLevel
    confidentiality: ConfidentialityLevel

    def join(self, other: "SIFLabel") -> "SIFLabel":
        """Lattice join: minimum integrity (taint wins), maximum confidentiality (secret wins)."""
        return SIFLabel(
            integrity=IntegrityLevel(min(int(self.integrity), int(other.integrity))),
            confidentiality=ConfidentialityLevel(max(int(self.confidentiality), int(other.confidentiality))),
        )


class SIFLatticeVerifier:
    """
    Verifies Confidentiality & Integrity non-interference rules before sensitive sinks
    (DB, Shell, HTML response, Public logs).
    """

    SINK_REQUIREMENTS: Dict[str, SIFLabel] = {
        "sql_sink": SIFLabel(IntegrityLevel.ENDORSED_SANITIZED, ConfidentialityLevel.INTERNAL),
        "command_sink": SIFLabel(IntegrityLevel.HIGH_TRUSTED, ConfidentialityLevel.INTERNAL),
        "html_sink": SIFLabel(IntegrityLevel.ENDORSED_SANITIZED, ConfidentialityLevel.PUBLIC),
        "public_response": SIFLabel(IntegrityLevel.LOW_UNTRUSTED, ConfidentialityLevel.PUBLIC),
    }

    @classmethod
    def check_flow(cls, source_label: SIFLabel, sink_name: str) -> Dict[str, Any]:
        req = cls.SINK_REQUIREMENTS.get(sink_name)
        if not req:
            return {"allowed": True, "sink": sink_name, "reason": "No SIF lattice constraint registered."}

        integrity_ok = source_label.integrity >= req.integrity
        confidentiality_ok = source_label.confidentiality <= req.confidentiality

        violations: List[str] = []
        if not integrity_ok:
            violations.append(
                f"Integrity violation: source '{source_label.integrity.name}' < required '{req.integrity.name}'"
            )
        if not confidentiality_ok:
            violations.append(
                f"Confidentiality leak: source '{source_label.confidentiality.name}' > sink max '{req.confidentiality.name}'"
            )

        return {
            "paper": "SIF (USENIX Security)",
            "allowed": integrity_ok and confidentiality_ok,
            "sink": sink_name,
            "source_integrity": source_label.integrity.name,
            "source_confidentiality": source_label.confidentiality.name,
            "violations": violations,
        }


# ==============================================================================
# 2. Nemesis: Auth & Access Control Flow Tracker (USENIX Security)
# ==============================================================================

SENSITIVE_STATE_SINKS = re.compile(
    r"(?i)(db\.(execute|query|delete|update)|\.destroy\(|\.save\(|exec\(|execSync\(|subprocess\.|"
    r"role\s*=|is_admin\s*=|DELETE\s+FROM|UPDATE\s+\w+\s+SET)",
)
AUTH_GUARD_PATTERNS = re.compile(
    r"(?i)(requireAuth|require_authenticated|isAuthenticated|verifyJWT|jwt\.decode|"
    r"Depends\(require_|authorize\(|checkOwnership|owner_org_id\s*==|user\.id\s*==)",
)
DIRECT_OBJECT_REF_PATTERN = re.compile(
    r"(?i)(req\.params\.(id|userId|accountId|orgId)|req\.query\.(id|userId)|request\.args\.get\(['\"]id['\"]\))",
)


class NemesisAuthFlowTracker:
    """
    Tracks authorization-critical information flows (USENIX Security 'Nemesis'):
    Verifies that state-changing / privileged operations are dominated by explicit
    authentication AND object-ownership checks.
    """

    @classmethod
    def analyze_snippet(cls, code: str, endpoint_hint: str = "handler") -> Dict[str, Any]:
        lines = code.splitlines()
        has_auth_guard = bool(AUTH_GUARD_PATTERNS.search(code))
        auth_guard_lines = [i + 1 for i, ln in enumerate(lines) if AUTH_GUARD_PATTERNS.search(ln)]
        sink_lines = [i + 1 for i, ln in enumerate(lines) if SENSITIVE_STATE_SINKS.search(ln)]
        has_idor_ref = bool(DIRECT_OBJECT_REF_PATTERN.search(code))
        has_ownership_check = bool(
            re.search(r"(?i)(owner_?id|org_?id|user_?id)\s*(?:===|!==|==|!=)", code)
        )

        findings: List[Dict[str, Any]] = []
        for s_line in sink_lines:
            guarded_before_sink = any(g_line < s_line for g_line in auth_guard_lines)
            if not has_auth_guard or not guarded_before_sink:
                findings.append({
                    "cwe": "CWE-862",
                    "line": s_line,
                    "type": "MISSING_AUTH_GUARD_BEFORE_SINK",
                    "detail": f"Sensitive state sink at line {s_line} executes without a dominating auth check.",
                })
            elif has_idor_ref and not has_ownership_check:
                findings.append({
                    "cwe": "CWE-639",
                    "line": s_line,
                    "type": "UNVERIFIED_OBJECT_OWNERSHIP_IDOR",
                    "detail": f"Object identifier from request flows into sink at line {s_line} without ownership predicate.",
                })

        return {
            "paper": "Nemesis (USENIX Security)",
            "endpoint": endpoint_hint,
            "has_auth_guard": has_auth_guard,
            "has_ownership_check": has_ownership_check,
            "sensitive_sinks_found": len(sink_lines),
            "access_control_verified": len(findings) == 0,
            "findings": findings,
        }

    @classmethod
    def audit_discovered_endpoints(cls, endpoints: List[str], unauthenticated_responses: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        """Evaluates discovered HTTP routes for Nemesis-style unguarded privileged surface."""
        sensitive_prefixes = ("/admin", "/api/admin", "/api/users", "/api/billing", "/api/v1/projects", "/internal")
        exposed_routes: List[Dict[str, Any]] = []
        status_map = unauthenticated_responses or {}

        for ep in endpoints:
            lower_ep = ep.lower()
            if any(p in lower_ep for p in sensitive_prefixes):
                code = status_map.get(ep)
                if code is None or 200 <= code < 300:
                    exposed_routes.append({
                        "endpoint": ep,
                        "cwe": "CWE-862",
                        "status": "NEEDS_AUTH_FLOW_VERIFICATION" if code is None else "EXPOSED_WITHOUT_AUTH",
                    })

        return {
            "paper": "Nemesis (USENIX Security)",
            "checked_endpoints": len(endpoints),
            "flagged_privileged_routes": exposed_routes,
        }


# ==============================================================================
# 3. Taint-Enhanced Policy Enforcement (USENIX Security)
# ==============================================================================

TAINTED_PAYLOAD_PATTERNS = re.compile(
    r"(?i)('?\s*or\s+1\s*=\s*1|union\s+select|;\s*drop\s+table|\$\(|`[^`]+`|<\s*script\b|\.\./|\.\.\\)",
)


class TaintEnhancedPolicyEnforcer:
    """
    Combines principal authorization (RBAC) with dynamic argument trustworthiness.
    Even an authenticated admin caller is blocked if an argument carries active taint.
    """

    @classmethod
    def evaluate_request(
        cls,
        principal_role: str,
        required_roles: Tuple[str, ...],
        action: str,
        arguments: Dict[str, Any],
        endorsed_keys: Optional[set[str]] = None,
    ) -> Dict[str, Any]:
        role_ok = principal_role.lower() in {r.lower() for r in required_roles}
        endorsed = endorsed_keys or set()
        tainted_args: List[str] = []

        for key, val in arguments.items():
            if key in endorsed:
                continue
            val_str = str(val)
            if TAINTED_PAYLOAD_PATTERNS.search(val_str):
                tainted_args.append(key)

        allowed = role_ok and len(tainted_args) == 0
        decision = "ALLOW_TRUSTED_PRINCIPAL_AND_CLEAN_ARGS"
        if not role_ok:
            decision = "DENY_PRINCIPAL_NOT_AUTHORIZED"
        elif tainted_args:
            decision = "DENY_TAINTED_ARGUMENT_POLICY_VIOLATION"

        return {
            "paper": "Taint-Enhanced Policy Enforcement (USENIX Security)",
            "allowed": allowed,
            "decision": decision,
            "action": action,
            "principal_role": principal_role,
            "tainted_arguments": tainted_args,
        }


# ==============================================================================
# 4. Dynamic Data Flow Analysis with Static Pre-Pass (USENIX Security)
# ==============================================================================

class HybridDynamicTaintAnalyzer:
    """
    Applies a static AST pre-pass on Python/JS-like statements to identify provably
    constant/safe assignments (`static_safe_prune`) before applying runtime taint
    instrumentation to residual tainted paths.
    """

    SOURCE_TOKENS = ("req.query", "req.body", "req.params", "request.args", "request.json", "input(", "user_input")
    SINK_TOKENS = ("execute(", "query(", "exec(", "execSync(", "subprocess.", "render_template_string(", "res.send(")
    SANITIZER_TOKENS = ("escapeHtml(", "html.escape(", "path.basename(", "validate_url(", "parseInt(", "int(", "execFile(", "spawn(", "shell=False")

    @classmethod
    def analyze(cls, code: str) -> Dict[str, Any]:
        lines = [ln.strip() for ln in code.splitlines() if ln.strip() and not ln.strip().startswith(("#", "//"))]
        total_statements = len(lines)
        pruned_static_safe = 0
        runtime_monitored = 0
        tainted_vars: set[str] = set()
        tainted_sink_flows: List[Dict[str, Any]] = []

        # Attempt Python AST constant identification for bonus precision when valid Python
        py_constants: set[str] = set()
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            py_constants.add(tgt.id)
        except SyntaxError:
            pass

        for idx, stmt in enumerate(lines, start=1):
            is_source = any(src in stmt for src in cls.SOURCE_TOKENS)
            is_sanitized = any(san in stmt for san in cls.SANITIZER_TOKENS)
            is_sink = any(snk in stmt.replace("execFile(", "") for snk in cls.SINK_TOKENS)

            # Assignment tracking
            assign_match = re.match(r"^(?:const|let|var)?\s*([a-zA-Z_]\w*)\s*=\s*(.+)$", stmt)
            if assign_match:
                var_name, rhs = assign_match.group(1), assign_match.group(2)
                rhs_uses_tainted = any(re.search(rf"\b{re.escape(tv)}\b", rhs) for tv in tainted_vars)
                if (is_source or rhs_uses_tainted) and not is_sanitized:
                    tainted_vars.add(var_name)
                    runtime_monitored += 1
                elif var_name in py_constants or (not is_source and not rhs_uses_tainted):
                    pruned_static_safe += 1
                else:
                    runtime_monitored += 1
                continue

            if is_sink:
                uses_tainted_var = any(re.search(rf"\b{re.escape(tv)}\b", stmt) for tv in tainted_vars)
                parameterized_sql = "?" in stmt or "%s" in stmt
                # For res.send(...), only flag if a tainted source/variable appears inside res.send(...) itself
                res_send_match = re.search(r"res\.send\(([^)]*)\)", stmt)
                if "execFile(" in stmt and res_send_match:
                    inner_send = res_send_match.group(1)
                    send_tainted = any(src in inner_send for src in cls.SOURCE_TOKENS) or any(
                        re.search(rf"\b{re.escape(tv)}\b", inner_send) for tv in tainted_vars
                    )
                    if not send_tainted:
                        pruned_static_safe += 1
                        continue
                if (is_source or uses_tainted_var) and not is_sanitized and not parameterized_sql:
                    runtime_monitored += 1
                    tainted_sink_flows.append({
                        "line": idx,
                        "statement": stmt[:120],
                        "tainted_vars": sorted(tainted_vars),
                        "reason": "Untainted-free invariant violated: residual tainted variable reaches sensitive sink.",
                    })
                else:
                    pruned_static_safe += 1
            else:
                pruned_static_safe += 1

        pruned_ratio = round((pruned_static_safe / total_statements) * 100.0, 1) if total_statements else 100.0
        return {
            "paper": "Dynamic Data Flow Analysis with Static Pre-Pass (USENIX Security)",
            "total_statements": total_statements,
            "statically_pruned_safe": pruned_static_safe,
            "runtime_checks_retained": runtime_monitored,
            "instrumentation_reduction_pct": pruned_ratio,
            "tainted_variables": sorted(tainted_vars),
            "tainted_sink_flows": tainted_sink_flows,
            "clean": len(tainted_sink_flows) == 0,
        }


class WebIFCTaintEngine:
    """Unified facade combining Nemesis, SIF, Taint-Enhanced Policy, and Hybrid DTA."""

    @staticmethod
    def run_full_assessment(
        code: Optional[str] = None,
        endpoints: Optional[List[str]] = None,
        principal_role: str = "analyst",
        request_args: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        nemesis_ep = NemesisAuthFlowTracker.audit_discovered_endpoints(endpoints or [])
        nemesis_code = NemesisAuthFlowTracker.analyze_snippet(code or "") if code else None
        hybrid_dta = HybridDynamicTaintAnalyzer.analyze(code or "") if code else None
        taint_policy = TaintEnhancedPolicyEnforcer.evaluate_request(
            principal_role=principal_role,
            required_roles=("owner", "admin", "analyst", "developer", "secops_admin", "public"),
            action="run_security_audit",
            arguments=request_args or {},
        )

        # SIF check: untrusted source must not reach sql_sink directly
        sif_sample = SIFLatticeVerifier.check_flow(
            SIFLabel(
                IntegrityLevel.LOW_UNTRUSTED if (hybrid_dta and not hybrid_dta["clean"]) else IntegrityLevel.ENDORSED_SANITIZED,
                ConfidentialityLevel.INTERNAL,
            ),
            "sql_sink",
        )

        return {
            "nemesis_endpoints": nemesis_ep,
            "nemesis_code": nemesis_code,
            "hybrid_dta": hybrid_dta,
            "sif_lattice_check": sif_sample,
            "taint_enhanced_policy": taint_policy,
        }


web_ifc_taint_engine = WebIFCTaintEngine()

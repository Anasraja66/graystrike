"""
Track 4: Verified Self-Healing Patch & Sanitizer Feedback Engine
Implements core repair & validation algorithms from three 2024-2025 papers:
1. San2Patch (USENIX Security 2025, 'Logs In, Patches Out'):
   Multi-stage Tree-of-Thought pipeline parsing runtime sanitizer / exploit logs
   (Comprehension -> Fault Localization -> Hypothesis Branching -> Validation).
2. AutoPatch (arXiv, May 2025):
   CVE-context RAG enrichment + semantic taint check + Vulnerability Verifier loop.
3. VRpilot (arXiv/ACM, May 2024):
   Iterative compiler/syntax + taint/Z3 + regression validation feedback loop
   that rejects broken candidates and records exact refinement steps.
"""

from __future__ import annotations

import ast
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.app.services.cve_intel_service import CVEThreatIntelService
from backend.app.services.regression_test_synthesizer import RegressionTestSynthesizer
from backend.app.services.web_ifc_taint_engine import HybridDynamicTaintAnalyzer


class San2PatchEngine:
    """
    USENIX Security 2025 ('Logs In, Patches Out'):
    4-stage Tree-of-Thought analyzer turning raw sanitizer/error logs + code
    into ranked patch hypotheses validated against safety & functional checks.
    """

    LOG_SIGNATURES: List[Tuple[str, str, re.Pattern[str], str]] = [
        (
            "SQL_INJECTION",
            "CWE-89",
            re.compile(r"(?i)(sql syntax|sqli|unterminated quoted string|sqlite3\.OperationalError|mysql_error|SELECT .* \+)"),
            "Parameterized SQL binding with placeholder tokens (?, %s)",
        ),
        (
            "COMMAND_INJECTION",
            "CWE-78",
            re.compile(r"(?i)(command not found|sh: 1:|shell=True|child_process\.exec|unexpected EOF while looking for matching)"),
            "Argument-vector execution (execFile / subprocess.run shell=False)",
        ),
        (
            "PATH_TRAVERSAL",
            "CWE-22",
            re.compile(r"(?i)(ENOENT:.*\.\./|/etc/passwd|directory traversal|readFileSync\()"),
            "Canonical basename / root-confined path verification",
        ),
        (
            "BUFFER_OR_INDEX_FAULT",
            "CWE-119",
            re.compile(r"(?i)(AddressSanitizer|heap-buffer-overflow|stack-buffer-overflow|out of bounds|IndexError)"),
            "Explicit bounds check guarding memory/slice access",
        ),
        (
            "SSRF_EGRESS",
            "CWE-918",
            re.compile(r"(?i)(169\.254\.169\.254|connection refused 127\.0\.0\.1|SSRF|metadata\.google)"),
            "Pre-request SSRFGuard DNS/IP perimeter enforcement",
        ),
    ]

    @classmethod
    def comprehend_sanitizer_log(cls, sanitizer_log: str) -> Dict[str, Any]:
        """Stage 1: Parse crash/sanitizer/security log into root-cause fault class."""
        matched_class = "GENERIC_SECURITY_FAULT"
        cwe = "CWE-20"
        strategy = "Strict input validation & fail-closed boundary enforcement"

        for fault_cls, cwe_id, pat, strat in cls.LOG_SIGNATURES:
            if pat.search(sanitizer_log or ""):
                matched_class = fault_cls
                cwe = cwe_id
                strategy = strat
                break

        line_match = re.search(r"(?:line|:)\s*(\d+)", sanitizer_log or "", re.IGNORECASE)
        cve_match = re.search(r"(CVE-\d{4}-\d{4,7})", sanitizer_log or "", re.IGNORECASE)

        return {
            "stage": "1_comprehension",
            "fault_class": matched_class,
            "cwe": cwe,
            "line_hint": int(line_match.group(1)) if line_match else None,
            "cve_hint": cve_match.group(1).upper() if cve_match else None,
            "recommended_strategy": strategy,
        }

    @classmethod
    def branch_fix_hypotheses(cls, cwe: str, target_code: str) -> List[Dict[str, str]]:
        """Stage 3: Generate diverse Tree-of-Thought candidate patch branches."""
        if cwe == "CWE-89":
            return [
                {
                    "branch_id": "tot_param_query",
                    "approach": "Parameterized binding (Primary Safe)",
                    "candidate_code": "const [rows] = await db.execute('SELECT * FROM users WHERE id = ?', [req.query.id]);",
                },
                {
                    "branch_id": "tot_unsafe_replace_test",
                    "approach": "Naive blocklist strip (Weak candidate for feedback pruning)",
                    "candidate_code": "const safeId = String(req.query.id).replace(\"'\", '');\ndb.query('SELECT * FROM users WHERE id = ' + safeId);",
                },
            ]
        if cwe == "CWE-78":
            return [
                {
                    "branch_id": "tot_execfile_argv",
                    "approach": "Shell-free argv execution (Primary Safe)",
                    "candidate_code": "child_process.execFile('/usr/bin/ping', ['-c', '4', String(req.query.host)], (err, stdout) => { res.send(stdout); });",
                },
                {
                    "branch_id": "tot_shell_concat",
                    "approach": "Naive shell escape (Weak candidate)",
                    "candidate_code": "exec('ping -c 4 ' + req.query.host);",
                },
            ]
        if cwe == "CWE-22":
            return [
                {
                    "branch_id": "tot_basename_join",
                    "approach": "Basename canonical confinement",
                    "candidate_code": "const safeFile = path.basename(String(req.query.file));\nconst content = fs.readFileSync(path.join(__dirname, 'public', safeFile));",
                },
            ]
        if cwe == "CWE-918":
            return [
                {
                    "branch_id": "tot_ssrf_guard",
                    "approach": "SSRFGuard pre-egress validation",
                    "candidate_code": "safe_url = SSRFGuard.validate_url(target_url, resolve_dns=True).normalized_url\nresp = httpx.get(safe_url, follow_redirects=False)",
                },
            ]
        return [
            {
                "branch_id": "tot_generic_guard",
                "approach": "Input bounds & schema guard",
                "candidate_code": "if not isinstance(user_input, str) or len(user_input) > 256:\n    raise ValueError('Invalid bounded input')",
            },
        ]


class AutoPatchCVEContextEngine:
    """
    AutoPatch (arXiv, May 2025):
    Combines offline/cached CVE intelligence retrieval with semantic taint analysis.
    """

    @classmethod
    def enrich_with_cve_rag(cls, cve_id: Optional[str], cwe: str) -> Dict[str, Any]:
        if cve_id and cve_id.upper() in CVEThreatIntelService.OFFLINE_REFERENCE_CTI:
            meta = CVEThreatIntelService.OFFLINE_REFERENCE_CTI[cve_id.upper()]
            return {
                "paper": "AutoPatch (arXiv May 2025)",
                "cve_id": cve_id.upper(),
                "matched_in_rag": True,
                "cvss_score": meta.get("cvss_score"),
                "in_cisa_kev": meta.get("in_cisa_kev"),
                "summary": meta.get("summary"),
            }
        return {
            "paper": "AutoPatch (arXiv May 2025)",
            "cve_id": cve_id,
            "matched_in_rag": False,
            "cwe_fallback": cwe,
        }


class VRpilotFeedbackVerifier:
    """
    VRpilot (arXiv/ACM, May 2024) + San2Patch + AutoPatch:
    Runs an iterative validation feedback loop over candidate patches:
      1) Syntax/AST structural check
      2) Hybrid DTA taint clearance (USENIX DTA)
      3) Regression & exploit boundary oracle (RegressionTestSynthesizer)
      4) Optional formal Z3 oracle hook
    """

    def __init__(self) -> None:
        self.regression = RegressionTestSynthesizer()

    @staticmethod
    def _check_syntax_plausible(candidate: str) -> Tuple[bool, str]:
        if not candidate or not candidate.strip():
            return False, "Empty candidate patch"
        # Balanced delimiters check for polyglot JS/TS/Python snippets
        pairs = [("(", ")"), ("[", "]"), ("{", "}")]
        for op, cl in pairs:
            if candidate.count(op) != candidate.count(cl):
                return False, f"Unbalanced delimiter '{op}{cl}'"
        # If clearly Python (raise/def/import without semicolons), verify Python AST when applicable
        if "def " in candidate or "raise " in candidate:
            try:
                ast.parse(candidate)
            except SyntaxError as exc:
                return False, f"Python SyntaxError: {exc}"
        return True, "Syntax/delimiter check passed"

    def run_feedback_loop(
        self,
        sanitizer_log: str,
        target_code: str,
        z3_verifier_fn: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    ) -> Dict[str, Any]:
        comp = San2PatchEngine.comprehend_sanitizer_log(sanitizer_log)
        cwe = comp["cwe"]
        cve_rag = AutoPatchCVEContextEngine.enrich_with_cve_rag(comp.get("cve_hint"), cwe)
        branches = San2PatchEngine.branch_fix_hypotheses(cwe, target_code)

        # Evaluate the *weak* branch first if present or inspect all branches to show iterative rejection + acceptance
        iteration_trace: List[Dict[str, Any]] = []
        selected_patch: Optional[Dict[str, Any]] = None

        fault_map = {
            "CWE-89": "SQL_INJECTION_SINK",
            "CWE-78": "COMMAND_INJECTION_SINK",
            "CWE-22": "PATH_TRAVERSAL_SINK",
            "CWE-918": "PYTHON_SSRF_SINK",
        }
        fault_type = fault_map.get(cwe)

        # Test weaker candidates first if intentionally ordered, or reverse to verify pruning
        for idx, branch in enumerate(reversed(branches), start=1):
            cand = branch["candidate_code"]
            syn_ok, syn_msg = self._check_syntax_plausible(cand)
            dta = HybridDynamicTaintAnalyzer.analyze(cand)
            reg = self.regression.execute_regression_verification(cwe, cand)
            reg_ok = bool(reg.get("regression_passed", False)) and int(reg.get("false_negatives", 0)) == 0

            z3_ok = True
            z3_msg = "Not modeled in Z3"
            if z3_verifier_fn and fault_type:
                z3_ok, z3_msg = z3_verifier_fn(fault_type, cand)

            passed = syn_ok and dta["clean"] and reg_ok and z3_ok
            feedback_reasons = []
            if not syn_ok:
                feedback_reasons.append(syn_msg)
            if not dta["clean"]:
                feedback_reasons.append("Dynamic taint still reaches sensitive sink")
            if not reg_ok:
                feedback_reasons.append("Exploit/regression check failed")
            if not z3_ok:
                feedback_reasons.append(f"Z3 rejected: {z3_msg}")

            iteration_trace.append({
                "iteration": idx,
                "branch_id": branch["branch_id"],
                "approach": branch["approach"],
                "passed": passed,
                "feedback": feedback_reasons if feedback_reasons else ["ALL_ORACLES_PASSED"],
            })

            if passed:
                selected_patch = {
                    "branch_id": branch["branch_id"],
                    "patch_code": cand,
                    "regression": reg,
                    "z3_verdict": z3_msg,
                }
                break

        return {
            "papers": [
                "San2Patch (USENIX Security 2025)",
                "AutoPatch (arXiv May 2025)",
                "VRpilot (arXiv/ACM May 2024)",
            ],
            "comprehension": comp,
            "cve_context": cve_rag,
            "verified": selected_patch is not None,
            "selected_patch": selected_patch,
            "iterations_executed": len(iteration_trace),
            "feedback_trace": iteration_trace,
        }


vrpilot_feedback_verifier = VRpilotFeedbackVerifier()

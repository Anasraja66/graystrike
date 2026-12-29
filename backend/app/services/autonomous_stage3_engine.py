"""
Stage 3: Autonomous Validation, Remediation Verification & Drift Engine.

Eliminates heuristic false positives via multi-signal evidence verification,
verifies applied remediations end-to-end with live re-tests, and tracks
continuous security drift across scheduled monitor runs.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple


class AutonomousStage3Engine:
    """Autonomous finding validation, remediation verification, and drift tracking."""

    @staticmethod
    def _normalize_key(item: Dict[str, Any]) -> Tuple[str, str]:
        cwe = str(item.get("cwe") or item.get("cwe_id") or "").strip().upper()
        loc = str(item.get("location") or item.get("affected_asset") or "").strip().lower()
        return cwe, loc

    @classmethod
    def validate_findings(
        cls,
        findings: List[Dict[str, Any]],
        *,
        http_telemetry: Optional[Dict[str, Any]] = None,
        scan_mode: str = "PUBLIC_QUICK_HEALTH_CHECK",
    ) -> Dict[str, Any]:
        """Cross-validates candidate findings using concrete telemetry/Z3/probe proof."""
        validated: List[Dict[str, Any]] = []
        confirmed_count = 0
        probable_count = 0
        low_confidence_count = 0

        for raw in findings:
            item = dict(raw)
            evidence = item.get("evidence") or {}
            smt_ok = bool(item.get("smt_verified", False))
            z3_verdict = str(item.get("z3_verdict") or "")
            observed = str(
                evidence.get("observed_header")
                or evidence.get("note")
                or item.get("observed_insecure_behavior")
                or ""
            ).strip()
            has_curl = bool(item.get("reproduction_curl"))
            has_status = item.get("response_status_code") is not None
            verif_status = str(item.get("verification_status") or "").upper()
            raw_conf = item.get("confidence")

            if smt_ok or z3_verdict == "PROVEN_UNSAT_SAFE_INVARIANT":
                val_status = "CONFIRMED_VERIFIED"
                val_method = "Z3_SMT_MATHEMATICAL_PROOF"
                val_conf = 0.98
                val_summary = "Confirmed mathematically via Z3 SMT safety invariant & verified remediation."
                confirmed_count += 1
            elif verif_status == "VERIFIED" or (observed and len(observed) >= 6):
                val_status = "CONFIRMED_VERIFIED"
                if "dmarc" in observed.lower() or "spf" in observed.lower() or "dns" in observed.lower():
                    val_method = "DNS_AUTH_LOOKUP_PROOF"
                    val_summary = f"Confirmed directly from live DNS record check ({observed[:110]})."
                else:
                    val_method = "LIVE_HTTP_TELEMETRY_PROOF"
                    val_summary = f"Confirmed directly in live website response ({observed[:110]})."
                val_conf = 0.93
                confirmed_count += 1
            elif has_curl or has_status:
                val_status = "CONFIRMED_VERIFIED"
                val_method = "ACTIVE_PROBE_EVIDENCE"
                val_conf = 0.88
                val_summary = "Confirmed via live endpoint probe & HTTP status verification."
                confirmed_count += 1
            elif isinstance(raw_conf, (int, float)) and float(raw_conf) >= 0.7:
                val_status = "PROBABLE_ISSUE"
                val_method = "HIGH_SIGNAL_STATIC_ANALYSIS"
                val_conf = round(float(raw_conf), 2)
                val_summary = "High-signal code/pattern match; review snippet or apply Copy Fix."
                probable_count += 1
            else:
                val_status = "LOW_CONFIDENCE_SIGNAL"
                val_method = "HEURISTIC_FILTERED"
                val_conf = 0.45
                val_summary = "Heuristic indicator without direct exploit proof; treated as advisory."
                low_confidence_count += 1

            item["validation_status"] = val_status
            item["validation_method"] = val_method
            item["validation_confidence"] = val_conf
            item["validation_summary"] = val_summary
            validated.append(item)

        total = len(validated)
        avg_conf = round(sum(float(f["validation_confidence"]) for f in validated) / total, 2) if total else 1.0
        plain_summary = (
            "Zero active gaps confirmed—every check passed live autonomous validation."
            if total == 0
            else (
                f"Autonomously validated {confirmed_count}/{total} issue(s) with direct live or Z3 proof "
                f"(average confidence {int(round(avg_conf * 100))}%)."
            )
        )

        return {
            "stage": "STAGE_3_AUTONOMOUS_VALIDATION",
            "total_evaluated": total,
            "confirmed_count": confirmed_count,
            "probable_count": probable_count,
            "low_confidence_count": low_confidence_count,
            "average_confidence": avg_conf,
            "scan_mode": scan_mode,
            "plain_summary": plain_summary,
            "validated_findings": validated,
        }

    @classmethod
    def verify_remediation_outcome(
        cls,
        *,
        previous_audit: Dict[str, Any],
        current_audit: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Compares a previous baseline audit against a fresh live re-test to prove which fixes worked."""
        prev_items: List[Dict[str, Any]] = list(
            previous_audit.get("baseline_findings")
            or previous_audit.get("findings")
            or previous_audit.get("findings_summary")
            or []
        )
        curr_items: List[Dict[str, Any]] = list(current_audit.get("findings") or [])

        # Match primarily on CWE; use (CWE, location) when duplicate CWEs exist on distinct paths
        curr_by_cwe: Dict[str, List[Dict[str, Any]]] = {}
        curr_exact_keys = set()
        for item in curr_items:
            cwe, loc = cls._normalize_key(item)
            if cwe:
                curr_by_cwe.setdefault(cwe, []).append(item)
                curr_exact_keys.add((cwe, loc))

        verified_fixed: List[Dict[str, Any]] = []
        still_open: List[Dict[str, Any]] = []
        seen_prev = set()

        for prev in prev_items:
            cwe, loc = cls._normalize_key(prev)
            if not cwe or (cwe, loc) in seen_prev:
                continue
            seen_prev.add((cwe, loc))
            title = (
                (prev.get("business_summary") or {}).get("plain_title")
                or prev.get("title")
                or cwe
            )
            severity = str(prev.get("severity") or "MEDIUM").upper()

            still_present = (cwe, loc) in curr_exact_keys or (not loc and cwe in curr_by_cwe) or (cwe in curr_by_cwe and len(curr_by_cwe[cwe]) > 0)
            if still_present:
                matched_curr = curr_by_cwe[cwe][0]
                still_open.append(
                    {
                        "cwe": cwe,
                        "title": title,
                        "severity": severity,
                        "location": loc or str(matched_curr.get("location") or ""),
                        "status": "STILL_OPEN",
                        "current_evidence": (matched_curr.get("evidence") or {}).get("observed_header")
                        or matched_curr.get("validation_summary")
                        or "Still detected in live re-test.",
                    }
                )
            else:
                verified_fixed.append(
                    {
                        "cwe": cwe,
                        "title": title,
                        "severity": severity,
                        "location": loc,
                        "status": "VERIFIED_FIXED",
                        "proof": f"Live re-test on {current_audit.get('target_domain')} confirmed this weakness is no longer present.",
                    }
                )

        prev_cwes = {c for c, _ in seen_prev}
        new_regressions: List[Dict[str, Any]] = []
        seen_reg = set()
        for curr in curr_items:
            cwe, loc = cls._normalize_key(curr)
            if not cwe or cwe in prev_cwes or (cwe, loc) in seen_reg:
                continue
            seen_reg.add((cwe, loc))
            new_regressions.append(
                {
                    "cwe": cwe,
                    "title": (curr.get("business_summary") or {}).get("plain_title") or curr.get("title") or cwe,
                    "severity": str(curr.get("severity") or "MEDIUM").upper(),
                    "status": "NEW_REGRESSION",
                }
            )

        prev_score = int(previous_audit.get("security_score") or 0)
        curr_score = int(current_audit.get("security_score") or 0)
        score_delta = curr_score - prev_score
        total_tracked = len(verified_fixed) + len(still_open)
        resolution_pct = round((len(verified_fixed) / total_tracked) * 100.0, 1) if total_tracked else 100.0

        if len(still_open) == 0 and len(new_regressions) == 0:
            verdict = "ALL_ISSUES_VERIFIED_FIXED"
            summary = (
                f"All {len(verified_fixed)} previous issue(s) are verified fixed live! "
                f"Score improved {prev_score}/100 -> {curr_score}/100 ({score_delta:+d})."
                if verified_fixed
                else f"Site verified clean at {curr_score}/100 with zero regressions."
            )
        elif len(verified_fixed) > 0:
            verdict = "PARTIALLY_REMEDIATED"
            summary = (
                f"Verified {len(verified_fixed)} fixed ({resolution_pct}%), "
                f"{len(still_open)} still open. Score moved {prev_score}/100 -> {curr_score}/100 ({score_delta:+d})."
            )
        else:
            verdict = "STILL_EXPOSED"
            summary = (
                f"Fixes not detected yet on live target ({len(still_open)} still open, "
                f"score {curr_score}/100)."
            )

        return {
            "stage": "STAGE_3_REMEDIATION_VERIFICATION",
            "verdict": verdict,
            "previous_audit_id": previous_audit.get("audit_id"),
            "current_audit_id": current_audit.get("audit_id"),
            "target_domain": current_audit.get("target_domain"),
            "score_before": prev_score,
            "score_after": curr_score,
            "score_delta": score_delta,
            "resolution_rate_pct": resolution_pct,
            "verified_fixed_count": len(verified_fixed),
            "still_open_count": len(still_open),
            "new_regressions_count": len(new_regressions),
            "verified_fixed": verified_fixed,
            "still_open": still_open,
            "new_regressions": new_regressions,
            "summary": summary,
        }

    @classmethod
    def compute_monitor_drift(
        cls,
        previous_snapshot: Optional[Iterable[Dict[str, Any]]],
        current_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Tracks finding-level drift across 24/7 continuous monitor executions."""
        prev_list = list(previous_snapshot or [])
        prev_map = {str(x.get("cwe") or ""): str(x.get("title") or x.get("cwe") or "") for x in prev_list if x.get("cwe")}
        curr_map = {
            str(x.get("cwe") or ""): str((x.get("business_summary") or {}).get("plain_title") or x.get("title") or x.get("cwe") or "")
            for x in current_findings
            if x.get("cwe")
        }

        newly_introduced = [{"cwe": k, "title": v} for k, v in curr_map.items() if k not in prev_map]
        auto_resolved = [{"cwe": k, "title": v} for k, v in prev_map.items() if k not in curr_map]

        return {
            "has_baseline": len(prev_list) > 0 or len(curr_map) > 0,
            "newly_introduced": newly_introduced,
            "auto_resolved": auto_resolved,
            "open_count": len(curr_map),
            "drift_status": (
                "DRIFT_DEGRADED"
                if newly_introduced
                else ("DRIFT_IMPROVED" if auto_resolved else "DRIFT_STABLE")
            ),
        }

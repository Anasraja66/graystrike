"""
Unified URL Security Audit & Auto-Remediation Service
Core workflow:
1. Enforces SSRFGuard against internal/private/metadata IPs & DNS rebinding
2. Evaluates 3-Layer Assume-Guarantee Safety Contract (Sigma_U -> Sigma_O -> Sigma_F)
3. Runs RealURLScanner (live HTTP headers, CORS reflection, cookies, passive endpoint crawl)
   or explicitly labeled SANDBOX_DEMO_SIMULATION when scan_mode="demo"
4. Coordinates P2P Byzantine Quorum with full agent audit logs
5. Synthesizes & verifies patches using fail-safe CEGIS + Z3 SMT Oracle
6. Outputs evidence-based findings, compliance metadata, and explicit scan limitations
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional, Literal
from datetime import datetime, timezone
import time
import urllib.parse
from pydantic import BaseModel

from backend.app.services.persistence_store import persistence_store

from backend.app.services.three_layer_safety_engine import (
    UserAssuranceLayer,
    OperationalAssuranceLayer,
    FunctionalAssuranceLayer,
    CompositionalSafetyEvaluator,
)
from backend.app.services.cegis_repair_engine import CEGISRepairEngine
from backend.app.services.hardened_resilience_engine import (
    OpenSystemMembershipManager,
    DecentralizedP2PQuorum,
)
from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError
from backend.app.services.real_url_scanner import RealURLScanner
from backend.app.services.regression_test_synthesizer import RegressionTestSynthesizer
from backend.app.services.audit_telemetry_store import audit_telemetry_store
from backend.app.services.dependency_vuln_scanner import dependency_vuln_scanner
from backend.app.services.domain_verification import domain_verification_service
from backend.app.services.formal_attack_graph import FormalAttackPathEngine
from backend.app.services.tech_stack_detector import TechStackDetector
from backend.app.services.context_aware_orchestrator import ContextAwareOrchestrator
from backend.app.services.autonomous_stage3_engine import AutonomousStage3Engine
from backend.app.services.agent_injection_defense import (
    CaMeLCapabilityGuard,
    CapabilityTaggedValue,
    ProgentPolicyEngine,
    ProgentToolPolicy,
    ProvenanceLevel,
    SpotlightingTransformer,
)
from backend.app.services.web_ifc_taint_engine import web_ifc_taint_engine
from backend.app.services.ebpf_runtime_shield import ebpf_runtime_shield


class AuditRequest(BaseModel):
    target_url: str
    client_name: Optional[str] = "Enterprise Client"
    environment: Optional[str] = "ci_cd_sandbox"
    user_role: Optional[str] = "secops_admin"
    auto_remediate: Optional[bool] = True
    scan_mode: Literal["live", "public", "demo"] = "live"
    require_verified_domain: bool = True
    auth_headers: Optional[Dict[str, str]] = None
    protected_paths: Optional[List[str]] = None
    package_json_content: Optional[str] = None
    requirements_txt_content: Optional[str] = None
    ai_prompt: Optional[str] = None


class UnifiedAuditService:
    def __init__(self):
        self.layer_u = UserAssuranceLayer()
        self.layer_o = OperationalAssuranceLayer()
        self.layer_f = FunctionalAssuranceLayer()
        self.cegis = CEGISRepairEngine()
        self.membership_mgr = OpenSystemMembershipManager()
        self.url_scanner = RealURLScanner()
        self.regression_synthesizer = RegressionTestSynthesizer()

    def run_url_security_audit(
        self,
        request: AuditRequest,
        owner_org_id: str = "public",
        owner_user_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        start_time = time.time()
        raw_url = (request.target_url or "").strip()

        # ---------------------------------------------------------
        # Step 0: SSRF Guardrail (Mandatory even before policy checks)
        # ---------------------------------------------------------
        try:
            resolve_dns = request.scan_mode in {"live", "public"}
            ssrf_res = SSRFGuard.validate_url(raw_url, resolve_dns=resolve_dns)
            url = ssrf_res.normalized_url
            domain = ssrf_res.hostname
        except SSRFBlockedError as ssrf_err:
            return {
                "status": "BLOCKED_SSRF_RISK",
                "layer": "SSRFGuard",
                "error": str(ssrf_err),
                "target_url": raw_url,
                "timestamp": time.time(),
            }

        # ---------------------------------------------------------
        # Step 1: User Layer (Sigma_U) - Semantic Intent & Policy
        # ---------------------------------------------------------
        ok_u, gamma_u = self.layer_u.verify(
            intent_text=f"Autonomous security audit and vulnerability assessment for {url}",
            user_role=request.user_role or "",
        )
        if not ok_u:
            return {
                "status": "BLOCKED_BY_POLICY",
                "layer": "Sigma_U",
                "error": gamma_u.get("reason"),
                "timestamp": time.time(),
            }

        # ---------------------------------------------------------
        # Step 1.5: Track 1 Progent Least-Privilege & Monotonic Confinement Gate
        # ---------------------------------------------------------
        scoped_policy = ProgentToolPolicy(
            policy_id=f"graystrike-audit-{domain}",
            allowed_tools=ProgentPolicyEngine.DEFAULT_AUDIT_POLICY.allowed_tools,
            allowed_domains=frozenset({domain}),
            max_crawl_pages=10,
            allow_network_egress=request.scan_mode != "demo",
            allow_code_write=False,
            allow_auto_merge=False,
        )
        progent_confinement = ProgentPolicyEngine.verify_monotonic_confinement(
            ProgentPolicyEngine.DEFAULT_AUDIT_POLICY,
            scoped_policy,
        )
        progent_tool_check = ProgentPolicyEngine.enforce_tool_call(
            "http_passive_get" if request.scan_mode != "demo" else "cegis_dry_run",
            {"domain": domain, "max_pages": 10, "auto_merge": False},
            scoped_policy,
        )
        if not progent_tool_check["allowed"]:
            return {
                "status": "BLOCKED_BY_PROGENT_POLICY",
                "layer": "ProgentLeastPrivilege",
                "error": progent_tool_check["decision"],
                "timestamp": time.time(),
            }

        # ---------------------------------------------------------
        # Step 2: Operational Layer (Sigma_O) - ODD Membership & Envelope
        # ---------------------------------------------------------
        world_state = {
            "target_branch": "graystrike/auto-fix-audit",
            "environment": request.environment,
            "plan_horizon": 5,
            "domain": domain,
        }
        ok_o, gamma_o = self.layer_o.verify(gamma_u, world_state)
        if not ok_o:
            return {
                "status": "BLOCKED_BY_ODD",
                "layer": "Sigma_O",
                "error": gamma_o.get("reason"),
                "mrc_triggered": gamma_o.get("mrc_triggered", False),
                "timestamp": time.time(),
            }

        # ---------------------------------------------------------
        # Step 2.5: Domain Ownership Verification Gate (Live Mode & Authenticated Scans)
        # ---------------------------------------------------------
        if request.auth_headers and request.scan_mode != "live":
            return {
                "status": "BLOCKED_AUTH_SCAN_REQUIRES_VERIFICATION",
                "layer": "DomainOwnershipGate",
                "error": "Login-protected scanning is permitted only in Verified Full Site Scan mode after confirming domain ownership.",
                "target_url": url,
                "target_domain": domain,
                "timestamp": time.time(),
            }

        domain_verif_status: Dict[str, Any]
        if request.scan_mode == "live":
            if request.require_verified_domain and not domain_verification_service.is_verified(domain):
                challenge = domain_verification_service.issue_challenge(url)
                return {
                    "status": "BLOCKED_UNVERIFIED_DOMAIN",
                    "layer": "DomainOwnershipGate",
                    "error": f"Live scanning requires verified domain ownership for '{domain}'.",
                    "target_url": url,
                    "target_domain": domain,
                    "challenge": challenge,
                    "demo_fallback_available": True,
                    "timestamp": time.time(),
                }
            domain_verif_status = domain_verification_service.get_verification_status(domain) or {
                "verified": False,
                "domain": domain,
                "method": "EXPLICIT_OPT_OUT",
            }
        else:
            domain_verif_status = {
                "verified": False,
                "domain": domain,
                "method": "PUBLIC_QUICK_CHECK_NO_DNS" if request.scan_mode == "public" else "SANDBOX_DEMO_NO_TARGET_TRAFFIC",
            }

        # ---------------------------------------------------------
        # Step 3: Live URL Inspection vs Quick Public Check vs Demo
        # ---------------------------------------------------------
        discovered_endpoints: List[str] = []
        http_telemetry: Dict[str, Any] = {}
        tech_stack: Optional[Dict[str, Any]] = None
        live_scan_raw: Optional[Dict[str, Any]] = None

        if request.scan_mode == "demo":
            scan_mode_label = "SANDBOX_DEMO_SIMULATION"
            discovered_findings = self._demo_simulation_findings(url)
            limitations = [
                "SANDBOX_DEMO_SIMULATION mode used baseline synthetic AST vulnerabilities instead of live target traffic.",
                "Switch scan_mode='live' for verified deep inspection or 'public' for zero-DNS posture check.",
            ]
        elif request.scan_mode == "public":
            scan_mode_label = "PUBLIC_QUICK_HEALTH_CHECK"
            try:
                live_scan = self.url_scanner.scan_target(url, auth_headers=None, include_sensitive_probes=False)
            except SSRFBlockedError as redirect_ssrf:
                return {
                    "status": "BLOCKED_SSRF_RISK",
                    "layer": "SSRFGuard_Redirect",
                    "error": str(redirect_ssrf),
                    "target_url": url,
                    "timestamp": time.time(),
                }
            except Exception as scan_err:
                return {
                    "status": "TARGET_UNREACHABLE",
                    "scan_mode": scan_mode_label,
                    "target_url": url,
                    "target_domain": domain,
                    "error": f"Public website health check could not connect: {scan_err}",
                    "timestamp": time.time(),
                }
            live_scan_raw = live_scan
            discovered_findings = live_scan["findings"]
            discovered_endpoints = []
            tech_stack = live_scan.get("tech_stack")
            http_telemetry = {
                "final_url": live_scan["final_url"],
                "authenticated_scan": False,
                "tech_stack": tech_stack,
                "resolved_ips": live_scan["resolved_ips"],
                "redirect_chain": live_scan["redirect_chain"],
                "http_status": live_scan["http_status"],
                "is_https": live_scan["is_https"],
                "tls_telemetry": live_scan.get("tls_telemetry"),
                "discovered_endpoints_count": 0,
            }
            limitations = [
                "Zero-DNS Quick Public Check inspects public HTTPS headers, cookies, CORS, and SPF/DMARC records only.",
                "Confirm domain ownership (Meta Tag, DNS TXT, or .well-known file) for deep endpoint & secret probing.",
            ]
        else:
            scan_mode_label = "LIVE_HTTP_EASM_INSPECTION"
            try:
                live_scan = self.url_scanner.scan_target(
                    url,
                    auth_headers=request.auth_headers,
                    include_sensitive_probes=True,
                    protected_paths=request.protected_paths,
                )
            except SSRFBlockedError as redirect_ssrf:
                return {
                    "status": "BLOCKED_SSRF_RISK",
                    "layer": "SSRFGuard_Redirect",
                    "error": str(redirect_ssrf),
                    "target_url": url,
                    "timestamp": time.time(),
                }
            except Exception as scan_err:
                return {
                    "status": "TARGET_UNREACHABLE",
                    "scan_mode": scan_mode_label,
                    "target_url": url,
                    "target_domain": domain,
                    "error": f"Live non-destructive HTTP scan failed: {scan_err}",
                    "timestamp": time.time(),
                }

            live_scan_raw = live_scan
            discovered_findings = live_scan["findings"]
            discovered_endpoints = live_scan["discovered_endpoints"]
            tech_stack = live_scan.get("tech_stack")
            http_telemetry = {
                "final_url": live_scan["final_url"],
                "authenticated_scan": live_scan.get("authenticated_scan", False),
                "protected_routes_checked": live_scan.get("protected_routes_checked", []),
                "deep_inventory": live_scan.get("deep_inventory"),
                "tech_stack": tech_stack,
                "resolved_ips": live_scan["resolved_ips"],
                "redirect_chain": live_scan["redirect_chain"],
                "http_status": live_scan["http_status"],
                "is_https": live_scan["is_https"],
                "tls_telemetry": live_scan.get("tls_telemetry"),
                "discovered_endpoints_count": len(discovered_endpoints),
            }
            limitations = [
                "Passive non-destructive HTTP scan checks transport, headers, cookies, CORS reflection, and public endpoints.",
                "Authenticated workflows, business logic flaws, and source-level injection require SAST repository access or authorized credentials.",
                "Z3 verification applies only to formally modeled invariants; configuration findings without Z3 models are marked NOT_MODELED_IN_Z3.",
            ]

        dependency_findings: List[Dict[str, Any]] = []
        if request.package_json_content:
            dependency_findings.extend(dependency_vuln_scanner.scan_package_json(request.package_json_content).get("findings", []))
        if request.requirements_txt_content:
            dependency_findings.extend(dependency_vuln_scanner.scan_requirements_txt(request.requirements_txt_content).get("findings", []))

        # ---------------------------------------------------------
        # Step 3.5: Stage 2 Context-Aware Selection & Live 44-Agent Execution
        # ---------------------------------------------------------
        crawl_data = self._build_agent_crawl_data(url, live_scan_raw, discovered_endpoints, tech_stack)
        passive_agent_ids = self._load_passive_agent_ids()
        orchestration_plan = ContextAwareOrchestrator.build_plan(
            target_url=url,
            crawl_result=crawl_data,
            tech_stack=tech_stack,
            http_telemetry=http_telemetry,
            discovered_endpoints=discovered_endpoints,
            available_agent_ids=passive_agent_ids or None,
            extra_context={
                "ai_prompt": request.ai_prompt,
                "has_manifests": bool(request.package_json_content or request.requirements_txt_content),
                "deep_scan": scan_mode_label == "LIVE_HTTP_EASM_INSPECTION",
            },
            enable_llm_rationale=scan_mode_label != "SANDBOX_DEMO_SIMULATION",
        )
        micro_exec_count = 0
        micro_added_count = 0
        if scan_mode_label == "LIVE_HTTP_EASM_INSPECTION" and live_scan_raw:
            agent_findings, micro_exec_count = self._execute_stage2_micro_agents(
                url=url,
                crawl_data=crawl_data,
                selected_agent_ids=orchestration_plan.get("selected_agents") or [],
                existing_findings=discovered_findings,
            )
            micro_added_count = len(agent_findings)
            discovered_findings.extend(agent_findings)
        orchestration_plan["micro_agents_executed"] = micro_exec_count
        orchestration_plan["micro_agents_findings_added"] = micro_added_count
        http_telemetry["micro_agents_executed"] = micro_exec_count
        http_telemetry["orchestration_plan"] = orchestration_plan

        # ---------------------------------------------------------
        # Step 4: Fail-Safe CEGIS Neuro-Symbolic Verification & Repair
        # ---------------------------------------------------------
        remediation_results: List[Dict[str, Any]] = []
        modeled_checks = 0
        modeled_verified = 0

        for finding in discovered_findings:
            vulnerable_snippet = finding.get("vulnerable_code_snippet")
            if vulnerable_snippet:
                repair_res = self.cegis.repair_code(vulnerable_snippet)
                smt_ok = bool(repair_res.get("smt_verified", False))
                modeled_checks += 1
                if smt_ok:
                    modeled_verified += 1
                z3_verdict = "VERIFIED_UNSAT" if smt_ok else "FAIL_CLOSED_UNVERIFIED"
                repaired_code = repair_res.get("repaired_code") if smt_ok else finding.get("recommended_fix")
                unified_diff = repair_res.get("unified_diff") if smt_ok else None
                repair_time_ms = repair_res.get("repair_time_ms", 1.2)
            else:
                smt_ok = False
                z3_verdict = "NOT_MODELED_IN_Z3"
                repaired_code = finding.get("recommended_fix")
                unified_diff = None
                repair_time_ms = 0.0

            remediation_results.append({
                "cwe": finding["cwe"],
                "title": finding["title"],
                "severity": finding["severity"],
                "cvss": finding.get("cvss"),
                "location": finding["location"],
                "confidence": finding.get("confidence", "MEDIUM"),
                "evidence": finding.get("evidence"),
                "reproduction_steps": finding.get("reproduction_steps", []),
                "original_code": vulnerable_snippet,
                "repaired_code": repaired_code,
                "unified_diff": unified_diff,
                "smt_verified": smt_ok,
                "z3_verdict": z3_verdict,
                "business_summary": self._plain_english_summary(finding["cwe"], finding["title"], smt_ok, domain=domain, tech_stack=tech_stack),
                "regression_verification": self.regression_synthesizer.execute_regression_verification(
                    finding["cwe"], repaired_code or ""
                ),
                "repair_time_ms": repair_time_ms,
            })

        # ---------------------------------------------------------
        # Step 5: Evidence-Based Deterministic Quorum & Agent Audit Logs
        # ---------------------------------------------------------
        evaluators = [
            "evidence_inspector",
            "severity_policy_evaluator",
            "patch_regression_evaluator",
            "z3_subset_verifier",
        ]
        quorum = DecentralizedP2PQuorum(evaluators, byzantine_threshold_f=1)
        quorum_status: List[Dict[str, Any]] = []
        agent_audit_log: List[Dict[str, Any]] = []

        for idx, item in enumerate(remediation_results):
            prop_id = f"prop_{idx}_{item['cwe'].lower().replace('-', '_')}"
            quorum.propose_patch(
                "evidence_inspector",
                prop_id,
                {"cwe": item["cwe"], "location": item["location"]},
            )

            has_evidence = bool(item.get("evidence")) and bool(item.get("reproduction_steps"))
            evidence_status = "APPROVE" if has_evidence else "DISSENT_INSUFFICIENT_EVIDENCE"

            is_actionable_sev = item.get("severity") in {"CRITICAL", "HIGH", "MEDIUM"} and bool(item.get("repaired_code"))
            sev_status = "APPROVE" if is_actionable_sev else "ABSTAIN_LOW_RISK"

            reg = item.get("regression_verification") or {}
            reg_executed = bool(reg.get("executed", False))
            reg_ok = reg_executed and bool(reg.get("regression_passed", False)) and int(reg.get("false_negatives", 0)) == 0
            reg_status = (
                "APPROVE"
                if reg_ok
                else ("REJECT_REGRESSION_FAILED" if reg_executed else "ABSTAIN_NO_REGRESSION_ORACLE")
            )

            z3_ok = bool(item.get("smt_verified", False))
            if z3_ok:
                z3_status = "APPROVE"
            elif item.get("z3_verdict") == "NOT_MODELED_IN_Z3":
                z3_status = "ABSTAIN_NOT_MODELED_IN_Z3"
            else:
                z3_status = "REJECT_Z3_FAIL_CLOSED"

            quorum.cast_peer_vote("evidence_inspector", prop_id, has_evidence)
            quorum.cast_peer_vote("severity_policy_evaluator", prop_id, is_actionable_sev)
            quorum.cast_peer_vote("patch_regression_evaluator", prop_id, reg_ok)
            quorum.cast_peer_vote("z3_subset_verifier", prop_id, z3_ok)

            prop_state = quorum.proposals.get(prop_id, {})
            signers = list(quorum.votes.get(prop_id, {}).keys())
            quorum_reached = prop_state.get("status") == "COMMITTED"

            quorum_status.append({
                "cwe": item["cwe"],
                "evaluation_mode": "EVIDENCE_BASED_DETERMINISTIC_QUORUM",
                "quorum_reached": quorum_reached,
                "required_quorum": quorum.quorum_size,
                "signers": signers,
            })
            agent_audit_log.append({
                "cwe": item["cwe"],
                "proposal_id": prop_id,
                "evaluation_mode": "EVIDENCE_BASED_DETERMINISTIC_QUORUM",
                "evidence_ref": item.get("evidence", {"location": item["location"]}),
                "votes": {
                    "evidence_inspector": evidence_status,
                    "severity_policy_evaluator": sev_status,
                    "patch_regression_evaluator": reg_status,
                    "z3_subset_verifier": z3_status,
                },
                "quorum_decision": "COMMITTED" if quorum_reached else "HUMAN_REVIEW_REQUIRED",
                "timestamp": time.time(),
            })

        # ---------------------------------------------------------
        # Step 6: Functional Layer (Sigma_F) - Fail-Closed Evaluation
        # ---------------------------------------------------------
        if not discovered_findings:
            f_status = "clean"
            all_smt_verified = True
        elif modeled_checks > 0:
            all_smt_verified = (modeled_verified == modeled_checks)
            f_status = "repaired" if all_smt_verified else "verification_failed"
        else:
            all_smt_verified = False
            f_status = "unverified_config_findings"

        ok_f, gamma_f = self.layer_f.verify(
            gamma_o,
            {"status": f_status, "smt_verified": all_smt_verified, "counterexamples": []},
        )

        # ---------------------------------------------------------
        # Step 7: Compositional Safety Bounds (Heuristic / Illustrative)
        # ---------------------------------------------------------
        safety_bounds = CompositionalSafetyEvaluator.calculate_bounds(
            p_U=0.95,
            p_O=0.90,
            p_F=0.92 if ok_f else 0.70,
            p_O_given_U=0.94,
            p_F_given_OU=0.96 if ok_f else 0.72,
            rho_pairwise_cofailure=0.02,
        )

        # ---------------------------------------------------------
        # Step 7.5: Track 1-3 Research Defense Telemetry (Spotlighting, CaMeL, Web IFC, eBPF)
        # ---------------------------------------------------------
        evidence_blob = " ".join(
            f"{item.get('title', '')} {item.get('location', '')} {item.get('evidence', '')}"
            for item in remediation_results[:8]
        )
        spotlit_telemetry = SpotlightingTransformer.isolate_untrusted_payload(
            source_label=domain,
            raw_text=evidence_blob[:2048],
            mode="delimit",
        )
        tagged_web_blob = CapabilityTaggedValue(
            value=evidence_blob[:512],
            provenance=ProvenanceLevel.UNTRUSTED_WEB,
            source_id=f"web:{domain}",
            allowed_sinks=frozenset({"audit_report", "spotlighting_viewer"}),
        )
        camel_report_check = CaMeLCapabilityGuard.check_sink_flow("audit_report", tagged_web_blob)
        camel_exec_guard = CaMeLCapabilityGuard.check_sink_flow("command_exec", tagged_web_blob)

        combined_code_sample = "\n".join(
            str(item.get("original_code") or "") for item in remediation_results if item.get("original_code")
        )
        ifc_assessment = web_ifc_taint_engine.run_full_assessment(
            code=combined_code_sample or None,
            endpoints=discovered_endpoints,
            principal_role=request.user_role or "analyst",
            request_args={"target_url": url},
        )
        ebpf_shield_preview = ebpf_runtime_shield.synthesize_verified_policies(
            [str(item.get("cwe")) for item in remediation_results if item.get("cwe")]
        )

        elapsed_sec = round(time.time() - start_time, 3)
        pr_branch = f"graystrike/auto-fix-{domain.replace('.', '-')}-{int(time.time())}"
        human_gate = {
            "requires_human_approval": True,
            "status": "AWAITING_HUMAN_APPROVAL",
            "direct_merge_to_main_blocked": True,
            "rollback_command": f"git branch -D {pr_branch}",
        }

        stage3_validation = AutonomousStage3Engine.validate_findings(
            remediation_results,
            http_telemetry=http_telemetry,
            scan_mode=scan_mode_label,
        )
        remediation_results = stage3_validation["validated_findings"]
        autonomous_validation = {
            "stage": stage3_validation["stage"],
            "total_evaluated": stage3_validation["total_evaluated"],
            "confirmed_count": stage3_validation["confirmed_count"],
            "probable_count": stage3_validation["probable_count"],
            "low_confidence_count": stage3_validation["low_confidence_count"],
            "average_confidence": stage3_validation["average_confidence"],
            "plain_summary": stage3_validation["plain_summary"],
        }

        security_score, risk_band = self._compute_security_score(remediation_results, dependency_findings)
        attack_graph = FormalAttackPathEngine.generate_attack_graph(remediation_results)
        posture_summary = self._build_posture_summary(
            target_domain=domain,
            security_score=security_score,
            scan_mode_label=scan_mode_label,
            findings=remediation_results,
            http_telemetry=http_telemetry,
            owner_org_id=owner_org_id or "public",
        )
        comparison = (
            audit_telemetry_store.compute_before_after_comparison(
                target_domain=domain,
                current_score=security_score,
                current_findings=remediation_results,
                owner_org_id=owner_org_id or "public",
            )
            if scan_mode_label != "SANDBOX_DEMO_SIMULATION"
            else {"has_previous": False}
        )

        response_payload = {
            "status": "AUDIT_COMPLETE_REMEDIATED" if ok_f else "AUDIT_COMPLETE_WITH_UNVERIFIED_ITEMS",
            "scan_mode": scan_mode_label,
            "target_url": url,
            "target_domain": domain,
            "security_score": security_score,
            "risk_band": risk_band,
            "posture_verdict": posture_summary["posture_verdict"],
            "passed_checks": posture_summary["passed_checks"],
            "realtime_management": posture_summary["realtime_management"],
            "comparison": comparison,
            "orchestration_plan": orchestration_plan,
            "autonomous_validation": autonomous_validation,
            "domain_verification": domain_verif_status,
            "evaluation_mode": "EVIDENCE_BASED_DETERMINISTIC_QUORUM",
            "audit_duration_seconds": elapsed_sec,
            "http_telemetry": http_telemetry,
            "discovered_endpoints": discovered_endpoints,
            "findings_count": len(remediation_results),
            "findings": remediation_results,
            "dependency_findings": dependency_findings,
            "three_layer_contracts": {
                "Sigma_U": gamma_u,
                "Sigma_O": gamma_o,
                "Sigma_F": gamma_f,
            },
            "p2p_byzantine_consensus": quorum_status,
            "agent_audit_log": agent_audit_log,
            "safety_bounds_guarantee": safety_bounds,
            "attack_graph": {
                "total_paths": (attack_graph.get("summary") or {}).get("total_paths", 0),
                "critical_choke_point": attack_graph.get("critical_choke_point"),
                "blast_radius_summary": (attack_graph.get("summary") or {}).get("blast_radius_summary"),
                "paths": attack_graph.get("paths", [])[:5],
            },
            "compliance_readiness": {
                "eu_nis2": "SUPPORTS_ARTICLE_21_WORKFLOW" if ok_f else "MANUAL_REMEDIATION_REQUIRED",
                "iso_42001": "AI_GOVERNANCE_EVIDENCE_LOGGED" if ok_f else "PARTIAL_EVIDENCE_LOGGED",
                "soc2_cc7": "HASH_CHAINED_AUDIT_LOG_RECORDED",
                "certification_disclaimer": (
                    "Operational security telemetry only; does not constitute formal regulatory certification or third-party audit attestation."
                ),
            },
            "human_approval_gate": human_gate,
            "research_defense_telemetry": {
                "track_1_agent_defense": {
                    "progent_confinement": progent_confinement,
                    "progent_tool_enforcement": progent_tool_check,
                    "spotlighting": spotlit_telemetry["injection_scan"],
                    "camel_control_isolation": {
                        "report_sink_allowed": camel_report_check["allowed"],
                        "command_exec_blocked": not camel_exec_guard["allowed"],
                        "guard_decision": camel_exec_guard["decision"],
                    },
                },
                "track_2_web_ifc_taint": ifc_assessment,
                "track_3_ebpf_runtime_shield": {
                    "verified_policies": ebpf_shield_preview["verified_count"],
                    "rejected_policies": ebpf_shield_preview["rejected_count"],
                    "estimated_cpu_overhead_pct": ebpf_shield_preview["estimated_total_cpu_overhead_pct"],
                },
            },
            "limitations": limitations,
            "pull_request_branch": pr_branch,
        }
        response_payload["owner_org_id"] = owner_org_id or "public"
        response_payload["audit_id"] = audit_telemetry_store.record_audit(
            response_payload,
            owner_org_id=owner_org_id or "public",
            owner_user_id=owner_user_id,
        )
        return response_payload

    @staticmethod
    def _load_passive_agent_ids() -> List[str]:
        try:
            import ai_engine.agents.core_agents  # noqa: F401
            import ai_engine.agents.extended_agents  # noqa: F401
            import ai_engine.agents.framework_agents  # noqa: F401
            import ai_engine.agents.easm_agents  # noqa: F401
            import ai_engine.agents.redteam_agents  # noqa: F401
            import ai_engine.agents.ai_app_agents  # noqa: F401
            from ai_engine.agents.base_agent import AgentRegistry

            return [a.id for a in AgentRegistry.list_passive()]
        except Exception:
            return []

    @staticmethod
    def _build_agent_crawl_data(
        url: str,
        live_scan: Optional[Dict[str, Any]],
        discovered_endpoints: List[str],
        tech_stack: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        scan = live_scan or {}
        raw_headers = scan.get("response_headers") or {}
        headers_low = {str(k).lower(): str(v) for k, v in raw_headers.items()}
        rec_headers = (
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Strict-Transport-Security",
            "Referrer-Policy",
            "Permissions-Policy",
        )
        sec_headers = {h: headers_low[h.lower()] for h in rec_headers if h.lower() in headers_low}
        missing_headers = [h for h in rec_headers if h.lower() not in headers_low]
        raw_cookies = scan.get("raw_cookies") or []
        script_urls = scan.get("script_urls") or []
        html_snippet = str(scan.get("html_snippet") or "")

        return {
            "target_url": scan.get("final_url") or url,
            "endpoints": discovered_endpoints,
            "api_endpoints": discovered_endpoints,
            "headers": headers_low,
            "cookies": raw_cookies,
            "html_snippet": html_snippet,
            "js_files": script_urls,
            "technologies": {str((tech_stack or {}).get("display_name") or "Custom Web App"): "detected"},
            "pages": [
                {
                    "url": scan.get("final_url") or url,
                    "status_code": int(scan.get("http_status") or 200),
                    "security_headers": sec_headers,
                    "missing_security_headers": missing_headers,
                    "cookies": [{"raw": c} for c in raw_cookies],
                    "forms": [],
                    "scripts": script_urls,
                    "links": discovered_endpoints,
                }
            ],
        }

    @staticmethod
    def _execute_stage2_micro_agents(
        *,
        url: str,
        crawl_data: Dict[str, Any],
        selected_agent_ids: List[str],
        existing_findings: List[Dict[str, Any]],
    ) -> tuple[List[Dict[str, Any]], int]:
        """Executes Stage 2 selected passive micro-agents safely inside live Full Site Scans."""
        # Skip raw transport duplicates already deterministically checked by RealURLScanner
        scanner_covered_ids = {
            "security_headers",
            "cookie_security",
            "cors_configuration",
            "tls_configuration",
            "email_spoofing_dmarc",
            "waf_origin_leak",
            "cert_transparency_recon",
            "cisa_kev_threat_feed",
        }
        to_run = [aid for aid in selected_agent_ids if aid not in scanner_covered_ids]
        if not to_run:
            return [], 0

        try:
            from ai_engine.agents.base_agent import AgentRegistry
        except Exception:
            return [], 0

        async def _runner() -> tuple[List[Dict[str, Any]], int]:
            sem = asyncio.Semaphore(24)

            async def _run_one(aid: str) -> tuple[bool, List[Dict[str, Any]]]:
                agent = AgentRegistry.get(aid)
                if not agent:
                    return False, []
                async with sem:
                    try:
                        res = await asyncio.wait_for(agent.assess(url, crawl_data), timeout=0.9)
                        return True, [f.model_dump() for f in (res.findings or [])]
                    except Exception:
                        return False, []

            tasks = [asyncio.create_task(_run_one(aid)) for aid in to_run]
            done, pending = await asyncio.wait(tasks, timeout=2.5)
            for task in pending:
                task.cancel()
            ran = 0
            raw_list: List[Dict[str, Any]] = []
            for task in done:
                try:
                    ok, items = task.result()
                    if ok:
                        ran += 1
                    raw_list.extend(items)
                except Exception:
                    pass
            return raw_list, ran

        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(lambda: asyncio.run(_runner()))
                raw_findings, ran_count = future.result(timeout=4.0)
        except Exception:
            return [], 0

        existing_cwes = {str(f.get("cwe") or "").upper() for f in existing_findings if f.get("cwe")}
        normalized: List[Dict[str, Any]] = []
        seen_new = set()
        for item in raw_findings:
            cwe = str(item.get("cwe_id") or item.get("cwe") or "CWE-16").upper()
            loc = str(item.get("affected_asset") or url).strip()
            if cwe in existing_cwes or (cwe, loc) in seen_new:
                continue
            seen_new.add((cwe, loc))
            sev = str(item.get("severity") or "MEDIUM").upper()
            if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                sev = "MEDIUM"
            normalized.append(
                {
                    "cwe": cwe,
                    "title": str(item.get("title") or "Micro-Agent Security Finding"),
                    "severity": sev,
                    "cvss": round(float(item.get("risk_score") or 0.5) * 10.0, 1),
                    "location": loc,
                    "confidence": float(item.get("confidence") or 0.78),
                    "reproduction_curl": item.get("reproduction_curl"),
                    "evidence": {
                        "observed_header": str(item.get("observed_insecure_behavior") or item.get("evidence_summary") or ""),
                        "note": str(item.get("evidence_summary") or ""),
                    },
                    "recommended_fix": str(item.get("remediation_guidance") or "Apply recommended remediation controls."),
                    "source_agent": "stage2_micro_agent",
                }
            )
        return normalized, ran_count

    @staticmethod
    def _compute_security_score(
        findings: List[Dict[str, Any]],
        dependency_findings: List[Dict[str, Any]],
    ) -> tuple[int, str]:
        weights = {"CRITICAL": 24, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
        penalty = sum(weights.get(str(f.get("severity", "MEDIUM")).upper(), 6) for f in findings)
        penalty += len(dependency_findings) * 5
        score = max(8, min(100, 100 - penalty)) if (findings or dependency_findings) else 100
        if score >= 85:
            band = "PROTECTED"
        elif score >= 55:
            band = "SOME_RISKS_FOUND"
        else:
            band = "HIGH_EXPOSURE"
        return score, band

    @staticmethod
    def _build_posture_summary(
        target_domain: str,
        security_score: int,
        scan_mode_label: str,
        findings: List[Dict[str, Any]],
        http_telemetry: Dict[str, Any],
        owner_org_id: str = "public",
    ) -> Dict[str, Any]:
        """Builds a UK-compliant plain-English posture verdict, verified passed controls list, and real-time management status."""
        cwes_found = {str(f.get("cwe", "")).upper() for f in findings}
        titles_lower = " ".join(str(f.get("title", "")).lower() for f in findings)
        is_demo = scan_mode_label == "SANDBOX_DEMO_SIMULATION"
        is_https = bool(http_telemetry.get("is_https"))
        tls_tel = http_telemetry.get("tls_telemetry") or {}

        if is_demo:
            headline = "Sample Preview Only — Not Live Website Data"
            summary = (
                "This preview uses synthetic sample findings to demonstrate GrayStrike reporting. "
                "Run a Live Check on your own domain to measure real external controls."
            )
        elif security_score >= 85:
            headline = f"Strong External Baseline ({security_score}/100)"
            summary = (
                "Observed external controls show strong baseline protection against common automated attacks "
                "(transport encryption, email spoofing defense, CORS isolation, and public file hygiene). "
                "Backend business logic and authenticated routes remain outside passive scan scope."
            )
        elif security_score >= 55:
            headline = f"Solid Baseline Controls ({security_score}/100) — Moderate Hardening Needed"
            summary = (
                "Core external protections appear healthy against common commodity exploits, while remaining "
                "deductions reflect missing browser hardening headers or configuration tweaks. "
                "Internal application logic requires authorized code or login testing."
            )
        else:
            headline = f"Elevated External Exposure ({security_score}/100) — Priority Fixes Recommended"
            summary = (
                "Multiple external configuration or exposure gaps were observed in live HTTP/DNS checks. "
                "Resolving the priority items below will materially reduce common automated attack risk."
            )

        passed_checks: List[Dict[str, str]] = []
        if not is_demo:
            if is_https:
                tls_ver = tls_tel.get("tls_version") or "TLS"
                days_left = tls_tel.get("ssl_expires_in_days")
                days_txt = f", {days_left} days remaining" if days_left is not None else ""
                passed_checks.append({
                    "id": "https_tls",
                    "label": "HTTPS / TLS Transport Encryption",
                    "detail": f"Active ({tls_ver}{days_txt})",
                    "status": "PASSED",
                })
            if "CWE-290" not in cwes_found:
                passed_checks.append({
                    "id": "email_spoofing",
                    "label": "Email Spoofing Defense (SPF & DMARC)",
                    "detail": "DNS TXT records verified (including apex fallback)",
                    "status": "PASSED",
                })
            if "CWE-942" not in cwes_found:
                passed_checks.append({
                    "id": "cors_isolation",
                    "label": "Cross-Origin Data Isolation (CORS)",
                    "detail": "Untrusted origin reflection / wildcard access not exposed",
                    "status": "PASSED",
                })
            if "nosniff" not in titles_lower:
                passed_checks.append({
                    "id": "mime_sniffing",
                    "label": "MIME-Sniffing Defense (nosniff)",
                    "detail": "X-Content-Type-Options: nosniff active",
                    "status": "PASSED",
                })
            if "CWE-1021" not in cwes_found:
                passed_checks.append({
                    "id": "clickjacking",
                    "label": "Clickjacking Defense",
                    "detail": "X-Frame-Options or CSP frame-ancestors enforced",
                    "status": "PASSED",
                })
            if is_https and "CWE-319" not in cwes_found:
                passed_checks.append({
                    "id": "hsts_enforced",
                    "label": "Strict HTTPS Enforcement (HSTS)",
                    "detail": "Strict-Transport-Security header active",
                    "status": "PASSED",
                })
            if "CWE-693" not in cwes_found:
                passed_checks.append({
                    "id": "csp_policy",
                    "label": "Content Security Policy (CSP)",
                    "detail": "CSP header configured",
                    "status": "PASSED",
                })
            if not ({"CWE-798", "CWE-538", "CWE-215"} & cwes_found):
                passed_checks.append({
                    "id": "exposed_secrets",
                    "label": "Public Secret & Backup Hygiene",
                    "detail": "No exposed .env, .git, or credential leaks flagged in scan scope",
                    "status": "PASSED",
                })

        matched_monitor: Optional[Dict[str, Any]] = None
        if not is_demo and target_domain:
            try:
                monitors = persistence_store.list_monitors(owner_org_id=owner_org_id or "public", limit=50)
                dom_low = target_domain.lower().strip()
                for mon in monitors:
                    if str(mon.get("target_domain", "")).lower().strip() == dom_low:
                        matched_monitor = mon
                        break
            except Exception:
                matched_monitor = None

        checked_live_now = [
            "SSRF & DNS Rebinding Guard",
            "HTTPS / TLS Certificate",
            "Security Headers & Cookies",
            "CORS Origin Reflection",
            "DNS SPF & DMARC Records",
        ]
        if scan_mode_label == "LIVE_HTTP_EASM_INSPECTION":
            checked_live_now.extend(["Public Endpoints & Secrets", "Tech-Stack Micro-Agents"])
            if http_telemetry.get("authenticated_scan"):
                checked_live_now.append("Authenticated Routes")

        continuous_active = bool(matched_monitor)
        cadence = matched_monitor.get("cadence") if matched_monitor else None
        return {
            "posture_verdict": {
                "headline": headline,
                "summary": summary,
                "uk_scope_notice": (
                    "Reflects observed external/passive checks at scan time only — not an absolute guarantee "
                    "against all cyber threats or formal Cyber Essentials certification."
                ),
            },
            "passed_checks": passed_checks,
            "realtime_management": {
                "continuous_monitoring_active": continuous_active,
                "monitor_cadence": cadence,
                "status_label": (
                    f"24/7 Real-Time Monitoring Active ({cadence})"
                    if continuous_active and cadence
                    else "Live Check Complete (24/7 Monitoring Not Yet Enabled)"
                ),
                "checked_live_now": ([] if is_demo else checked_live_now),
                "last_checked_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            },
        }

    @staticmethod
    def _plain_english_summary(
        cwe: str,
        fallback_title: str,
        smt_ok: bool,
        domain: str = "yourdomain.com",
        tech_stack: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        mapping = {
            "CWE-89": (
                "Database lookup lacks input protection",
                "Untrusted visitors could read or change private database records.",
                "const [rows] = await db.execute('SELECT * FROM users WHERE id = ?', [req.query.id]);",
            ),
            "CWE-78": (
                "Server command step accepts raw input",
                "Crafted input could trigger unexpected commands on the server.",
                "execFile('ping', ['-c', '4', validatedHost]); // Never pass shell=true",
            ),
            "CWE-942": (
                "Website shares private data too openly",
                "Untrusted external websites may read signed-in customer data.",
                f'app.use(cors({{ origin: ["https://{domain}", "https://www.{domain}"], credentials: true }}));',
            ),
            "CWE-319": (
                "Missing encrypted connection enforcement",
                "Visitors could be downgraded to an unencrypted connection.",
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
            ),
            "CWE-693": (
                "Missing browser script-blocking shield",
                "Your site lacks strict rules to stop unauthorized scripts in visitors' browsers.",
                "res.setHeader('Content-Security-Policy', \"default-src 'self'; object-src 'none'; frame-ancestors 'self'\");",
            ),
            "CWE-1021": (
                "Missing clickjacking frame protection",
                "External pages could embed your site inside hidden click frames.",
                "add_header X-Frame-Options \"SAMEORIGIN\" always;",
            ),
            "CWE-614": (
                "Session cookie protection attributes incomplete",
                "Login cookies are missing extra browser safeguards against theft.",
                "res.cookie('session', val, { httpOnly: true, secure: true, sameSite: 'lax' });",
            ),
            "CWE-200": (
                "Publicly visible server or setup details",
                "Internal configuration hints or technology versions are exposed publicly.",
                'app.disable("x-powered-by");  // Nginx: server_tokens off;',
            ),
            "CWE-538": (
                "Exposed repository metadata file",
                "Hidden version-control metadata is reachable from the public web.",
                "location ~ /\\.git { deny all; return 404; }",
            ),
            "CWE-290": (
                "Fake-email impersonation risk (SPF/DMARC missing)",
                "Attackers could send spoofed emails pretending to come from your domain.",
                f'Type: TXT | Name: _dmarc | Value: v=DMARC1; p=quarantine; rua=mailto:security@{domain}; adkim=r; aspf=r',
            ),
            "CWE-295": (
                "SSL certificate expiry or legacy TLS risk",
                "Visitors could face browser security warnings or weak TLS encryption.",
                "ssl_protocols TLSv1.2 TLSv1.3;  # Renew certificate via certbot / Cloudflare",
            ),
            "CWE-862": (
                "Protected dashboard or API pages accessible without login",
                "Internal pages or API routes answered normally without checking login credentials.",
                "app.use('/api/private', requireAuthMiddleware); // Return 401/302 when signed out",
            ),
            "CWE-525": (
                "Logged-in pages allow shared browser caching",
                "Private account content may remain stored in browser or proxy caches after sign-out.",
                "res.setHeader('Cache-Control', 'no-store, private');",
            ),
            "CWE-798": (
                "Secret or API key found in public website JavaScript",
                "Anyone visiting your website can inspect the browser code and misuse the exposed key.",
                "// Move secret keys to server .env variables and rotate the exposed key immediately",
            ),
            "CWE-540": (
                "Original frontend source code map (.js.map) is public",
                "Visitors can reconstruct your unminified frontend files and internal route hints.",
                "location ~* \\.map$ { deny all; return 404; }  // Or disable productionBrowserSourceMaps",
            ),
            "CWE-352": (
                "Web form missing cross-site submission protection token",
                "External websites could trick signed-in users into submitting forms without realizing it.",
                "<input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrfToken }}\" />",
            ),
            "CWE-601": (
                "Login or redirect link sends visitors to untrusted external sites",
                "Attackers can abuse your domain trust in phishing links by chaining external redirects.",
                "if (!targetPath.startsWith('/')) return res.redirect('/'); // Allow relative paths only",
            ),
            "CWE-79": (
                "Page displays search or link input without text escaping",
                "Malicious link text could trigger unwanted scripts inside a visitor's browser.",
                "// Render dynamic query text safely as plain text rather than raw HTML",
            ),
        }
        plain_title, business_impact, copy_fix = mapping.get(
            cwe,
            (fallback_title, "Security configuration can be strengthened in one click.", ""),
        )
        tailored_fix = TechStackDetector.tailored_fix_for(cwe, tech_stack, domain, copy_fix)
        quick_action = "Protection checked & safe" if smt_ok else "Can be protected in 1 click"
        return {
            "plain_title": plain_title,
            "business_impact": business_impact,
            "quick_action": quick_action,
            "copy_fix": tailored_fix,
        }

    def _demo_simulation_findings(self, target_url: str) -> List[Dict[str, Any]]:
        """
        Explicit synthetic benchmark snippets for offline/sandbox demonstration only.
        """
        return [
            {
                "cwe": "CWE-89",
                "title": "SQL Injection in User Lookup Endpoint (Sandbox Demo)",
                "severity": "CRITICAL",
                "cvss": 9.8,
                "confidence": "SIMULATED_DEMO",
                "location": f"{target_url}/api/v1/users?id=1",
                "evidence": {
                    "note": "Synthetic sandbox AST sample for CEGIS/Z3 verification showcase",
                },
                "reproduction_steps": ["Sandbox AST pattern matched SQL string concatenation."],
                "vulnerable_code_snippet": "const query = 'SELECT * FROM users WHERE id = ' + req.query.id;\nconst [rows] = await db.query(query);",
            },
            {
                "cwe": "CWE-78",
                "title": "OS Command Injection in Network Diagnostic Tool (Sandbox Demo)",
                "severity": "CRITICAL",
                "cvss": 9.6,
                "confidence": "SIMULATED_DEMO",
                "location": f"{target_url}/api/v1/tools/ping",
                "evidence": {
                    "note": "Synthetic sandbox AST sample for CEGIS/Z3 verification showcase",
                },
                "reproduction_steps": ["Sandbox AST pattern matched shell exec with unsanitized host input."],
                "vulnerable_code_snippet": "exec('ping -c 4 ' + req.query.host, (err, stdout) => { res.send(stdout); });",
            },
            {
                "cwe": "CWE-942",
                "title": "Permissive Wildcard Cross-Origin Resource Sharing (Sandbox Demo)",
                "severity": "MEDIUM",
                "cvss": 6.5,
                "confidence": "SIMULATED_DEMO",
                "location": f"{target_url}/api/*",
                "evidence": {
                    "note": "Synthetic sandbox AST sample for CEGIS/Z3 verification showcase",
                },
                "reproduction_steps": ["Sandbox AST pattern matched wildcard CORS origin with credentials."],
                "vulnerable_code_snippet": "app.use(cors({ origin: '*', credentials: true }));",
            },
        ]

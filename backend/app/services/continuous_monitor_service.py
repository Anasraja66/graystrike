"""
24/7 Continuous Website Monitoring & Score-Drop Alert Service.
Manages tenant-scoped recurring monitors, executes SSRF-guarded scans via UnifiedAuditService,
detects score drops or threshold breaches, persists alert receipts, and runs due checks asynchronously.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from typing import Any, Dict, List, Optional

from backend.app.services.domain_verification import domain_verification_service
from backend.app.services.autonomous_stage3_engine import AutonomousStage3Engine
from backend.app.services.email_notifier import send_security_notification
from backend.app.services.persistence_store import persistence_store
from backend.app.services.ssrf_guard import SSRFGuard, SSRFBlockedError
from backend.app.services.unified_audit_service import AuditRequest, UnifiedAuditService

logger = logging.getLogger("graystrike.monitor")


class ContinuousMonitorService:
    """Orchestrates recurring security monitors and score-drop alerts."""

    CADENCE_SECONDS: Dict[str, int] = {
        "hourly": 3600,
        "daily": 86400,
        "weekly": 604800,
    }

    def __init__(self, audit_service: Optional[UnifiedAuditService] = None) -> None:
        self.audit_service = audit_service or UnifiedAuditService()

    def create_monitor(
        self,
        target_url: str,
        owner_org_id: str,
        owner_user_id: Optional[str] = None,
        cadence: str = "weekly",
        scan_mode: str = "public",
        alert_threshold_score: int = 80,
        alert_email: Optional[str] = None,
        run_immediately: bool = False,
    ) -> Dict[str, Any]:
        """Registers an SSRF-validated recurring monitor cleanly scoped to an organization."""
        norm_cadence = cadence.strip().lower()
        if norm_cadence not in self.CADENCE_SECONDS:
            raise ValueError("Cadence must be 'hourly', 'daily', or 'weekly'.")

        norm_mode = scan_mode.strip().lower()
        if norm_mode not in {"public", "live"}:
            raise ValueError("Monitor scan_mode must be 'public' or 'live'.")

        validated = SSRFGuard.validate_url(target_url, resolve_dns=True)
        domain = validated.hostname

        if norm_mode == "live" and not domain_verification_service.is_verified(domain):
            raise PermissionError(
                f"Full Site 24/7 Monitoring requires domain ownership verification for '{domain}'. Use 'public' mode or verify ownership first."
            )

        now = time.time()
        interval = self.CADENCE_SECONDS[norm_cadence]
        monitor_id = f"mon_{uuid.uuid4().hex[:10]}"
        record: Dict[str, Any] = {
            "monitor_id": monitor_id,
            "owner_org_id": owner_org_id,
            "owner_user_id": owner_user_id,
            "target_url": validated.normalized_url,
            "target_domain": domain,
            "cadence": norm_cadence,
            "scan_mode": norm_mode,
            "enabled": True,
            "alert_threshold_score": max(1, min(100, int(alert_threshold_score))),
            "alert_email": (alert_email or "").strip() or None,
            "last_run_at": None,
            "next_run_at": now + interval,
            "last_score": None,
            "last_audit_id": None,
            "last_status": "SCHEDULED",
            "created_at": now,
        }
        persistence_store.upsert_monitor(record)

        if run_immediately:
            return self.run_monitor_now(monitor_id=monitor_id, owner_org_id=owner_org_id)
        return {"monitor": record, "alert": None, "audit": None}

    def run_monitor_now(
        self,
        monitor_id: str,
        owner_org_id: Optional[str] = None,
        allow_public: bool = False,
    ) -> Dict[str, Any]:
        """Executes a monitor check now, evaluates threshold/regression alerts, and schedules next run."""
        monitor = persistence_store.get_monitor(monitor_id)
        if not monitor:
            raise KeyError(f"Monitor '{monitor_id}' not found.")

        if owner_org_id is not None:
            allowed = {owner_org_id}
            if allow_public:
                allowed.add("public")
            if monitor.get("owner_org_id") not in allowed:
                raise PermissionError("Monitor belongs to a different organization.")

        audit_req = AuditRequest(
            target_url=monitor["target_url"],
            client_name="GrayStrike 24/7 Monitor",
            environment="ci_cd_sandbox",
            user_role="owner",
            auto_remediate=True,
            scan_mode=monitor.get("scan_mode", "public"),
            require_verified_domain=monitor.get("scan_mode", "public") == "live",
        )
        audit_res = self.audit_service.run_url_security_audit(
            audit_req,
            owner_org_id=monitor["owner_org_id"],
            owner_user_id=monitor.get("owner_user_id"),
        )

        now = time.time()
        cadence = monitor.get("cadence", "weekly")
        interval = self.CADENCE_SECONDS.get(cadence, 604800)
        previous_score = monitor.get("last_score")
        threshold = int(monitor.get("alert_threshold_score", 80))
        drift_summary: Optional[Dict[str, Any]] = None

        alert_record: Optional[Dict[str, Any]] = None
        if audit_res.get("status") in {"TARGET_UNREACHABLE", "BLOCKED_SSRF_RISK", "BLOCKED_UNVERIFIED_DOMAIN"}:
            monitor["last_status"] = audit_res.get("status")
            monitor["last_run_at"] = now
            monitor["next_run_at"] = now + interval
            alert_record = persistence_store.save_monitor_alert({
                "alert_id": f"alt_{uuid.uuid4().hex[:10]}",
                "monitor_id": monitor_id,
                "owner_org_id": monitor["owner_org_id"],
                "target_domain": monitor["target_domain"],
                "previous_score": previous_score,
                "current_score": 0,
                "score_delta": -int(previous_score or 0),
                "severity": "HIGH",
                "message": f"24/7 Monitor alert: {monitor['target_domain']} check returned {audit_res.get('status')}.",
                "acknowledged": False,
                "created_at": now,
            })
        else:
            current_score = int(audit_res.get("security_score", 85))
            score_delta = (current_score - int(previous_score)) if previous_score is not None else 0
            curr_findings = list(audit_res.get("findings") or [])
            drift_summary = AutonomousStage3Engine.compute_monitor_drift(
                monitor.get("last_findings_snapshot"),
                curr_findings,
            )
            monitor["last_score"] = current_score
            monitor["last_audit_id"] = audit_res.get("audit_id")
            monitor["last_status"] = "HEALTHY" if current_score >= threshold else "BELOW_TARGET"
            monitor["last_run_at"] = now
            monitor["next_run_at"] = now + interval
            monitor["last_drift_summary"] = drift_summary
            monitor["last_findings_snapshot"] = [
                {
                    "cwe": str(f.get("cwe") or ""),
                    "title": (f.get("business_summary") or {}).get("plain_title") or f.get("title") or "Check",
                    "severity": str(f.get("severity") or "MEDIUM"),
                }
                for f in curr_findings
                if f.get("cwe")
            ]

            new_items = drift_summary.get("newly_introduced") or []
            if (previous_score is not None and score_delta < 0) or current_score < threshold or len(new_items) > 0:
                sev = "HIGH" if current_score < 55 or score_delta <= -15 else "MEDIUM"
                reason = (
                    f"score dropped by {abs(score_delta)} pts ({previous_score}/100 -> {current_score}/100)"
                    if previous_score is not None and score_delta < 0
                    else (
                        f"detected {len(new_items)} new security drift gap(s): {', '.join(i['title'] for i in new_items[:2])}"
                        if len(new_items) > 0 and current_score >= threshold
                        else f"score ({current_score}/100) is below your target ({threshold}/100)"
                    )
                )
                alert_record = persistence_store.save_monitor_alert({
                    "alert_id": f"alt_{uuid.uuid4().hex[:10]}",
                    "monitor_id": monitor_id,
                    "owner_org_id": monitor["owner_org_id"],
                    "target_domain": monitor["target_domain"],
                    "previous_score": previous_score,
                    "current_score": current_score,
                    "score_delta": score_delta,
                    "severity": sev,
                    "drift": drift_summary,
                    "message": f"Security alert for {monitor['target_domain']}: {reason} ({audit_res.get('findings_count', 0)} items flagged).",
                    "acknowledged": False,
                    "created_at": now,
                })

        persistence_store.upsert_monitor(monitor)
        if alert_record and monitor.get("alert_email"):
            send_security_notification(
                recipient=monitor["alert_email"],
                subject=f"[GrayStrike Alert] {alert_record['target_domain']} ({alert_record['severity']})",
                body=alert_record["message"],
            )

        return {"monitor": monitor, "alert": alert_record, "audit": audit_res, "drift": drift_summary}

    def list_org_monitoring(self, owner_org_id: str) -> Dict[str, Any]:
        monitors = persistence_store.list_monitors(owner_org_id=owner_org_id, limit=50)
        alerts = persistence_store.list_monitor_alerts(owner_org_id=owner_org_id, limit=30)
        unack = sum(1 for a in alerts if not a.get("acknowledged"))
        return {
            "monitors_count": len(monitors),
            "unacknowledged_count": unack,
            "monitors": monitors,
            "alerts": alerts,
        }

    def delete_monitor(self, monitor_id: str, owner_org_id: str, allow_public: bool = False) -> bool:
        return persistence_store.delete_monitor(monitor_id, owner_org_id=owner_org_id, allow_public=allow_public)

    def ack_alert(self, alert_id: str, owner_org_id: str, allow_public: bool = False) -> Optional[Dict[str, Any]]:
        return persistence_store.ack_monitor_alert(alert_id, owner_org_id=owner_org_id, allow_public=allow_public)

    async def run_due_monitors(self) -> int:
        """Executes all scheduled monitors whose next_run_at <= now without blocking the event loop."""
        due = persistence_store.list_monitors(only_due_before=time.time(), limit=20)
        executed = 0
        for mon in due:
            try:
                await asyncio.to_thread(self.run_monitor_now, mon["monitor_id"], mon["owner_org_id"], True)
                executed += 1
            except Exception as exc:
                logger.warning("Due monitor %s failed: %s", mon.get("monitor_id"), exc)
        return executed


continuous_monitor_service = ContinuousMonitorService()

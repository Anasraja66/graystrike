"""
Audit Telemetry Store & Sliding-Window Rate Limiter
Provides:
1. Per-key sliding-window rate limiting to protect against uncontrolled scan abuse.
2. Append-only audit log recording agent decisions, dissent, Z3 verdicts, and approval gates.
"""

import os
import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Deque, Dict, List, Optional

from backend.app.services.persistence_store import persistence_store


class RateLimitExceededError(RuntimeError):
    """Raised when a caller exceeds the configured audit scan rate limit."""


class SlidingWindowRateLimiter:
    """Sliding-window rate limiter using Redis sorted sets when configured, with local fallback."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 60, redis_url: Optional[str] = None):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()
        self._redis = None
        url = redis_url if redis_url is not None else os.getenv("REDIS_URL", "")
        if url:
            try:
                import redis  # type: ignore

                client = redis.Redis.from_url(url, socket_connect_timeout=0.4, socket_timeout=0.4)
                client.ping()
                self._redis = client
            except Exception:
                self._redis = None

    def check_and_consume(self, key: str) -> None:
        now = time.time()
        cutoff = now - self.window_seconds

        if self._redis is not None:
            try:
                redis_key = f"graystrike:ratelimit:{key}"
                pipe = self._redis.pipeline()
                pipe.zremrangebyscore(redis_key, 0, cutoff)
                pipe.zcard(redis_key)
                _, current_count = pipe.execute()
                if int(current_count) >= self.max_requests:
                    raise RateLimitExceededError(
                        f"Rate limit exceeded for '{key}': max {self.max_requests} requests per {self.window_seconds}s."
                    )
                member = f"{now}:{uuid.uuid4().hex[:8]}"
                pipe2 = self._redis.pipeline()
                pipe2.zadd(redis_key, {member: now})
                pipe2.expire(redis_key, self.window_seconds + 5)
                pipe2.execute()
                return
            except RateLimitExceededError:
                raise
            except Exception:
                # Fall back to in-process rate limiting if Redis becomes unreachable
                pass

        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                raise RateLimitExceededError(
                    f"Rate limit exceeded for '{key}': max {self.max_requests} requests per {self.window_seconds}s."
                )
            bucket.append(now)


class AuditTelemetryStore:
    """DB-backed append-only store for GrayStrike audit receipts, tenant isolation, and human gates."""

    def __init__(self, max_entries: int = 200):
        self._max_entries = max_entries

    def record_audit(
        self,
        audit_payload: Dict[str, Any],
        owner_org_id: str = "public",
        owner_user_id: Optional[str] = None,
    ) -> str:
        audit_id = f"aud_{uuid.uuid4().hex[:10]}"
        entry = {
            "audit_id": audit_id,
            "timestamp": time.time(),
            "owner_org_id": owner_org_id or "public",
            "scan_mode": audit_payload.get("scan_mode", "UNKNOWN"),
            "target_url": audit_payload.get("target_url"),
            "target_domain": audit_payload.get("target_domain"),
            "security_score": audit_payload.get("security_score"),
            "risk_band": audit_payload.get("risk_band"),
            "status": audit_payload.get("status"),
            "findings_count": audit_payload.get("findings_count", 0),
            "baseline_findings": [
                {
                    "cwe": str(f.get("cwe") or ""),
                    "title": (f.get("business_summary") or {}).get("plain_title") or f.get("title") or "Security check",
                    "severity": str(f.get("severity") or "MEDIUM"),
                    "location": str(f.get("location") or ""),
                }
                for f in audit_payload.get("findings", [])
                if f.get("cwe")
            ],
            "findings_summary": [
                {
                    "cwe": str(f.get("cwe") or ""),
                    "title": (f.get("business_summary") or {}).get("plain_title") or f.get("title") or "Security check",
                    "severity": str(f.get("severity") or "MEDIUM"),
                }
                for f in audit_payload.get("findings", [])
                if f.get("cwe")
            ],
            "z3_verdicts": [
                {"cwe": f.get("cwe"), "z3_verdict": f.get("z3_verdict"), "smt_verified": f.get("smt_verified")}
                for f in audit_payload.get("findings", [])
            ],
            "agent_audit_log": audit_payload.get("agent_audit_log", []),
            "human_approval_gate": audit_payload.get("human_approval_gate", {"status": "AWAITING_HUMAN_APPROVAL"}),
        }
        persistence_store.save_audit(entry, owner_org_id=owner_org_id or "public", owner_user_id=owner_user_id)
        return audit_id

    def compute_before_after_comparison(
        self,
        target_domain: str,
        current_score: int,
        current_findings: List[Dict[str, Any]],
        owner_org_id: str = "public",
    ) -> Dict[str, Any]:
        """Compares a real live scan against the most recent prior real scan for the same domain & tenant."""
        history = self.get_recent_logs(
            limit=50,
            owner_org_id=owner_org_id,
            include_public=(owner_org_id == "public"),
        )
        previous_entry: Optional[Dict[str, Any]] = None
        for rec in history:
            if rec.get("target_domain") != target_domain:
                continue
            if rec.get("scan_mode") == "SANDBOX_DEMO_SIMULATION":
                continue
            if isinstance(rec.get("security_score"), int):
                previous_entry = rec
                break

        if not previous_entry:
            return {"has_previous": False}

        prev_score = int(previous_entry["security_score"])
        prev_items = previous_entry.get("findings_summary") or [
            {"cwe": str(z.get("cwe") or ""), "title": str(z.get("cwe") or "Check"), "severity": "MEDIUM"}
            for z in (previous_entry.get("z3_verdicts") or [])
            if z.get("cwe")
        ]
        current_cwes = {str(f.get("cwe") or "") for f in current_findings if f.get("cwe")}
        resolved_issues: List[Dict[str, str]] = []
        seen_resolved: set = set()
        for item in prev_items:
            cwe = str(item.get("cwe") or "")
            if cwe and cwe not in current_cwes and cwe not in seen_resolved:
                seen_resolved.add(cwe)
                resolved_issues.append({
                    "cwe": cwe,
                    "title": str(item.get("title") or cwe),
                    "severity": str(item.get("severity") or "MEDIUM"),
                })

        return {
            "has_previous": True,
            "previous_audit_id": previous_entry.get("audit_id"),
            "previous_timestamp": previous_entry.get("timestamp"),
            "previous_score": prev_score,
            "current_score": current_score,
            "score_delta": current_score - prev_score,
            "previous_findings_count": int(previous_entry.get("findings_count") or len(prev_items)),
            "current_findings_count": len(current_findings),
            "resolved_issues": resolved_issues,
        }

    def get_recent_logs(
        self,
        limit: int = 20,
        owner_org_id: Optional[str] = None,
        include_public: bool = False,
    ) -> List[Dict[str, Any]]:
        return persistence_store.get_recent_audits(
            limit=limit,
            owner_org_id=owner_org_id,
            include_public=include_public,
        )

    def get_audit(
        self,
        audit_id: str,
        owner_org_id: Optional[str] = None,
        allow_public: bool = False,
    ) -> Optional[Dict[str, Any]]:
        return persistence_store.get_audit_by_id(
            audit_id=audit_id,
            owner_org_id=owner_org_id,
            allow_public=allow_public,
        )

    def update_human_decision(
        self,
        audit_id: str,
        decision: str,
        reviewer: str,
        owner_org_id: Optional[str] = None,
        allow_public: bool = False,
    ) -> Optional[Dict[str, Any]]:
        return persistence_store.update_audit_decision(
            audit_id=audit_id,
            decision=decision,
            reviewer=reviewer,
            owner_org_id=owner_org_id,
            allow_public=allow_public,
        )

    def reset(self) -> None:
        persistence_store.clear_all_audits()


audit_rate_limiter = SlidingWindowRateLimiter(max_requests=25, window_seconds=60)
audit_telemetry_store = AuditTelemetryStore()

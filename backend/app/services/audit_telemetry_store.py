"""
Audit Telemetry Store & Sliding-Window Rate Limiter
Provides:
1. Per-key sliding-window rate limiting to protect against uncontrolled scan abuse.
2. Append-only audit log recording agent decisions, dissent, Z3 verdicts, and approval gates.
"""

import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Deque, Dict, List, Optional


class RateLimitExceededError(RuntimeError):
    """Raised when a caller exceeds the configured audit scan rate limit."""


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client/domain."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check_and_consume(self, key: str) -> None:
        now = time.time()
        cutoff = now - self.window_seconds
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
    """In-memory append-only store for recent GrayStrike audit receipts and agent logs."""

    def __init__(self, max_entries: int = 200):
        self._records: Deque[Dict[str, Any]] = deque(maxlen=max_entries)
        self._by_id: Dict[str, Dict[str, Any]] = {}
        self._lock = Lock()

    def record_audit(self, audit_payload: Dict[str, Any]) -> str:
        audit_id = f"aud_{uuid.uuid4().hex[:10]}"
        entry = {
            "audit_id": audit_id,
            "timestamp": time.time(),
            "scan_mode": audit_payload.get("scan_mode", "UNKNOWN"),
            "target_domain": audit_payload.get("target_domain"),
            "status": audit_payload.get("status"),
            "findings_count": audit_payload.get("findings_count", 0),
            "z3_verdicts": [
                {"cwe": f.get("cwe"), "z3_verdict": f.get("z3_verdict"), "smt_verified": f.get("smt_verified")}
                for f in audit_payload.get("findings", [])
            ],
            "agent_audit_log": audit_payload.get("agent_audit_log", []),
            "human_approval_gate": audit_payload.get("human_approval_gate", {"status": "AWAITING_HUMAN_APPROVAL"}),
        }
        with self._lock:
            self._records.appendleft(entry)
            self._by_id[audit_id] = entry
        return audit_id

    def get_recent_logs(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._records)[: max(1, min(limit, 100))]

    def update_human_decision(self, audit_id: str, decision: str, reviewer: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._by_id.get(audit_id)
            if not entry:
                return None
            entry["human_approval_gate"] = {
                "status": "APPROVED_BY_HUMAN" if decision == "approve" else "ROLLED_BACK_BY_HUMAN",
                "reviewer": reviewer,
                "updated_at": time.time(),
            }
            return entry


audit_rate_limiter = SlidingWindowRateLimiter(max_requests=25, window_seconds=60)
audit_telemetry_store = AuditTelemetryStore()

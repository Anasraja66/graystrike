from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import Boolean, Column, Float, Integer, String, Text, create_engine, delete, desc
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


def resolve_sync_db_url() -> str:
    """Resolves a synchronous SQLAlchemy URL supporting both local SQLite and production PostgreSQL."""
    explicit = os.getenv("GRAYSTRIKE_STATE_DB_URL", "").strip()
    if explicit:
        return explicit

    raw = os.getenv("DATABASE_URL", "").strip()
    if not raw:
        return "sqlite:///./graystrike_state.db"

    if raw.startswith("postgres://"):
        return "postgresql+psycopg2://" + raw[len("postgres://"):]
    if raw.startswith("postgresql+asyncpg://"):
        return "postgresql+psycopg2://" + raw[len("postgresql+asyncpg://"):]
    if raw.startswith("sqlite+aiosqlite://"):
        return "sqlite:///./graystrike_state.db"
    return raw


class DomainVerificationRow(Base):
    __tablename__ = "gs_verified_domains"

    domain = Column(String(255), primary_key=True)
    normalized_url = Column(String(512), nullable=False)
    token = Column(String(128), nullable=False)
    challenge_expires_at = Column(Float, nullable=True)
    is_verified = Column(Boolean, default=False, nullable=False)
    method = Column(String(64), nullable=True)
    verified_at = Column(Float, nullable=True)
    verified_expires_at = Column(Float, nullable=True)


class AuditLogRow(Base):
    __tablename__ = "gs_audit_logs"

    audit_id = Column(String(64), primary_key=True)
    timestamp = Column(Float, index=True, nullable=False)
    owner_org_id = Column(String(128), index=True, nullable=False, default="public")
    owner_user_id = Column(String(128), nullable=True)
    scan_mode = Column(String(64), nullable=False)
    target_domain = Column(String(255), nullable=True)
    status = Column(String(64), nullable=False)
    findings_count = Column(Integer, default=0, nullable=False)
    payload_json = Column(Text, nullable=False)


class CloudShieldRow(Base):
    __tablename__ = "gs_cloud_shields"

    domain = Column(String(255), primary_key=True)
    shield_id = Column(String(64), nullable=False)
    provider = Column(String(32), nullable=False)
    remote_deployed = Column(Boolean, default=False, nullable=False)
    payload_json = Column(Text, nullable=False)
    updated_at = Column(Float, nullable=False)


class TeamRemediationRow(Base):
    __tablename__ = "gs_team_requests"

    request_id = Column(String(64), primary_key=True)
    audit_id = Column(String(64), index=True, nullable=False)
    owner_org_id = Column(String(128), index=True, nullable=False)
    requester_email = Column(String(255), nullable=False)
    target_domain = Column(String(255), nullable=False)
    security_score = Column(Integer, default=0, nullable=False)
    preferred_channel = Column(String(32), nullable=False)
    contact_handle = Column(String(255), nullable=False)
    status = Column(String(32), default="REQUESTED", nullable=False)
    created_at = Column(Float, index=True, nullable=False)
    payload_json = Column(Text, nullable=False)


class MonitorRow(Base):
    __tablename__ = "gs_monitors"

    monitor_id = Column(String(64), primary_key=True)
    owner_org_id = Column(String(128), index=True, nullable=False)
    owner_user_id = Column(String(128), nullable=True)
    target_url = Column(String(512), nullable=False)
    target_domain = Column(String(255), nullable=False)
    cadence = Column(String(32), default="weekly", nullable=False)
    scan_mode = Column(String(32), default="public", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    alert_threshold_score = Column(Integer, default=80, nullable=False)
    alert_email = Column(String(255), nullable=True)
    last_run_at = Column(Float, nullable=True)
    next_run_at = Column(Float, index=True, nullable=True)
    last_score = Column(Integer, nullable=True)
    last_audit_id = Column(String(64), nullable=True)
    created_at = Column(Float, index=True, nullable=False)
    payload_json = Column(Text, nullable=False)


class MonitorAlertRow(Base):
    __tablename__ = "gs_monitor_alerts"

    alert_id = Column(String(64), primary_key=True)
    monitor_id = Column(String(64), index=True, nullable=False)
    owner_org_id = Column(String(128), index=True, nullable=False)
    target_domain = Column(String(255), nullable=False)
    previous_score = Column(Integer, nullable=True)
    current_score = Column(Integer, nullable=False)
    score_delta = Column(Integer, default=0, nullable=False)
    severity = Column(String(32), default="MEDIUM", nullable=False)
    message = Column(String(512), nullable=False)
    acknowledged = Column(Boolean, default=False, nullable=False)
    created_at = Column(Float, index=True, nullable=False)
    payload_json = Column(Text, nullable=False)


class GuardApiKeyRow(Base):
    __tablename__ = "gs_guard_api_keys"

    key_id = Column(String(64), primary_key=True)
    owner_org_id = Column(String(128), index=True, nullable=False)
    label = Column(String(128), nullable=False)
    key_prefix = Column(String(32), nullable=False)
    key_hash = Column(String(64), unique=True, index=True, nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    created_by = Column(String(255), nullable=True)
    created_at = Column(Float, index=True, nullable=False)
    last_used_at = Column(Float, nullable=True)


class LoginOtpRow(Base):
    __tablename__ = "gs_login_otps"

    otp_id = Column(String(64), primary_key=True)
    email = Column(String(255), index=True, nullable=False)
    purpose = Column(String(32), default="login", nullable=False)
    otp_hash = Column(String(64), nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    used = Column(Boolean, default=False, nullable=False)
    expires_at = Column(Float, nullable=False)
    created_at = Column(Float, index=True, nullable=False)


class MarketingContactRow(Base):
    __tablename__ = "gs_marketing_contacts"

    email = Column(String(255), primary_key=True)
    full_name = Column(String(255), nullable=True)
    org_name = Column(String(255), nullable=True)
    auth_provider = Column(String(32), default="email", nullable=False)
    marketing_opt_in = Column(Boolean, default=False, nullable=False)
    unsubscribed = Column(Boolean, default=False, nullable=False)
    unsubscribe_token = Column(String(64), nullable=False)
    welcome_email_sent = Column(Boolean, default=False, nullable=False)
    welcome_email_sent_at = Column(Float, nullable=True)
    welcome_delivery_status = Column(String(255), nullable=True)
    login_count = Column(Integer, default=1, nullable=False)
    first_seen_at = Column(Float, index=True, nullable=False)
    last_login_at = Column(Float, index=True, nullable=False)


class PersistenceStore:
    """Thread-safe persistent store for domains, audit trails, and edge shields."""

    def __init__(self, db_url: Optional[str] = None) -> None:
        self._lock = threading.Lock()
        self.db_url = db_url or resolve_sync_db_url()
        connect_args = {"check_same_thread": False} if self.db_url.startswith("sqlite") else {}
        kwargs: Dict[str, Any] = {"connect_args": connect_args}
        if not self.db_url.startswith("sqlite"):
            kwargs["pool_pre_ping"] = True
        self.engine = create_engine(self.db_url, **kwargs)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)
        Base.metadata.create_all(bind=self.engine)

    # ---------------------------------------------------------
    # Domain Verification Persistence
    # ---------------------------------------------------------
    def get_domain(self, domain: str) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(DomainVerificationRow, domain)
            if not row:
                return None
            return {
                "domain": row.domain,
                "normalized_url": row.normalized_url,
                "token": row.token,
                "challenge_expires_at": row.challenge_expires_at,
                "is_verified": row.is_verified,
                "method": row.method,
                "verified_at": row.verified_at,
                "verified_expires_at": row.verified_expires_at,
            }

    def save_domain_challenge(self, domain: str, normalized_url: str, token: str, expires_at: float) -> None:
        with self._lock, self.SessionLocal() as db:
            row = db.get(DomainVerificationRow, domain)
            if not row:
                row = DomainVerificationRow(
                    domain=domain,
                    normalized_url=normalized_url,
                    token=token,
                    challenge_expires_at=expires_at,
                    is_verified=False,
                )
                db.add(row)
            else:
                row.normalized_url = normalized_url
                row.token = token
                row.challenge_expires_at = expires_at
            db.commit()

    def mark_domain_verified(self, domain: str, method: str, token: str, verified_at: float, expires_at: float) -> None:
        with self._lock, self.SessionLocal() as db:
            row = db.get(DomainVerificationRow, domain)
            if not row:
                row = DomainVerificationRow(
                    domain=domain,
                    normalized_url=f"https://{domain}",
                    token=token,
                )
                db.add(row)
            row.is_verified = True
            row.method = method
            row.token = token
            row.verified_at = verified_at
            row.verified_expires_at = expires_at
            row.challenge_expires_at = None
            db.commit()

    def clear_domain(self, domain: str) -> None:
        with self._lock, self.SessionLocal() as db:
            db.execute(delete(DomainVerificationRow).where(DomainVerificationRow.domain == domain))
            db.commit()

    def clear_all_domains(self) -> None:
        with self._lock, self.SessionLocal() as db:
            db.execute(delete(DomainVerificationRow))
            db.commit()

    # ---------------------------------------------------------
    # Audit Telemetry Persistence
    # ---------------------------------------------------------
    def save_audit(self, entry: Dict[str, Any], owner_org_id: str = "public", owner_user_id: Optional[str] = None) -> None:
        with self._lock, self.SessionLocal() as db:
            row = AuditLogRow(
                audit_id=entry["audit_id"],
                timestamp=float(entry.get("timestamp", time.time())),
                owner_org_id=owner_org_id or "public",
                owner_user_id=owner_user_id,
                scan_mode=str(entry.get("scan_mode", "UNKNOWN")),
                target_domain=entry.get("target_domain"),
                status=str(entry.get("status", "UNKNOWN")),
                findings_count=int(entry.get("findings_count", 0)),
                payload_json=json.dumps({**entry, "owner_org_id": owner_org_id or "public"}),
            )
            db.merge(row)
            db.commit()

    def get_recent_audits(
        self,
        limit: int = 20,
        owner_org_id: Optional[str] = None,
        include_public: bool = False,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self._lock, self.SessionLocal() as db:
            query = db.query(AuditLogRow)
            if owner_org_id is not None:
                if include_public:
                    query = query.filter(AuditLogRow.owner_org_id.in_([owner_org_id, "public"]))
                else:
                    query = query.filter(AuditLogRow.owner_org_id == owner_org_id)
            rows = query.order_by(desc(AuditLogRow.timestamp)).limit(safe_limit).all()
            return [json.loads(r.payload_json) for r in rows]

    def get_audit_by_id(
        self,
        audit_id: str,
        owner_org_id: Optional[str] = None,
        allow_public: bool = False,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(AuditLogRow, audit_id)
            if not row:
                return None
            if owner_org_id is not None:
                allowed = {owner_org_id}
                if allow_public:
                    allowed.add("public")
                if row.owner_org_id not in allowed:
                    raise PermissionError("Audit record belongs to a different organization.")
            return json.loads(row.payload_json)

    def update_audit_decision(
        self,
        audit_id: str,
        decision: str,
        reviewer: str,
        owner_org_id: Optional[str] = None,
        allow_public: bool = False,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(AuditLogRow, audit_id)
            if not row:
                return None
            if owner_org_id is not None:
                allowed = {owner_org_id}
                if allow_public:
                    allowed.add("public")
                if row.owner_org_id not in allowed:
                    raise PermissionError("Audit record belongs to a different organization.")

            entry = json.loads(row.payload_json)
            entry["human_approval_gate"] = {
                "status": "APPROVED_BY_HUMAN" if decision == "approve" else "ROLLED_BACK_BY_HUMAN",
                "reviewer": reviewer,
                "updated_at": time.time(),
            }
            row.payload_json = json.dumps(entry)
            db.commit()
            return entry

    def clear_all_audits(self) -> None:
        with self._lock, self.SessionLocal() as db:
            db.execute(delete(AuditLogRow))
            db.commit()

    # ---------------------------------------------------------
    # Cloud WAF Shield Persistence
    # ---------------------------------------------------------
    def save_shield(self, record: Dict[str, Any]) -> None:
        with self._lock, self.SessionLocal() as db:
            row = CloudShieldRow(
                domain=record["domain"],
                shield_id=record["shield_id"],
                provider=record["provider"],
                remote_deployed=bool(record.get("remote_deployed", False)),
                payload_json=json.dumps(record),
                updated_at=float(record.get("activated_at", time.time())),
            )
            db.merge(row)
            db.commit()

    def get_shield(self, domain: str) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(CloudShieldRow, domain)
            return json.loads(row.payload_json) if row else None

    def delete_shield(self, domain: str) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(CloudShieldRow, domain)
            if not row:
                return None
            existing = json.loads(row.payload_json)
            db.delete(row)
            db.commit()
            return existing

    # ---------------------------------------------------------
    # Managed Team Remediation Tickets
    # ---------------------------------------------------------
    def create_team_request(
        self,
        request_record: Dict[str, Any],
        owner_org_id: str,
        allow_public: bool = False,
    ) -> Optional[Dict[str, Any]]:
        audit_id = request_record["audit_id"]
        with self._lock, self.SessionLocal() as db:
            audit_row = db.get(AuditLogRow, audit_id)
            if not audit_row:
                return None
            allowed = {owner_org_id}
            if allow_public:
                allowed.add("public")
            if audit_row.owner_org_id not in allowed:
                raise PermissionError("Audit record belongs to a different organization.")

            row = TeamRemediationRow(
                request_id=request_record["request_id"],
                audit_id=audit_id,
                owner_org_id=owner_org_id,
                requester_email=request_record["requester_email"],
                target_domain=request_record["target_domain"],
                security_score=int(request_record.get("security_score") or 0),
                preferred_channel=request_record["preferred_channel"],
                contact_handle=request_record["contact_handle"],
                status=request_record.get("status", "REQUESTED"),
                created_at=float(request_record.get("created_at", time.time())),
                payload_json=json.dumps(request_record),
            )
            db.merge(row)
            db.commit()
            return request_record

    def get_team_requests(self, owner_org_id: str, limit: int = 20) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(TeamRemediationRow)
                .filter(TeamRemediationRow.owner_org_id == owner_org_id)
                .order_by(desc(TeamRemediationRow.created_at))
                .limit(safe_limit)
                .all()
            )
            return [json.loads(r.payload_json) for r in rows]

    def clear_all_team_requests(self) -> None:
        with self._lock, self.SessionLocal() as db:
            db.execute(delete(TeamRemediationRow))
            db.commit()

    # ---------------------------------------------------------
    # 24/7 Continuous Website Monitors & Score-Drop Alerts
    # ---------------------------------------------------------
    def upsert_monitor(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock, self.SessionLocal() as db:
            row = MonitorRow(
                monitor_id=record["monitor_id"],
                owner_org_id=record["owner_org_id"],
                owner_user_id=record.get("owner_user_id"),
                target_url=record["target_url"],
                target_domain=record["target_domain"],
                cadence=record.get("cadence", "weekly"),
                scan_mode=record.get("scan_mode", "public"),
                enabled=bool(record.get("enabled", True)),
                alert_threshold_score=int(record.get("alert_threshold_score", 80)),
                alert_email=record.get("alert_email"),
                last_run_at=record.get("last_run_at"),
                next_run_at=record.get("next_run_at"),
                last_score=record.get("last_score"),
                last_audit_id=record.get("last_audit_id"),
                created_at=float(record.get("created_at", time.time())),
                payload_json=json.dumps(record),
            )
            db.merge(row)
            db.commit()
            return record

    def get_monitor(self, monitor_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(MonitorRow, monitor_id)
            return json.loads(row.payload_json) if row else None

    def list_monitors(
        self,
        owner_org_id: Optional[str] = None,
        only_due_before: Optional[float] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self._lock, self.SessionLocal() as db:
            query = db.query(MonitorRow)
            if owner_org_id is not None:
                query = query.filter(MonitorRow.owner_org_id == owner_org_id)
            if only_due_before is not None:
                query = query.filter(
                    MonitorRow.enabled.is_(True),
                    MonitorRow.next_run_at.isnot(None),
                    MonitorRow.next_run_at <= float(only_due_before),
                )
            rows = query.order_by(desc(MonitorRow.created_at)).limit(safe_limit).all()
            return [json.loads(r.payload_json) for r in rows]

    def delete_monitor(self, monitor_id: str, owner_org_id: str, allow_public: bool = False) -> bool:
        with self._lock, self.SessionLocal() as db:
            row = db.get(MonitorRow, monitor_id)
            if not row:
                return False
            allowed = {owner_org_id}
            if allow_public:
                allowed.add("public")
            if row.owner_org_id not in allowed:
                raise PermissionError("Monitor belongs to a different organization.")
            db.delete(row)
            db.commit()
            return True

    def save_monitor_alert(self, alert_record: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock, self.SessionLocal() as db:
            row = MonitorAlertRow(
                alert_id=alert_record["alert_id"],
                monitor_id=alert_record["monitor_id"],
                owner_org_id=alert_record["owner_org_id"],
                target_domain=alert_record["target_domain"],
                previous_score=alert_record.get("previous_score"),
                current_score=int(alert_record.get("current_score", 0)),
                score_delta=int(alert_record.get("score_delta", 0)),
                severity=alert_record.get("severity", "MEDIUM"),
                message=alert_record["message"],
                acknowledged=bool(alert_record.get("acknowledged", False)),
                created_at=float(alert_record.get("created_at", time.time())),
                payload_json=json.dumps(alert_record),
            )
            db.merge(row)
            db.commit()
            return alert_record

    def list_monitor_alerts(self, owner_org_id: str, limit: int = 30) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(MonitorAlertRow)
                .filter(MonitorAlertRow.owner_org_id == owner_org_id)
                .order_by(desc(MonitorAlertRow.created_at))
                .limit(safe_limit)
                .all()
            )
            return [json.loads(r.payload_json) for r in rows]

    def ack_monitor_alert(self, alert_id: str, owner_org_id: str, allow_public: bool = False) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(MonitorAlertRow, alert_id)
            if not row:
                return None
            allowed = {owner_org_id}
            if allow_public:
                allowed.add("public")
            if row.owner_org_id not in allowed:
                raise PermissionError("Alert belongs to a different organization.")
            payload = json.loads(row.payload_json)
            payload["acknowledged"] = True
            row.acknowledged = True
            row.payload_json = json.dumps(payload)
            db.commit()
            return payload

    def ack_domain_alerts(self, owner_org_id: str, target_domain: str) -> int:
        """Marks unacknowledged alerts on a domain as resolved after Stage 3 verifies remediation."""
        resolved = 0
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(MonitorAlertRow)
                .filter(
                    MonitorAlertRow.owner_org_id == owner_org_id,
                    MonitorAlertRow.target_domain == target_domain,
                    MonitorAlertRow.acknowledged == False,
                )
                .all()
            )
            for row in rows:
                payload = json.loads(row.payload_json)
                payload["acknowledged"] = True
                payload["auto_resolved_by"] = "STAGE_3_REMEDIATION_VERIFIER"
                row.acknowledged = True
                row.payload_json = json.dumps(payload)
                resolved += 1
            if resolved:
                db.commit()
        return resolved

    def clear_all_monitors(self) -> None:
        with self._lock, self.SessionLocal() as db:
            db.execute(delete(MonitorAlertRow))
            db.execute(delete(MonitorRow))
            db.commit()

    # ------------------------------------------------------------------
    # Guard Runtime API Keys (gs_live_...)
    # ------------------------------------------------------------------
    @staticmethod
    def _hash_guard_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def create_guard_api_key(
        self,
        owner_org_id: str,
        label: str = "Default Chatbot & Automation Key",
        created_by: Optional[str] = None,
    ) -> Dict[str, Any]:
        raw_secret = f"gs_live_{secrets.token_hex(16)}"
        key_id = f"gkey_{secrets.token_hex(6)}"
        key_hash = self._hash_guard_key(raw_secret)
        key_prefix = raw_secret[:14] + "..."
        clean_label = label.strip()[:120] or "API Key"
        now = time.time()
        with self._lock, self.SessionLocal() as db:
            row = GuardApiKeyRow(
                key_id=key_id,
                owner_org_id=owner_org_id,
                label=clean_label,
                key_prefix=key_prefix,
                key_hash=key_hash,
                revoked=False,
                created_by=created_by,
                created_at=now,
                last_used_at=None,
            )
            db.add(row)
            db.commit()
        return {
            "key_id": key_id,
            "owner_org_id": owner_org_id,
            "label": clean_label,
            "key_prefix": key_prefix,
            "api_key": raw_secret,  # Returned once at creation time
            "revoked": False,
            "created_at": now,
        }

    def list_guard_api_keys(self, owner_org_id: str) -> List[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(GuardApiKeyRow)
                .filter(GuardApiKeyRow.owner_org_id == owner_org_id)
                .order_by(desc(GuardApiKeyRow.created_at))
                .all()
            )
            return [
                {
                    "key_id": r.key_id,
                    "owner_org_id": r.owner_org_id,
                    "label": r.label,
                    "key_prefix": r.key_prefix,
                    "revoked": r.revoked,
                    "created_by": r.created_by,
                    "created_at": r.created_at,
                    "last_used_at": r.last_used_at,
                }
                for r in rows
            ]

    def verify_guard_api_key(self, raw_key: str) -> Optional[Dict[str, Any]]:
        clean = (raw_key or "").strip()
        if not clean:
            return None
        key_hash = self._hash_guard_key(clean)
        with self._lock, self.SessionLocal() as db:
            row = db.query(GuardApiKeyRow).filter(GuardApiKeyRow.key_hash == key_hash).first()
            if not row or row.revoked:
                return None
            row.last_used_at = time.time()
            db.commit()
            return {
                "key_id": row.key_id,
                "owner_org_id": row.owner_org_id,
                "label": row.label,
                "key_prefix": row.key_prefix,
            }

    def revoke_guard_api_key(self, key_id: str, owner_org_id: str) -> bool:
        with self._lock, self.SessionLocal() as db:
            row = db.get(GuardApiKeyRow, key_id)
            if not row:
                return False
            if row.owner_org_id != owner_org_id:
                raise PermissionError("API key belongs to a different organization.")
            row.revoked = True
            db.commit()
            return True

    # ------------------------------------------------------------------
    # Email OTP 2FA Verification (Login & Signup Protection)
    # ------------------------------------------------------------------
    def create_login_otp(
        self,
        email: str,
        purpose: str = "login",
        ttl_seconds: int = 600,
    ) -> Tuple[str, float]:
        norm_email = email.strip().lower()
        clean_purpose = (purpose or "login").strip().lower()
        otp_code = f"{secrets.randbelow(900000) + 100000}"
        otp_hash = hashlib.sha256(f"{norm_email}:{clean_purpose}:{otp_code}".encode("utf-8")).hexdigest()
        now = time.time()
        expires_at = now + max(60, ttl_seconds)
        otp_id = f"otp_{secrets.token_hex(8)}"

        with self._lock, self.SessionLocal() as db:
            # Invalidate prior unused OTPs for same email & purpose
            prior = (
                db.query(LoginOtpRow)
                .filter(
                    LoginOtpRow.email == norm_email,
                    LoginOtpRow.purpose == clean_purpose,
                    LoginOtpRow.used == False,  # noqa: E712
                )
                .all()
            )
            for p in prior:
                p.used = True
            db.add(
                LoginOtpRow(
                    otp_id=otp_id,
                    email=norm_email,
                    purpose=clean_purpose,
                    otp_hash=otp_hash,
                    attempts=0,
                    used=False,
                    expires_at=expires_at,
                    created_at=now,
                )
            )
            db.commit()
        return otp_code, expires_at

    def verify_login_otp(
        self,
        email: str,
        otp_code: str,
        purpose: str = "login",
        max_attempts: int = 5,
    ) -> Tuple[bool, str]:
        norm_email = email.strip().lower()
        clean_purpose = (purpose or "login").strip().lower()
        clean_code = (otp_code or "").strip()
        if not clean_code or len(clean_code) != 6 or not clean_code.isdigit():
            return False, "Verification code must be 6 digits."

        candidate_hash = hashlib.sha256(f"{norm_email}:{clean_purpose}:{clean_code}".encode("utf-8")).hexdigest()
        now = time.time()

        with self._lock, self.SessionLocal() as db:
            row = (
                db.query(LoginOtpRow)
                .filter(
                    LoginOtpRow.email == norm_email,
                    LoginOtpRow.purpose == clean_purpose,
                    LoginOtpRow.used == False,  # noqa: E712
                )
                .order_by(desc(LoginOtpRow.created_at))
                .first()
            )
            if not row:
                return False, "No active verification code found. Request a new code."
            if now > row.expires_at:
                row.used = True
                db.commit()
                return False, "Verification code has expired. Request a new code."
            if row.attempts >= max_attempts:
                row.used = True
                db.commit()
                return False, "Too many failed verification attempts. Request a new code."

            if not hmac.compare_digest(row.otp_hash, candidate_hash):
                row.attempts += 1
                if row.attempts >= max_attempts:
                    row.used = True
                db.commit()
                return False, "Invalid verification code."

            row.used = True
            db.commit()
            return True, "VERIFIED"

    # ------------------------------------------------------------------
    # Platform Owner Admin Queries & Ticket Booking
    # ------------------------------------------------------------------
    def create_support_ticket(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock, self.SessionLocal() as db:
            row = TeamRemediationRow(
                request_id=record["request_id"],
                audit_id=record.get("audit_id") or "general-support",
                owner_org_id=record.get("owner_org_id") or "public",
                requester_email=record["requester_email"],
                target_domain=record.get("target_domain") or "platform",
                security_score=int(record.get("security_score") or 0),
                preferred_channel=record.get("preferred_channel") or "email",
                contact_handle=record.get("contact_handle") or record["requester_email"],
                status=record.get("status") or "REQUESTED",
                created_at=float(record.get("created_at") or time.time()),
                payload_json=json.dumps(record),
            )
            db.merge(row)
            db.commit()
            return record

    def list_all_team_requests_admin(self, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 250))
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(TeamRemediationRow)
                .order_by(desc(TeamRemediationRow.created_at))
                .limit(safe_limit)
                .all()
            )
            return [json.loads(r.payload_json) for r in rows]

    def update_team_request_status(
        self,
        request_id: str,
        status: str,
        admin_note: Optional[str] = None,
        updated_by: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self.SessionLocal() as db:
            row = db.get(TeamRemediationRow, request_id)
            if not row:
                return None
            payload = json.loads(row.payload_json)
            payload["status"] = status
            payload["updated_at"] = time.time()
            if admin_note is not None:
                payload["admin_note"] = admin_note.strip()
            if updated_by:
                payload["updated_by"] = updated_by
            row.status = status
            row.payload_json = json.dumps(payload)
            db.commit()
            return payload

    def list_all_audits_admin(self, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 250))
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(AuditLogRow)
                .order_by(desc(AuditLogRow.timestamp))
                .limit(safe_limit)
                .all()
            )
            return [json.loads(r.payload_json) for r in rows]

    def list_all_guard_keys_admin(self, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 250))
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(GuardApiKeyRow)
                .order_by(desc(GuardApiKeyRow.created_at))
                .limit(safe_limit)
                .all()
            )
            return [
                {
                    "key_id": r.key_id,
                    "owner_org_id": r.owner_org_id,
                    "label": r.label,
                    "key_prefix": r.key_prefix,
                    "revoked": r.revoked,
                    "created_by": r.created_by,
                    "created_at": r.created_at,
                    "last_used_at": r.last_used_at,
                }
                for r in rows
            ]

    def list_all_monitors_admin(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.list_monitors(owner_org_id=None, limit=limit)

    # ------------------------------------------------------------------
    # Welcome Email & Marketing Opt-In Contact Registry
    # ------------------------------------------------------------------
    @staticmethod
    def _contact_to_dict(row: MarketingContactRow) -> Dict[str, Any]:
        return {
            "email": row.email,
            "full_name": row.full_name,
            "org_name": row.org_name,
            "auth_provider": row.auth_provider,
            "marketing_opt_in": bool(row.marketing_opt_in),
            "unsubscribed": bool(row.unsubscribed),
            "unsubscribe_token": row.unsubscribe_token,
            "welcome_email_sent": bool(row.welcome_email_sent),
            "welcome_email_sent_at": row.welcome_email_sent_at,
            "welcome_delivery_status": row.welcome_delivery_status,
            "login_count": int(row.login_count or 1),
            "first_seen_at": row.first_seen_at,
            "last_login_at": row.last_login_at,
        }

    def record_user_login_and_contact(
        self,
        email: str,
        full_name: Optional[str] = None,
        org_name: Optional[str] = None,
        auth_provider: str = "email",
        marketing_opt_in: Optional[bool] = None,
    ) -> Dict[str, Any]:
        clean_email = (email or "").strip().lower()
        now = time.time()
        with self._lock, self.SessionLocal() as db:
            row = db.get(MarketingContactRow, clean_email)
            if row is None:
                row = MarketingContactRow(
                    email=clean_email,
                    full_name=(full_name or "").strip() or None,
                    org_name=(org_name or "").strip() or None,
                    auth_provider=auth_provider,
                    marketing_opt_in=bool(marketing_opt_in) if marketing_opt_in is not None else False,
                    unsubscribed=False,
                    unsubscribe_token=secrets.token_hex(16),
                    welcome_email_sent=False,
                    login_count=1,
                    first_seen_at=now,
                    last_login_at=now,
                )
                db.add(row)
            else:
                if full_name and not row.full_name:
                    row.full_name = full_name.strip()
                if org_name and not row.org_name:
                    row.org_name = org_name.strip()
                if auth_provider:
                    row.auth_provider = auth_provider
                if marketing_opt_in is True and not row.unsubscribed:
                    row.marketing_opt_in = True
                row.login_count = int(row.login_count or 0) + 1
                row.last_login_at = now
            db.commit()
            db.refresh(row)
            out = self._contact_to_dict(row)
            out["should_send_welcome"] = (not row.welcome_email_sent) and (not row.unsubscribed)
            return out

    def mark_welcome_email_result(self, email: str, sent: bool, status_msg: str = "") -> None:
        clean_email = (email or "").strip().lower()
        with self._lock, self.SessionLocal() as db:
            row = db.get(MarketingContactRow, clean_email)
            if not row:
                return
            if sent:
                row.welcome_email_sent = True
                row.welcome_email_sent_at = time.time()
            row.welcome_delivery_status = (status_msg or ("sent" if sent else "queued"))[:250]
            db.commit()

    def unsubscribe_marketing_contact(self, email: str, token: str) -> bool:
        clean_email = (email or "").strip().lower()
        clean_token = (token or "").strip()
        if not clean_email or not clean_token:
            return False
        with self._lock, self.SessionLocal() as db:
            row = db.get(MarketingContactRow, clean_email)
            if not row or not secrets.compare_digest(row.unsubscribe_token, clean_token):
                return False
            row.unsubscribed = True
            row.marketing_opt_in = False
            db.commit()
            return True

    def list_marketing_contacts_admin(self, limit: int = 250) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 1000))
        with self._lock, self.SessionLocal() as db:
            rows = (
                db.query(MarketingContactRow)
                .order_by(desc(MarketingContactRow.last_login_at))
                .limit(safe_limit)
                .all()
            )
            return [self._contact_to_dict(r) for r in rows]


persistence_store = PersistenceStore()

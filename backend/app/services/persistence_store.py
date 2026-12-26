from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict, List, Optional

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


persistence_store = PersistenceStore()

"""
Platform Owner Admin API (/api/v1/admin)
Restricted strictly to verified platform superadmins (`user.is_superadmin == True`
or configured `GRAYSTRIKE_OWNER_EMAIL`). Regular org owners cannot access cross-tenant admin routes.
"""

from __future__ import annotations

import os
import time
import uuid
from typing import Any, Dict, List, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.auth import get_current_user
from app.core.database import get_db
from app.models.models import Organization, OrganizationMember, User
from backend.app.services.agent_runtime_firewall import agent_runtime_firewall
from backend.app.services.persistence_store import persistence_store

router = APIRouter()


async def require_platform_owner(current_user: User = Depends(get_current_user)) -> User:
    owner_email = os.getenv("GRAYSTRIKE_OWNER_EMAIL", "anasraja868@gmail.com").strip().lower()
    is_owner = bool(current_user.is_superadmin) or (current_user.email.strip().lower() == owner_email)
    if not is_owner:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Owner Admin privileges required.",
        )
    return current_user


class AdminUserStatusUpdate(BaseModel):
    is_active: bool


class AdminTicketCreateRequest(BaseModel):
    requester_email: str = Field(..., min_length=3)
    target_domain: str = Field("platform", min_length=1)
    subject: str = Field(..., min_length=2, max_length=160)
    notes: str = Field("", max_length=2000)
    preferred_channel: Literal["email", "whatsapp", "call"] = "email"
    contact_handle: Optional[str] = None
    security_score: int = Field(0, ge=0, le=100)


class AdminTicketStatusUpdate(BaseModel):
    status: Literal["REQUESTED", "IN_PROGRESS", "RESOLVED"]
    admin_note: Optional[str] = Field(None, max_length=1000)


@router.get("/health")
async def admin_health():
    return {"status": "ok", "service": "GrayStrike Owner Admin Console"}


@router.get("/overview")
async def admin_overview(
    _admin: User = Depends(require_platform_owner),
    db: AsyncSession = Depends(get_db),
) -> Dict[str, Any]:
    users_res = await db.execute(select(User))
    all_users = users_res.scalars().all()
    audits = persistence_store.list_all_audits_admin(limit=250)
    tickets = persistence_store.list_all_team_requests_admin(limit=250)
    guard_keys = persistence_store.list_all_guard_keys_admin(limit=250)
    monitors = persistence_store.list_all_monitors_admin(limit=250)

    open_tickets = sum(1 for t in tickets if str(t.get("status", "REQUESTED")).upper() != "RESOLVED")
    return {
        "total_users": len(all_users),
        "verified_users": sum(1 for u in all_users if u.is_verified),
        "active_users": sum(1 for u in all_users if u.is_active),
        "total_audits": len(audits),
        "total_tickets": len(tickets),
        "open_tickets": open_tickets,
        "issued_guard_keys": len(guard_keys),
        "active_monitors": sum(1 for m in monitors if m.get("enabled")),
        "guard_firewall_telemetry": agent_runtime_firewall.get_telemetry(),
    }


@router.get("/users")
async def admin_list_users(
    _admin: User = Depends(require_platform_owner),
    db: AsyncSession = Depends(get_db),
) -> Dict[str, Any]:
    users_res = await db.execute(select(User).order_by(desc(User.created_at)))
    users = users_res.scalars().all()

    org_res = await db.execute(select(OrganizationMember, Organization).join(Organization))
    org_map: Dict[str, Dict[str, str]] = {}
    for mem, org in org_res.all():
        org_map[str(mem.user_id)] = {
            "org_id": str(org.id),
            "org_name": org.name,
            "role": mem.role.value if hasattr(mem.role, "value") else str(mem.role),
        }

    contacts = {c["email"]: c for c in persistence_store.list_marketing_contacts_admin(limit=500)}
    items = [
        {
            "id": str(u.id),
            "email": u.email,
            "full_name": u.full_name,
            "is_active": bool(u.is_active),
            "is_verified": bool(u.is_verified),
            "is_superadmin": bool(u.is_superadmin),
            "created_at": u.created_at.isoformat() if u.created_at else None,
            "auth_provider": (contacts.get(u.email.lower()) or {}).get("auth_provider", "email"),
            "marketing_opt_in": bool((contacts.get(u.email.lower()) or {}).get("marketing_opt_in", False)),
            "unsubscribed": bool((contacts.get(u.email.lower()) or {}).get("unsubscribed", False)),
            "welcome_email_sent": bool((contacts.get(u.email.lower()) or {}).get("welcome_email_sent", False)),
            **(org_map.get(str(u.id)) or {"org_id": None, "org_name": None, "role": "owner"}),
        }
        for u in users
    ]
    return {"total": len(items), "users": items}


@router.get("/marketing-contacts")
async def admin_list_marketing_contacts(
    _admin: User = Depends(require_platform_owner),
) -> Dict[str, Any]:
    """Returns customer email contacts with consent & welcome email status for Owner CRM export."""
    contacts = persistence_store.list_marketing_contacts_admin(limit=500)
    eligible = [c for c in contacts if c.get("marketing_opt_in") and not c.get("unsubscribed")]
    return {
        "total": len(contacts),
        "opted_in_count": len(eligible),
        "contacts": contacts,
    }


@router.patch("/users/{user_id}/status")
async def admin_toggle_user_status(
    user_id: str,
    payload: AdminUserStatusUpdate,
    admin: User = Depends(require_platform_owner),
    db: AsyncSession = Depends(get_db),
) -> Dict[str, Any]:
    if str(admin.id) == str(user_id):
        raise HTTPException(status_code=400, detail="Owner admin cannot deactivate their own account.")
    res = await db.execute(select(User).where(User.id == user_id))
    target = res.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    target.is_active = payload.is_active
    await db.commit()
    return {"id": str(target.id), "email": target.email, "is_active": bool(target.is_active)}


@router.get("/activity")
async def admin_platform_activity(
    _admin: User = Depends(require_platform_owner),
) -> Dict[str, Any]:
    audits = persistence_store.list_all_audits_admin(limit=100)
    monitors = persistence_store.list_all_monitors_admin(limit=100)
    guard_keys = persistence_store.list_all_guard_keys_admin(limit=100)
    return {
        "audits": [
            {
                "audit_id": a.get("audit_id"),
                "timestamp": a.get("timestamp"),
                "owner_org_id": a.get("owner_org_id"),
                "target_domain": a.get("target_domain"),
                "scan_mode": a.get("scan_mode"),
                "security_score": a.get("security_score"),
                "findings_count": a.get("findings_count"),
                "status": a.get("status"),
            }
            for a in audits
        ],
        "monitors": monitors,
        "guard_keys": guard_keys,
        "guard_telemetry": agent_runtime_firewall.get_telemetry(),
    }


@router.get("/tickets")
async def admin_list_tickets(
    _admin: User = Depends(require_platform_owner),
) -> Dict[str, Any]:
    tickets = persistence_store.list_all_team_requests_admin(limit=150)
    return {"total": len(tickets), "tickets": tickets}


@router.post("/tickets")
async def admin_book_ticket(
    payload: AdminTicketCreateRequest,
    _admin: User = Depends(require_platform_owner),
) -> Dict[str, Any]:
    req_id = f"tkt_{uuid.uuid4().hex[:8]}"
    record = {
        "request_id": req_id,
        "audit_id": "admin-booked-ticket",
        "owner_org_id": "platform",
        "requester_email": payload.requester_email.strip().lower(),
        "target_domain": payload.target_domain.strip(),
        "subject": payload.subject.strip(),
        "notes": payload.notes.strip(),
        "security_score": payload.security_score,
        "preferred_channel": payload.preferred_channel,
        "contact_handle": (payload.contact_handle or payload.requester_email).strip(),
        "status": "REQUESTED",
        "created_at": time.time(),
    }
    return persistence_store.create_support_ticket(record)


@router.patch("/tickets/{request_id}")
async def admin_update_ticket(
    request_id: str,
    payload: AdminTicketStatusUpdate,
    admin: User = Depends(require_platform_owner),
) -> Dict[str, Any]:
    updated = persistence_store.update_team_request_status(
        request_id=request_id,
        status=payload.status,
        admin_note=payload.admin_note,
        updated_by=admin.email,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Ticket '{request_id}' not found")
    return updated

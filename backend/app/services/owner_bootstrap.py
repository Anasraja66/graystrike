"""
Idempotent Platform Owner Bootstrap Service.
Creates or updates the dedicated Owner Admin account on startup from environment
variables (`GRAYSTRIKE_OWNER_EMAIL` and `GRAYSTRIKE_OWNER_PASSWORD`) without
hardcoding secrets in source files.
"""

from __future__ import annotations

import logging
import os
import secrets
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.models import Organization, OrganizationMember, User, UserRole

logger = logging.getLogger("graystrike.owner_bootstrap")


async def bootstrap_owner_admin(db: AsyncSession) -> None:
    """Ensures the configured platform owner user exists with superadmin access."""
    owner_email = os.getenv("GRAYSTRIKE_OWNER_EMAIL", "anasraja868@gmail.com").strip().lower()
    owner_password = os.getenv("GRAYSTRIKE_OWNER_PASSWORD", "").strip()
    if not owner_email or not owner_password:
        return

    res = await db.execute(select(User).where(User.email == owner_email))
    user = res.scalar_one_or_none()

    if not user:
        user = User(
            email=owner_email,
            password_hash=hash_password(owner_password),
            full_name="GrayStrike Platform Owner",
            is_active=True,
            is_verified=True,
            is_superadmin=True,
        )
        db.add(user)
        await db.flush()

        org = Organization(
            name="GrayStrike HQ",
            slug=f"graystrike-hq-{secrets.token_hex(3)}",
        )
        db.add(org)
        await db.flush()

        db.add(
            OrganizationMember(
                organization_id=org.id,
                user_id=user.id,
                role=UserRole.OWNER,
            )
        )
        await db.commit()
        logger.info("Provisioned platform owner account for %s", owner_email)
        return

    user.password_hash = hash_password(owner_password)
    user.is_active = True
    user.is_verified = True
    user.is_superadmin = True
    await db.commit()

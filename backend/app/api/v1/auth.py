"""
Authentication API — Register, Login, Email 6-Digit OTP 2FA, Profile
"""
from fastapi import APIRouter, Depends, HTTPException, Header, Query, Request, status
from fastapi.responses import HTMLResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
import asyncio
import os
import secrets
import hashlib
import urllib.parse
from datetime import datetime, timezone
from typing import Optional

from app.core.database import get_db
from app.core.security import hash_password, verify_password, create_access_token, create_refresh_token, decode_token
from app.models.models import User, Organization, OrganizationMember, UserRole, ApiKey
from app.schemas.auth import (
    GoogleAuthRequest,
    GoogleConfigResponse,
    OtpChallengeResponse,
    OtpResendRequest,
    OtpVerifyRequest,
    TokenResponse,
    UserLogin,
    UserRegister,
    UserResponse,
)
from backend.app.services.audit_telemetry_store import RateLimitExceededError, SlidingWindowRateLimiter
from backend.app.services.email_notifier import send_auth_otp_email, send_welcome_email
from app.services.firebase_auth import get_firebase_public_config, verify_firebase_id_token
from backend.app.services.persistence_store import persistence_store

router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)
auth_rate_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)


def _enforce_auth_rate_limit(request: Request, bucket_key: str) -> None:
    client_ip = request.client.host if request.client else "unknown"
    try:
        auth_rate_limiter.check_and_consume(f"auth:{bucket_key}:{client_ip}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=429, detail=str(exc))


def _send_and_record_welcome(
    email: str,
    full_name: str,
    auth_provider: str,
    unsubscribe_token: str,
) -> None:
    qs = urllib.parse.urlencode({"email": email, "token": unsubscribe_token})
    unsub_url = f"https://graystrike.co.uk/api/v1/auth/marketing/unsubscribe?{qs}"
    res = send_welcome_email(
        recipient=email,
        full_name=full_name,
        auth_provider=auth_provider,
        unsubscribe_url=unsub_url,
    )
    persistence_store.mark_welcome_email_result(
        email=email,
        sent=bool(res.get("sent", False)),
        status_msg=str(res.get("reason") or ("sent" if res.get("sent") else "pending")),
    )


def _record_contact_and_send_welcome(
    email: str,
    full_name: Optional[str],
    org_name: Optional[str],
    auth_provider: str,
    marketing_opt_in: Optional[bool] = None,
) -> None:
    contact = persistence_store.record_user_login_and_contact(
        email=email,
        full_name=full_name,
        org_name=org_name,
        auth_provider=auth_provider,
        marketing_opt_in=marketing_opt_in,
    )
    if contact.get("should_send_welcome"):
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(
                asyncio.to_thread(
                    _send_and_record_welcome,
                    contact["email"],
                    contact.get("full_name") or "",
                    auth_provider,
                    contact["unsubscribe_token"],
                )
            )
        except RuntimeError:
            _send_and_record_welcome(
                contact["email"],
                contact.get("full_name") or "",
                auth_provider,
                contact["unsubscribe_token"],
            )


async def _issue_token_for_user(user: User, db: AsyncSession) -> TokenResponse:
    result = await db.execute(
        select(OrganizationMember, Organization)
        .join(Organization)
        .where(OrganizationMember.user_id == user.id)
        .order_by(OrganizationMember.joined_at)
        .limit(1)
    )
    row = result.first()
    org_id = row.OrganizationMember.organization_id if row else None
    org_name = row.Organization.name if row else None
    role = row.OrganizationMember.role if row else None

    access_token = create_access_token({
        "sub": user.id,
        "org_id": str(org_id) if org_id else None,
        "email": user.email,
        "role": role.value if hasattr(role, "value") else (str(role) if role else "owner"),
        "is_superadmin": bool(user.is_superadmin),
    })
    refresh_token = create_refresh_token({"sub": user.id})

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        user=UserResponse(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            org_id=org_id,
            org_name=org_name,
            role=role,
            is_superadmin=bool(user.is_superadmin),
        ),
    )


async def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    token_query: Optional[str] = Query(None, alias="token"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    Unified Authenticator:
    Supports both Human JWT Bearer tokens (via header or query parameter) and Machine-to-Machine API Keys.
    """
    effective_token = token or token_query
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    raw_api_key = x_api_key or (effective_token if effective_token and effective_token.startswith("apt_live_") else None)
    if raw_api_key:
        key_hash = hashlib.sha256(raw_api_key.strip().encode()).hexdigest()
        result = await db.execute(
            select(ApiKey, User)
            .join(User, ApiKey.user_id == User.id)
            .where(ApiKey.key_hash == key_hash, ApiKey.is_active == True)  # noqa: E712
        )
        row = result.first()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API Key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        api_key_obj, user_obj = row
        now = datetime.now(timezone.utc)
        if api_key_obj.expires_at:
            exp = api_key_obj.expires_at if api_key_obj.expires_at.tzinfo else api_key_obj.expires_at.replace(tzinfo=timezone.utc)
            if exp < now:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API Key has expired")

        api_key_obj.last_used_at = now
        await db.commit()
        user_obj._api_key = api_key_obj
        return user_obj

    if not effective_token:
        raise credentials_exception

    payload = decode_token(effective_token)
    if not payload or payload.get("type") != "access":
        raise credentials_exception

    user_id = payload.get("sub")
    if not user_id:
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == user_id, User.is_active == True))  # noqa: E712
    user = result.scalar_one_or_none()
    if not user:
        raise credentials_exception
    return user


async def _create_user_and_org(data: UserRegister, verified: bool, db: AsyncSession) -> User:
    clean_email = data.email.strip().lower()
    result = await db.execute(select(User).where(User.email == clean_email))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        email=clean_email,
        password_hash=hash_password(data.password),
        full_name=data.full_name,
        is_verified=verified,
    )
    db.add(user)
    await db.flush()

    slug = data.org_name.lower().replace(" ", "-") + "-" + secrets.token_hex(3)
    org = Organization(name=data.org_name, slug=slug)
    db.add(org)
    await db.flush()

    membership = OrganizationMember(
        organization_id=org.id,
        user_id=user.id,
        role=UserRole.OWNER,
    )
    db.add(membership)
    await db.commit()
    return user


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(data: UserRegister, request: Request, db: AsyncSession = Depends(get_db)):
    """Register a new user and create their organization."""
    _enforce_auth_rate_limit(request, data.email.lower())
    user = await _create_user_and_org(data, verified=True, db=db)
    _record_contact_and_send_welcome(
        email=user.email,
        full_name=user.full_name,
        org_name=data.org_name,
        auth_provider="email",
        marketing_opt_in=data.marketing_opt_in,
    )
    return await _issue_token_for_user(user, db)


@router.post("/login", response_model=TokenResponse)
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)):
    """Direct OAuth2 login (retained for automated API/CI clients)."""
    clean_email = form_data.username.strip().lower()
    _enforce_auth_rate_limit(request, clean_email)
    result = await db.execute(select(User).where(User.email == clean_email))
    user = result.scalar_one_or_none()

    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Account deactivated")
    _record_contact_and_send_welcome(
        email=user.email,
        full_name=user.full_name,
        org_name=None,
        auth_provider="email",
        marketing_opt_in=None,
    )
    return await _issue_token_for_user(user, db)


@router.post("/otp/register-challenge", response_model=OtpChallengeResponse)
async def otp_register_challenge(data: UserRegister, request: Request, db: AsyncSession = Depends(get_db)):
    """Registers an unverified workspace user and emails a 6-digit OTP verification code."""
    clean_email = data.email.strip().lower()
    _enforce_auth_rate_limit(request, f"reg:{clean_email}")
    user = await _create_user_and_org(data, verified=False, db=db)
    otp_code, _ = persistence_store.create_login_otp(user.email, purpose="signup")
    mail_res = send_auth_otp_email(user.email, otp_code, purpose="signup")
    return OtpChallengeResponse(
        status="OTP_SENT",
        email=user.email,
        purpose="signup",
        email_sent=bool(mail_res.get("sent", False)),
        message=(
            f"A 6-digit verification code has been sent to {user.email}."
            if mail_res.get("sent")
            else f"Verification code generated for {user.email}. Check SMTP email settings ({mail_res.get('reason')})."
        ),
    )


@router.post("/otp/login-challenge", response_model=OtpChallengeResponse)
async def otp_login_challenge(data: UserLogin, request: Request, db: AsyncSession = Depends(get_db)):
    """Verifies password, enforces rate limit, and emails a 6-digit login verification code."""
    clean_email = data.email.strip().lower()
    _enforce_auth_rate_limit(request, f"login:{clean_email}")
    result = await db.execute(select(User).where(User.email == clean_email))
    user = result.scalar_one_or_none()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account has been suspended by administrator.")

    otp_code, _ = persistence_store.create_login_otp(user.email, purpose="login")
    mail_res = send_auth_otp_email(user.email, otp_code, purpose="login")
    return OtpChallengeResponse(
        status="OTP_SENT",
        email=user.email,
        purpose="login",
        email_sent=bool(mail_res.get("sent", False)),
        message=(
            f"A 6-digit security code was sent to {user.email}."
            if mail_res.get("sent")
            else f"6-digit code queued for {user.email} ({mail_res.get('reason')})."
        ),
    )


@router.post("/otp/verify", response_model=TokenResponse)
async def otp_verify_and_issue_token(data: OtpVerifyRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Verifies the 6-digit email OTP code (max 5 attempts) and issues session JWT tokens."""
    clean_email = data.email.strip().lower()
    _enforce_auth_rate_limit(request, f"verify:{clean_email}")

    ok, reason = persistence_store.verify_login_otp(clean_email, data.otp_code, purpose=data.purpose)
    if not ok:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=reason)

    result = await db.execute(select(User).where(User.email == clean_email))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account unavailable")

    if not user.is_verified:
        user.is_verified = True
        await db.commit()

    _record_contact_and_send_welcome(
        email=user.email,
        full_name=user.full_name,
        org_name=None,
        auth_provider="email",
        marketing_opt_in=None,
    )
    return await _issue_token_for_user(user, db)


@router.post("/otp/resend", response_model=OtpChallengeResponse)
async def otp_resend(data: OtpResendRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Issues a fresh 6-digit email OTP code for an existing active user."""
    clean_email = data.email.strip().lower()
    _enforce_auth_rate_limit(request, f"resend:{clean_email}")
    result = await db.execute(select(User).where(User.email == clean_email))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=404, detail="Active account not found")

    otp_code, _ = persistence_store.create_login_otp(user.email, purpose=data.purpose)
    mail_res = send_auth_otp_email(user.email, otp_code, purpose=data.purpose)
    return OtpChallengeResponse(
        status="OTP_SENT",
        email=user.email,
        purpose=data.purpose,
        email_sent=bool(mail_res.get("sent", False)),
        message=(
            f"A fresh 6-digit security code was sent to {user.email}."
            if mail_res.get("sent")
            else f"New code queued for {user.email} ({mail_res.get('reason')})."
        ),
    )


@router.get("/google/config", response_model=GoogleConfigResponse)
async def google_auth_config():
    """Returns non-secret Firebase Web SDK config for browser Google Sign-In."""
    return GoogleConfigResponse(**get_firebase_public_config())


@router.post("/google", response_model=TokenResponse)
async def login_with_google(
    data: GoogleAuthRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Verifies a Firebase Google ID token cryptographically, ensures the user
    and workspace exist in PostgreSQL, and issues GrayStrike JWT tokens.
    """
    _enforce_auth_rate_limit(request, "google_oauth")
    try:
        claims = await verify_firebase_id_token(data.id_token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Google Sign-In verification failed: {exc}",
        ) from exc

    clean_email = claims["email"]
    result = await db.execute(select(User).where(User.email == clean_email))
    user = result.scalar_one_or_none()
    owner_email = os.getenv("GRAYSTRIKE_OWNER_EMAIL", "").strip().lower()

    if user:
        if not user.is_active:
            raise HTTPException(status_code=403, detail="Account has been suspended by administrator.")
        changed = False
        if not user.is_verified:
            user.is_verified = True
            changed = True
        if owner_email and clean_email == owner_email and not user.is_superadmin:
            user.is_superadmin = True
            changed = True
        if changed:
            await db.commit()
    else:
        domain_part = clean_email.split("@")[-1] if "@" in clean_email else "My Workspace"
        org_label = (
            "GrayStrike Platform"
            if (owner_email and clean_email == owner_email)
            else (domain_part.split(".")[0].capitalize() + " Workspace")
        )
        reg_payload = UserRegister(
            email=clean_email,
            password=secrets.token_urlsafe(24),
            full_name=claims.get("full_name") or clean_email.split("@")[0],
            org_name=org_label,
        )
        user = await _create_user_and_org(reg_payload, verified=True, db=db)
        if owner_email and clean_email == owner_email:
            user.is_superadmin = True
            await db.commit()

    _record_contact_and_send_welcome(
        email=user.email,
        full_name=user.full_name,
        org_name=None,
        auth_provider="google",
        marketing_opt_in=data.marketing_opt_in,
    )
    return await _issue_token_for_user(user, db)


@router.get("/marketing/unsubscribe", response_class=HTMLResponse)
async def marketing_unsubscribe(email: str = Query(...), token: str = Query(...)):
    """One-click UK GDPR / PECR marketing opt-out handler."""
    ok = persistence_store.unsubscribe_marketing_contact(email=email, token=token)
    msg = (
        "You have been unsubscribed from GrayStrike product and marketing updates."
        if ok
        else "This unsubscribe link is invalid or has already been processed."
    )
    return HTMLResponse(
        content=(
            "<!doctype html><html><body style='font-family:Arial,sans-serif;max-width:520px;margin:60px auto;padding:24px;'>"
            "<h2>GrayStrike Email Preferences</h2>"
            f"<p>{msg}</p>"
            "<a href='https://graystrike.co.uk'>Return to GrayStrike</a>"
            "</body></html>"
        ),
        status_code=200 if ok else 400,
    )


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Get current user profile."""
    result = await db.execute(
        select(OrganizationMember, Organization)
        .join(Organization)
        .where(OrganizationMember.user_id == current_user.id)
        .limit(1)
    )
    row = result.first()
    return UserResponse(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        org_id=row.OrganizationMember.organization_id if row else None,
        org_name=row.Organization.name if row else None,
        role=row.OrganizationMember.role if row else None,
        is_superadmin=bool(current_user.is_superadmin),
    )

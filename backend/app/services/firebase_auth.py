"""
Firebase Google ID-Token Verification & Public Web Config Helper for GrayStrike.

Verifies Firebase ID tokens cryptographically against Google's official rotating
X.509 certificates without requiring a heavy Admin SDK service-account file.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
import re
import time
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.x509 import load_pem_x509_certificate
import httpx
from jose import JWTError, jwt

GOOGLE_FIREBASE_CERTS_URL = (
    "https://www.googleapis.com/robot/v1/metadata/x509/"
    "securetoken@system.gserviceaccount.com"
)

_CERT_CACHE: Dict[str, Any] = {
    "certs": {},
    "expires_at": 0.0,
}


def get_firebase_public_config() -> Dict[str, Any]:
    """Returns non-secret Firebase Web SDK configuration from environment."""
    project_id = os.getenv("FIREBASE_PROJECT_ID", "graystrike-abe86").strip() or "graystrike-abe86"
    api_key = os.getenv("FIREBASE_API_KEY", "").strip()
    auth_domain = (
        os.getenv("FIREBASE_AUTH_DOMAIN", "").strip()
        or f"{project_id}.firebaseapp.com"
    )
    app_id = os.getenv("FIREBASE_APP_ID", "").strip()
    enabled = bool(api_key and project_id and app_id)
    return {
        "enabled": enabled,
        "apiKey": api_key,
        "authDomain": auth_domain,
        "projectId": project_id,
        "appId": app_id,
    }


def _parse_max_age(cache_control: str) -> int:
    match = re.search(r"max-age=(\d+)", cache_control or "")
    if match:
        return max(60, min(86400, int(match.group(1))))
    return 3600


async def _fetch_google_x509_certs(force_refresh: bool = False) -> Dict[str, str]:
    now = time.time()
    if not force_refresh and _CERT_CACHE["certs"] and now < float(_CERT_CACHE["expires_at"]):
        return dict(_CERT_CACHE["certs"])

    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.get(GOOGLE_FIREBASE_CERTS_URL)
        resp.raise_for_status()
        certs = resp.json()
        if not isinstance(certs, dict) or not certs:
            raise ValueError("Empty certificate bundle returned by Google securetoken metadata endpoint.")
        max_age = _parse_max_age(resp.headers.get("cache-control", ""))
        _CERT_CACHE["certs"] = certs
        _CERT_CACHE["expires_at"] = now + max_age
        return dict(certs)


def _pem_cert_to_public_key_pem(cert_pem: str) -> bytes:
    cert = load_pem_x509_certificate(cert_pem.encode("utf-8"))
    return cert.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


async def verify_firebase_id_token(id_token: str, expected_project_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Cryptographically validates a Firebase ID token (`RS256`) and returns verified claims.
    Rejects unverified emails, mismatched project audiences, or forged/expired tokens.
    """
    token_str = (id_token or "").strip()
    if not token_str:
        raise ValueError("Missing Firebase ID token.")

    project_id = (
        expected_project_id
        or os.getenv("FIREBASE_PROJECT_ID", "").strip()
        or "graystrike-abe86"
    )
    expected_issuer = f"https://securetoken.google.com/{project_id}"

    try:
        header = jwt.get_unverified_header(token_str)
    except JWTError as exc:
        raise ValueError(f"Malformed Firebase token header: {exc}") from exc

    if header.get("alg") != "RS256" or not header.get("kid"):
        raise ValueError("Invalid Firebase token signing algorithm or key id.")

    kid = str(header["kid"])
    certs = await _fetch_google_x509_certs(force_refresh=False)
    if kid not in certs:
        certs = await _fetch_google_x509_certs(force_refresh=True)
    if kid not in certs:
        raise ValueError("Firebase token key id not found in trusted Google certificates.")

    pub_pem = _pem_cert_to_public_key_pem(certs[kid])
    try:
        claims = jwt.decode(
            token_str,
            pub_pem.decode("utf-8"),
            algorithms=["RS256"],
            audience=project_id,
            issuer=expected_issuer,
        )
    except JWTError as exc:
        raise ValueError(f"Firebase token signature/claims invalid: {exc}") from exc

    now_ts = int(datetime.now(timezone.utc).timestamp())
    sub = str(claims.get("sub") or "").strip()
    email = str(claims.get("email") or "").strip().lower()
    email_verified = bool(claims.get("email_verified"))
    auth_time = int(claims.get("auth_time") or 0)

    if not sub:
        raise ValueError("Firebase token missing subject.")
    if not email or not email_verified:
        raise ValueError("Google account email must be verified to sign in.")
    if auth_time and auth_time > now_ts + 300:
        raise ValueError("Firebase token auth_time is in the future.")

    return {
        "uid": sub,
        "email": email,
        "full_name": str(claims.get("name") or email.split("@")[0]).strip(),
        "picture": claims.get("picture"),
    }

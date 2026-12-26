from __future__ import annotations

import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import dns.resolver
import httpx

from backend.app.services.persistence_store import persistence_store
from backend.app.services.ssrf_guard import SSRFBlockedError, SSRFGuard


@dataclass
class DomainChallenge:
    domain: str
    normalized_url: str
    token: str
    created_at: float
    expires_at: float


@dataclass
class VerifiedDomainRecord:
    domain: str
    method: str
    token: str
    verified_at: float
    expires_at: float


class DomainVerificationService:
    """Enforces domain ownership verification before live scanning against external targets.

    Supports two standard verification mechanisms:
      1. DNS TXT record at `_graystrike-verify.<domain>` containing `graystrike-verify=<token>`
      2. HTTP well-known file at `<scheme>://<host>/.well-known/graystrike-verification.txt`
         validated through SSRFGuard (with redirects disabled).
    """

    TXT_PREFIX = "_graystrike-verify"
    WELL_KNOWN_PATH = "/.well-known/graystrike-verification.txt"
    CHALLENGE_TTL_SECONDS = 3600
    VERIFIED_TTL_SECONDS = 86400 * 7

    def __init__(self, verified_ttl_seconds: int = VERIFIED_TTL_SECONDS) -> None:
        self._verified_ttl_seconds = verified_ttl_seconds
        self._lock = threading.Lock()
        self._challenges: Dict[str, DomainChallenge] = {}
        self._verified: Dict[str, VerifiedDomainRecord] = {}
        self._preverified_domains: set[str] = self._load_env_allowlist()

    @staticmethod
    def _load_env_allowlist() -> set[str]:
        raw = os.getenv("GRAYSTRIKE_PREVERIFIED_DOMAINS", "")
        return {item.strip().lower().rstrip(".") for item in raw.split(",") if item.strip()}

    @staticmethod
    def _normalize_target(target_url_or_domain: str, resolve_dns: bool) -> Dict[str, str]:
        raw = (target_url_or_domain or "").strip()
        if not raw:
            raise ValueError("Target domain or URL is required for ownership verification.")
        candidate = raw if "://" in raw else f"https://{raw}"
        validated = SSRFGuard.validate_url(candidate, resolve_dns=resolve_dns)
        parsed = urlparse(validated.normalized_url)
        hostname = validated.hostname.lower().rstrip(".")
        netloc = parsed.netloc
        scheme = parsed.scheme or "https"
        return {
            "domain": hostname,
            "normalized_url": validated.normalized_url,
            "scheme": scheme,
            "netloc": netloc,
        }

    def _build_challenge_payload(self, challenge: DomainChallenge, scheme: str, netloc: str) -> Dict[str, Any]:
        dns_host = f"{self.TXT_PREFIX}.{challenge.domain}"
        well_known_url = f"{scheme}://{netloc}{self.WELL_KNOWN_PATH}"
        return {
            "status": "PENDING_VERIFICATION",
            "verified": False,
            "domain": challenge.domain,
            "normalized_url": challenge.normalized_url,
            "token": challenge.token,
            "expires_at": challenge.expires_at,
            "dns_txt_record": {
                "type": "TXT",
                "host": dns_host,
                "value": challenge.token,
            },
            "http_well_known": {
                "url": well_known_url,
                "expected_body": challenge.token,
            },
            "html_meta_tag": {
                "tag": f'<meta name="graystrike-verify" content="{challenge.token}" />',
                "url": challenge.normalized_url,
            },
            "instructions": [
                f"Option A (Meta Tag - Easiest): Add <meta name=\"graystrike-verify\" content=\"{challenge.token}\" /> inside <head> on {challenge.normalized_url}.",
                f"Option B (DNS TXT): Create a TXT record at {dns_host} with value '{challenge.token}'.",
                f"Option C (HTTP File): Serve '{challenge.token}' at {well_known_url} with HTTP 200 OK.",
            ],
        }

    def issue_challenge(self, target_url_or_domain: str) -> Dict[str, Any]:
        info = self._normalize_target(target_url_or_domain, resolve_dns=False)
        domain = info["domain"]
        now = time.time()

        with self._lock:
            existing = self._challenges.get(domain)
            if existing and existing.expires_at > now:
                challenge = existing
            else:
                persisted = persistence_store.get_domain(domain)
                if persisted and persisted.get("challenge_expires_at") and persisted["challenge_expires_at"] > now:
                    challenge = DomainChallenge(
                        domain=domain,
                        normalized_url=info["normalized_url"],
                        token=persisted["token"],
                        created_at=now,
                        expires_at=persisted["challenge_expires_at"],
                    )
                else:
                    token = f"graystrike-verify={secrets.token_hex(16)}"
                    challenge = DomainChallenge(
                        domain=domain,
                        normalized_url=info["normalized_url"],
                        token=token,
                        created_at=now,
                        expires_at=now + self.CHALLENGE_TTL_SECONDS,
                    )
                    persistence_store.save_domain_challenge(
                        domain, info["normalized_url"], token, challenge.expires_at
                    )
                self._challenges[domain] = challenge

        return self._build_challenge_payload(challenge, info["scheme"], info["netloc"])

    def _check_dns_txt(self, domain: str, expected_token: str) -> tuple[bool, Optional[str]]:
        txt_host = f"{self.TXT_PREFIX}.{domain}"
        try:
            answers = dns.resolver.resolve(txt_host, "TXT", lifetime=5.0)
            for rdata in answers:
                parts: List[str] = []
                if hasattr(rdata, "strings"):
                    for chunk in rdata.strings:
                        parts.append(chunk.decode("utf-8", errors="ignore") if isinstance(chunk, bytes) else str(chunk))
                text_value = "".join(parts).strip() or str(rdata).strip().strip('"')
                if expected_token in text_value:
                    return True, None
            return False, f"DNS TXT record found at {txt_host} but expected token was not present."
        except Exception as exc:
            return False, f"DNS TXT lookup at {txt_host} failed: {exc}"

    def _check_http_well_known(self, well_known_url: str, expected_token: str) -> tuple[bool, Optional[str]]:
        # Re-validate destination through SSRFGuard with live DNS resolution before fetching.
        validated = SSRFGuard.validate_url(well_known_url, resolve_dns=True)
        try:
            with httpx.Client(timeout=6.0, follow_redirects=False) as client:
                resp = client.get(
                    validated.normalized_url,
                    headers={"User-Agent": "GrayStrike-DomainVerifier/1.0"},
                )
            body = SSRFGuard.extract_bounded_text(resp, max_bytes=131_072)
            if resp.status_code == 200 and expected_token in body:
                return True, None
            return (
                False,
                f"HTTP well-known check at {validated.normalized_url} returned status {resp.status_code} without matching token.",
            )
        except SSRFBlockedError:
            raise
        except Exception as exc:
            return False, f"HTTP well-known check failed: {exc}"

    def _check_html_meta_tag(self, target_url: str, expected_token: str) -> tuple[bool, Optional[str]]:
        validated = SSRFGuard.validate_url(target_url, resolve_dns=True)
        try:
            with httpx.Client(timeout=6.0, follow_redirects=False) as client:
                resp = client.get(
                    validated.normalized_url,
                    headers={"User-Agent": "GrayStrike-DomainVerifier/1.0"},
                )
            body = SSRFGuard.extract_bounded_text(resp, max_bytes=262_144)
            if resp.status_code == 200 and "graystrike-verify" in body.lower() and expected_token in body:
                return True, None
            return False, f"HTML meta tag verification not found on {validated.normalized_url}."
        except SSRFBlockedError:
            raise
        except Exception as exc:
            return False, f"HTML meta tag check failed: {exc}"

    def confirm_verification(self, target_url_or_domain: str) -> Dict[str, Any]:
        info = self._normalize_target(target_url_or_domain, resolve_dns=True)
        domain = info["domain"]
        now = time.time()

        with self._lock:
            verified_rec = self._verified.get(domain)
            if not verified_rec:
                persisted = persistence_store.get_domain(domain)
                if persisted and persisted.get("is_verified") and (persisted.get("verified_expires_at") or 0) > now:
                    verified_rec = VerifiedDomainRecord(
                        domain=domain,
                        method=persisted.get("method") or "PERSISTED",
                        token=persisted.get("token") or "",
                        verified_at=float(persisted.get("verified_at") or now),
                        expires_at=float(persisted["verified_expires_at"]),
                    )
                    self._verified[domain] = verified_rec
            if verified_rec and verified_rec.expires_at > now:
                return {
                    "status": "VERIFIED",
                    "verified": True,
                    "domain": domain,
                    "method": verified_rec.method,
                    "verified_at": verified_rec.verified_at,
                    "expires_at": verified_rec.expires_at,
                }
            challenge = self._challenges.get(domain)
            if not challenge:
                persisted = persistence_store.get_domain(domain)
                if persisted and persisted.get("challenge_expires_at") and persisted["challenge_expires_at"] > now:
                    challenge = DomainChallenge(
                        domain=domain,
                        normalized_url=persisted["normalized_url"],
                        token=persisted["token"],
                        created_at=now,
                        expires_at=float(persisted["challenge_expires_at"]),
                    )
                    self._challenges[domain] = challenge

        if not challenge or challenge.expires_at <= now:
            payload = self.issue_challenge(target_url_or_domain)
            payload["status"] = "PENDING_TOKEN_NOT_FOUND"
            payload["errors"] = [
                "No active verification challenge existed for this domain; a fresh challenge has been issued."
            ]
            return payload

        dns_ok, dns_err = self._check_dns_txt(domain, challenge.token)
        method: Optional[str] = "DNS_TXT" if dns_ok else None
        errors: List[str] = [] if dns_ok else [dns_err or "DNS TXT verification did not match."]

        if not dns_ok:
            well_known_url = f"{info['scheme']}://{info['netloc']}{self.WELL_KNOWN_PATH}"
            http_ok, http_err = self._check_http_well_known(well_known_url, challenge.token)
            if http_ok:
                method = "HTTP_WELL_KNOWN"
            else:
                if http_err:
                    errors.append(http_err)
                meta_ok, meta_err = self._check_html_meta_tag(info["normalized_url"], challenge.token)
                if meta_ok:
                    method = "HTML_META_TAG"
                elif meta_err:
                    errors.append(meta_err)

        if method:
            record = VerifiedDomainRecord(
                domain=domain,
                method=method,
                token=challenge.token,
                verified_at=now,
                expires_at=now + self._verified_ttl_seconds,
            )
            with self._lock:
                self._verified[domain] = record
                self._challenges.pop(domain, None)
            persistence_store.mark_domain_verified(
                domain=domain,
                method=method,
                token=challenge.token,
                verified_at=record.verified_at,
                expires_at=record.expires_at,
            )
            return {
                "status": "VERIFIED",
                "verified": True,
                "domain": domain,
                "method": method,
                "verified_at": record.verified_at,
                "expires_at": record.expires_at,
            }

        payload = self._build_challenge_payload(challenge, info["scheme"], info["netloc"])
        payload["status"] = "PENDING_TOKEN_NOT_FOUND"
        payload["errors"] = errors
        return payload

    def is_verified(self, target_url_or_domain: str) -> bool:
        try:
            info = self._normalize_target(target_url_or_domain, resolve_dns=False)
        except Exception:
            return False
        domain = info["domain"]
        if domain in self._preverified_domains:
            return True
        now = time.time()
        with self._lock:
            record = self._verified.get(domain)
            if not record:
                persisted = persistence_store.get_domain(domain)
                if persisted and persisted.get("is_verified") and (persisted.get("verified_expires_at") or 0) > now:
                    record = VerifiedDomainRecord(
                        domain=domain,
                        method=persisted.get("method") or "PERSISTED",
                        token=persisted.get("token") or "",
                        verified_at=float(persisted.get("verified_at") or now),
                        expires_at=float(persisted["verified_expires_at"]),
                    )
                    self._verified[domain] = record
            if record and record.expires_at > now:
                return True
            if record and record.expires_at <= now:
                self._verified.pop(domain, None)
                persistence_store.clear_domain(domain)
        return False

    def get_verification_status(self, target_url_or_domain: str) -> Optional[Dict[str, Any]]:
        try:
            info = self._normalize_target(target_url_or_domain, resolve_dns=False)
        except Exception:
            return None
        domain = info["domain"]
        now = time.time()
        with self._lock:
            record = self._verified.get(domain)
            if not record:
                persisted = persistence_store.get_domain(domain)
                if persisted and persisted.get("is_verified") and (persisted.get("verified_expires_at") or 0) > now:
                    record = VerifiedDomainRecord(
                        domain=domain,
                        method=persisted.get("method") or "PERSISTED",
                        token=persisted.get("token") or "",
                        verified_at=float(persisted.get("verified_at") or now),
                        expires_at=float(persisted["verified_expires_at"]),
                    )
                    self._verified[domain] = record
            if record and record.expires_at > now:
                return {
                    "verified": True,
                    "domain": domain,
                    "method": record.method,
                    "verified_at": record.verified_at,
                    "expires_at": record.expires_at,
                }
        if domain in self._preverified_domains:
            return {
                "verified": True,
                "domain": domain,
                "method": "ENV_ALLOWLIST",
                "verified_at": None,
                "expires_at": None,
            }
        return None

    def reset(self) -> None:
        with self._lock:
            self._challenges.clear()
            self._verified.clear()
        persistence_store.clear_all_domains()


domain_verification_service = DomainVerificationService()

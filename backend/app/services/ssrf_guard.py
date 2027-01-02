"""
SSRF Protection Guardrail for GrayStrike
Prevents Server-Side Request Forgery against localhost, RFC 1918 private networks,
link-local cloud metadata endpoints, reserved IPv4/IPv6 ranges, DNS rebinding, and unsafe redirects.
"""

import ipaddress
import socket
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


class SSRFBlockedError(RuntimeError):
    """Raised when a target URL or resolved IP violates SSRF boundary rules."""


BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

CLOUD_METADATA_IPS = {
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
}

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class SSRFValidationResult:
    """Validated external HTTP target with resolved safe IP addresses."""
    normalized_url: str
    hostname: str
    port: int
    resolved_ips: List[str] = field(default_factory=list)


def is_ip_public_and_safe(ip_str: str) -> Tuple[bool, Optional[str]]:
    """
    Returns (True, None) strictly if the IP address is globally routable unicast.
    Blocks loopback, private, link-local, metadata, CGNAT, multicast, and reserved IPs.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address format: {ip_str}"

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if str(ip_obj) in CLOUD_METADATA_IPS:
        return False, f"Blocked cloud metadata IP: {ip_obj}"
    if ip_obj.is_loopback:
        return False, f"Blocked loopback IP: {ip_obj}"
    if ip_obj.is_private:
        return False, f"Blocked private network IP: {ip_obj}"
    if ip_obj.is_link_local:
        return False, f"Blocked link-local IP: {ip_obj}"
    if ip_obj.is_multicast:
        return False, f"Blocked multicast IP: {ip_obj}"
    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return False, f"Blocked reserved/unspecified IP: {ip_obj}"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return False, f"Blocked carrier-grade NAT IP: {ip_obj}"
    if not ip_obj.is_global:
        return False, f"Blocked non-global IP: {ip_obj}"

    return True, None


class SSRFGuard:
    """
    Validates target URLs and DNS resolution results against internal network boundaries.
    """

    ALLOWED_SCHEMES = {"http", "https"}
    MAX_RESPONSE_BYTES = 1_048_576  # 1 MB strict cap against HTTP/gzip memory bombs

    @classmethod
    def validate_url(cls, raw_url: str, resolve_dns: bool = True) -> SSRFValidationResult:
        """
        Validates scheme, hostname, literal IP, and DNS A/AAAA resolution records.
        Raises SSRFBlockedError if any check fails.
        """
        candidate = (raw_url or "").strip()
        if not candidate:
            raise SSRFBlockedError("Target URL cannot be empty.")

        if not urllib.parse.urlparse(candidate).scheme:
            candidate = f"https://{candidate}"

        parsed = urllib.parse.urlparse(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in cls.ALLOWED_SCHEMES:
            raise SSRFBlockedError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")

        if parsed.username or parsed.password:
            raise SSRFBlockedError("Embedded URL credentials are not permitted.")

        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            raise SSRFBlockedError("Target URL must include a valid hostname.")

        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
            raise SSRFBlockedError(f"Blocked internal/reserved hostname: '{hostname}'.")

        port = parsed.port or (443 if scheme == "https" else 80)
        if port < 1 or port > 65535:
            raise SSRFBlockedError(f"Invalid TCP port: {port}")

        resolved_ips: List[str] = []

        # Check literal IP address first (do not swallow SSRFBlockedError)
        is_literal_ip = False
        try:
            ipaddress.ip_address(hostname)
            is_literal_ip = True
        except ValueError:
            is_literal_ip = False

        if is_literal_ip:
            safe, reason = is_ip_public_and_safe(hostname)
            if not safe:
                raise SSRFBlockedError(reason or f"Blocked target IP: {hostname}")
            resolved_ips.append(hostname)
            return SSRFValidationResult(candidate, hostname, port, resolved_ips)

        if not resolve_dns:
            return SSRFValidationResult(candidate, hostname, port, resolved_ips)

        try:
            addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc

        seen: set = set()
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0].split("%")[0]  # Strip IPv6 zone index if present
            if ip_str in seen:
                continue
            seen.add(ip_str)
            safe, reason = is_ip_public_and_safe(ip_str)
            if not safe:
                raise SSRFBlockedError(f"DNS resolved '{hostname}' to unsafe target ({reason}).")
            resolved_ips.append(ip_str)

        if not resolved_ips:
            raise SSRFBlockedError(f"No routable IP addresses found for '{hostname}'.")

        return SSRFValidationResult(candidate, hostname, port, resolved_ips)

    @classmethod
    def validate_redirect_target(cls, current_url: str, location_header: str) -> SSRFValidationResult:
        """Resolves a relative/absolute HTTP redirect Location header and enforces SSRF checks."""
        next_url = urllib.parse.urljoin(current_url, location_header.strip())
        return cls.validate_url(next_url, resolve_dns=True)

    @classmethod
    def reverify_dns_anti_rebinding(cls, hostname: str, port: int) -> List[str]:
        """Re-verifies DNS A/AAAA resolution at fetch time so TTL=0 rebinding cannot switch to private IPs."""
        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
            raise SSRFBlockedError(f"Blocked internal/reserved hostname: '{hostname}'.")
        try:
            ipaddress.ip_address(hostname)
            safe, reason = is_ip_public_and_safe(hostname)
            if not safe:
                raise SSRFBlockedError(reason or f"Blocked IP: {hostname}")
            return [hostname]
        except ValueError:
            pass

        try:
            addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SSRFBlockedError(f"DNS re-verification failed for '{hostname}': {exc}") from exc

        verified_ips: List[str] = []
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0].split("%")[0]
            if ip_str in verified_ips:
                continue
            safe, reason = is_ip_public_and_safe(ip_str)
            if not safe:
                raise SSRFBlockedError(f"DNS rebinding attempt blocked for '{hostname}' ({reason}).")
            verified_ips.append(ip_str)
        if not verified_ips:
            raise SSRFBlockedError(f"No routable public IPs resolved for '{hostname}'.")
        return verified_ips

    @classmethod
    def extract_bounded_text(cls, resp: object, max_bytes: int = MAX_RESPONSE_BYTES, truncate: bool = False) -> str:
        """
        Enforces declared Content-Length and in-memory byte bounds on untrusted HTTP responses.
        With truncate=True, oversized bodies are cut to max_bytes instead of rejected, so large
        real-world homepages can still have their headers and first bytes of HTML inspected.
        """
        headers = getattr(resp, "headers", None)
        if not truncate and headers is not None and hasattr(headers, "get"):
            raw_len = headers.get("content-length")
            if isinstance(raw_len, str) and raw_len.strip().isdigit() and int(raw_len.strip()) > max_bytes:
                raise ValueError(f"Target response exceeded {max_bytes} byte security limit.")

        raw_content = getattr(resp, "content", None)
        if isinstance(raw_content, (bytes, bytearray)):
            if len(raw_content) > max_bytes:
                if not truncate:
                    raise ValueError(f"Target response body exceeded {max_bytes} byte security limit.")
                raw_content = bytes(raw_content[:max_bytes])
            return bytes(raw_content).decode("utf-8", errors="replace")

        raw_text = getattr(resp, "text", "")
        if isinstance(raw_text, str):
            return raw_text[:max_bytes]
        return ""

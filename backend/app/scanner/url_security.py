"""Strict URL validation, SSRF defense, and DNS-rebinding protection."""

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

from app.scanner.exceptions import BlockedTargetError, InvalidTargetURLError

SUPPORTED_SCHEMES = frozenset({"http", "https"})

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

INTERNAL_DOMAIN_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".arpa",
)

# Explicit non-routable / special ranges beyond standard is_private/is_loopback
EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),  # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network("169.254.0.0/16"),  # IPv4 link-local & cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("fc00::/7"),  # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),  # IPv6 Link-Local
    ipaddress.ip_network("ff00::/8"),  # IPv6 Multicast
)

DNSResolver = Callable[[str, int], list[str]]


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname to unique IP strings using the OS resolver."""
    results = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for entry in results:
        sockaddr = entry[4]
        if sockaddr and sockaddr[0]:
            ip = sockaddr[0].split("%", 1)[0]
            if ip not in ips:
                ips.append(ip)
    return ips


@dataclass(frozen=True)
class ValidatedTarget:
    """Validated external HTTP/HTTPS target with pinned DNS resolution."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    validated_at: datetime


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address):
    """Unwrap IPv4-mapped / 6to4 IPv6 addresses so embedded IPv4s cannot bypass checks."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        if ip_obj.sixtofour is not None:
            return ip_obj.sixtofour
    return ip_obj


def validate_public_ip(ip_str: str) -> str:
    """Validate that a literal IP is globally routable; raise BlockedTargetError otherwise."""
    cleaned = ip_str.strip().strip("[]").split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise BlockedTargetError(f"Invalid IP address resolved for target: {cleaned}") from exc

    candidates = [parsed]
    unwrapped = _unwrap_ip(parsed)
    if unwrapped is not parsed:
        candidates.append(unwrapped)

    for ip in candidates:
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            raise BlockedTargetError(
                f"Target resolves to prohibited non-public IP address ({ip})."
            )
        for net in EXTRA_BLOCKED_NETWORKS:
            if ip in net:
                raise BlockedTargetError(
                    f"Target resolves to prohibited network range ({net})."
                )
    return str(parsed)


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


class URLSecurityValidator:
    """Enforces URL normalization, SSRF blocking, DNS resolution, and DNS rebinding checks."""

    def __init__(
        self,
        *,
        dns_resolver: DNSResolver = default_dns_resolver,
        allowed_ports: tuple[int, ...] = (80, 443),
    ) -> None:
        self.dns_resolver = dns_resolver
        self.allowed_ports = allowed_ports

    def validate_url(self, raw_url: str) -> ValidatedTarget:
        """Validate URL syntax, scheme, port, hostname, and resolved IP addresses."""
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise InvalidTargetURLError("Target URL must be a non-empty string.")

        cleaned = raw_url.strip()
        if any(ord(ch) < 32 for ch in cleaned):
            raise InvalidTargetURLError("Target URL contains invalid control characters.")

        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in SUPPORTED_SCHEMES:
            raise InvalidTargetURLError(
                f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are permitted."
            )

        if parsed.username is not None or parsed.password is not None:
            raise InvalidTargetURLError("Embedded credentials in target URLs are not permitted.")

        if not parsed.netloc or not parsed.hostname:
            raise InvalidTargetURLError("Target URL must contain a valid hostname.")

        hostname = parsed.hostname.rstrip(".").lower()
        if not hostname:
            raise InvalidTargetURLError("Target URL hostname is empty.")

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise InvalidTargetURLError("Target URL contains an invalid port.") from exc

        if port not in self.allowed_ports:
            raise BlockedTargetError(
                f"Port {port} is not permitted. Allowed ports: {list(self.allowed_ports)}."
            )

        self._check_hostname_policy(hostname)
        resolved_ips = self.resolve_and_validate_host(hostname, port)

        # Normalize netloc cleanly without userinfo
        netloc = f"[{hostname}]" if ":" in hostname else hostname
        if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
            netloc = f"{netloc}:{port}"

        normalized = urlunparse(
            (scheme, netloc, parsed.path or "/", parsed.params, parsed.query, "")
        )

        return ValidatedTarget(
            original_url=raw_url,
            normalized_url=normalized,
            scheme=scheme,
            hostname=hostname,
            port=port,
            resolved_ips=tuple(resolved_ips),
            validated_at=datetime.now(timezone.utc),
        )

    def _check_hostname_policy(self, hostname: str) -> None:
        if hostname in BLOCKED_HOSTNAMES:
            raise BlockedTargetError(f"Hostname '{hostname}' is prohibited.")

        for suffix in INTERNAL_DOMAIN_SUFFIXES:
            if hostname.endswith(suffix):
                raise BlockedTargetError(
                    f"Internal or reserved domain suffix '{suffix}' is prohibited."
                )

        if _is_ip_literal(hostname):
            validate_public_ip(hostname)
            return

        # Reject single-label hostnames (e.g., "postgres", "redis", "intranet")
        if "." not in hostname:
            raise BlockedTargetError(
                f"Single-label internal hostname '{hostname}' is prohibited."
            )

    def resolve_and_validate_host(self, hostname: str, port: int) -> list[str]:
        """Resolve DNS and verify every returned IP address is globally routable."""
        if _is_ip_literal(hostname):
            return [validate_public_ip(hostname)]

        try:
            raw_ips = self.dns_resolver(hostname, port)
        except OSError as exc:
            raise BlockedTargetError(
                f"DNS resolution failed for '{hostname}'; refusing unverified target."
            ) from exc

        if not raw_ips:
            raise BlockedTargetError(f"DNS returned no addresses for '{hostname}'.")

        validated: list[str] = []
        for ip in raw_ips:
            checked = validate_public_ip(ip)
            if checked not in validated:
                validated.append(checked)
        return validated

    def verify_no_dns_rebinding(self, target: ValidatedTarget) -> list[str]:
        """Re-resolve hostname before/during navigation to detect DNS rebinding to private IPs."""
        current_ips = self.resolve_and_validate_host(target.hostname, target.port)
        # Every currently resolved IP passed public IP validation; additionally detect
        # suspicious complete IP rotation if it didn't share any pinned IP? Note: legitimate
        # CDN round-robin can rotate between public IPs, so the critical invariant is that
        # ALL newly resolved IPs are strictly verified global public IPs. If we want strict
        # pinning when no overlap occurs only if unsafe, validate_public_ip already rejects
        # any private/loopback/metadata IP!
        return current_ips

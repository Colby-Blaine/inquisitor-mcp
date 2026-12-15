"""DNS-resolution-aware network destination validation and SSRF defense.

Validates actual resolved IPv4, IPv6, and IPv4-mapped IPv6 destinations rather
than relying solely on textual URL inspection. Rejects alternate numeric host
encodings (hex/octal/decimal IPv4), embedded userinfo credentials, transport
downgrades, and restricted address spaces (loopback, private, link-local,
CGNAT, multicast, reserved, unspecified) unless explicitly authorized.

Residual limitation:
DNS resolution prior to connection retains a theoretical DNS-rebinding TOCTOU
window when connecting by hostname over external networks; strict environments
should pair INQUISITOR with egress firewalling or pinned IP/TLS verification.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from urllib.parse import urlparse

from inquisitor.collectors.base import CollectorError

_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_DOC_NETS_V4 = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_ALT_NUMERIC_SEGMENT_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)


def _is_alternate_numeric_host(host: str) -> bool:
    """Detect non-canonical IPv4 encodings (decimal, hex, octal, shorthand like 127.1)."""
    cleaned = host.strip("[]").lower()
    if not cleaned:
        return False
    parts = cleaned.split(".")
    if len(parts) > 4 or not all(_ALT_NUMERIC_SEGMENT_RE.match(p) for p in parts):
        return False
    if len(parts) < 4:
        return True
    # 4 numeric parts: flag hex segments or leading-zero octal segments (e.g. 0177, 00)
    return any(p.startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts)

ResolverFn = Callable[[str, int], list[str]]


def is_restricted_ip(ip_text: str) -> bool:
    """Return True if an IPv4/IPv6/IPv4-mapped IPv6 address falls in a restricted range."""
    cleaned = ip_text.strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True  # fail closed on unparseable IP

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_restricted_ip(str(addr.ipv4_mapped))

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True

    return isinstance(addr, ipaddress.IPv4Address) and (
        addr in _CGNAT_NET or any(addr in net for net in _DOC_NETS_V4)
    )


def is_non_public_host_literal(host: str) -> bool:
    """Fast lexical check for restricted IP literals, localhost, or alternate numeric IPs."""
    cleaned = host.strip("[]").lower()
    if not cleaned:
        return True
    if cleaned in _LOOPBACK_HOSTNAMES or cleaned.endswith(".localhost"):
        return True
    if _is_alternate_numeric_host(cleaned):
        return True
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return is_restricted_ip(cleaned)


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve ``hostname`` to unique IPv4/IPv6 strings via OS ``socket.getaddrinfo``."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise CollectorError(f"DNS resolution failed for host '{hostname}': {exc}") from exc
    ips = sorted({str(info[4][0]) for info in infos if info[4]})
    if not ips:
        raise CollectorError(f"DNS resolution returned no addresses for host '{hostname}'.")
    return ips


def validate_network_destination(
    url: str,
    *,
    allow_insecure_loopback: bool = False,
    allow_private_addresses: bool = False,
    resolve_dns: bool = True,
    resolver: ResolverFn = default_dns_resolver,
) -> tuple[str, bool, list[str]]:
    """Validate URL scheme, host encoding, credentials, and resolved destination IPs.

    Returns ``(validated_url, tls_enabled, resolved_ips)`` or raises ``CollectorError``.
    """
    parsed = urlparse(url)
    if parsed.username or parsed.password:
        raise CollectorError(
            "Refusing destination URL with embedded userinfo credentials. "
            "Use auth_header_env_key instead."
        )

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise CollectorError(f"Invalid destination URL (missing hostname): {url!r}")

    if _is_alternate_numeric_host(host):
        raise CollectorError(
            f"Refusing ambiguous alternate numeric IP representation in host '{host}'."
        )

    if parsed.scheme == "https":
        tls_enabled = True
        default_port = 443
    elif parsed.scheme == "http":
        if allow_insecure_loopback and host in _LOOPBACK_HOSTNAMES:
            tls_enabled = False
            default_port = 80
        else:
            raise CollectorError(
                f"Refusing cleartext HTTP destination '{url}'. Use https:// or set "
                "allow_insecure_loopback=true for controlled loopback targets."
            )
    else:
        raise CollectorError(f"Unsupported URL scheme '{parsed.scheme}' in '{url}'.")

    port = parsed.port or default_port
    resolved_ips: list[str] = []

    # Direct IP literal check
    is_ip_literal = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip_literal = True
        resolved_ips = [host.strip("[]")]
    except ValueError:
        is_ip_literal = False

    if not is_ip_literal and resolve_dns:
        resolved_ips = resolver(host, port)

    # Validate every resolved address against restricted ranges
    loopback_allowed = allow_insecure_loopback and host in _LOOPBACK_HOSTNAMES
    for ip_str in resolved_ips:
        if is_restricted_ip(ip_str):
            if allow_private_addresses:
                continue
            try:
                addr_obj = ipaddress.ip_address(ip_str)
                is_lb = addr_obj.is_loopback or (
                    isinstance(addr_obj, ipaddress.IPv6Address)
                    and addr_obj.ipv4_mapped is not None
                    and addr_obj.ipv4_mapped.is_loopback
                )
            except ValueError:
                is_lb = False
            if loopback_allowed and is_lb:
                continue
            raise CollectorError(
                f"Refusing connection to '{url}': resolved destination address '{ip_str}' "
                "is in a restricted (loopback/private/link-local/reserved) range."
            )

    return url, tls_enabled, resolved_ips

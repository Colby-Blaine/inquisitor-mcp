"""DNS-resolution-aware network destination validation and socket-bound SSRF defense.

Validates actual resolved IPv4, IPv6, and IPv4-mapped IPv6 destinations and
binds TCP connections directly to the validated resolved IP address inside
``ValidatedAsyncNetworkBackend.connect_tcp`` so DNS cannot rebind between
validation and socket establishment while preserving original-hostname TLS
SNI and X.509 certificate hostname verification.

Protections enforced:
- Rejects embedded URL userinfo credentials.
- Rejects alternate numeric IP encodings (decimal, hex, octal, shorthand).
- Rejects restricted address spaces (loopback, private, link-local, CGNAT,
  multicast, reserved, unspecified, RFC 5737 doc nets) across IPv4, IPv6,
  and IPv4-mapped IPv6.
- Multi-record safety: if ANY address returned by DNS is restricted, the
  entire connection is refused.
- Ambient proxy bypass prevented via ``trust_env=False`` and ``retries=0``.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import typing
from collections.abc import Callable
from urllib.parse import urlparse

import httpcore
import httpx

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


def validate_host_addresses(
    host: str,
    port: int,
    *,
    context_label: str = "",
    allow_insecure_loopback: bool = False,
    allow_private_addresses: bool = False,
    resolve_dns: bool = True,
    resolver: ResolverFn = default_dns_resolver,
) -> list[str]:
    """Resolve and validate every IP address for ``host``, returning validated IPs."""
    cleaned = host.strip().lower()
    if not cleaned:
        raise CollectorError(f"Invalid destination host (empty): {context_label or host!r}")

    if _is_alternate_numeric_host(cleaned):
        raise CollectorError(
            f"Refusing ambiguous alternate numeric IP representation in host '{cleaned}'."
        )

    resolved_ips: list[str] = []
    is_ip_literal = False
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
        is_ip_literal = True
        resolved_ips = [cleaned.strip("[]")]
    except ValueError:
        is_ip_literal = False

    if not is_ip_literal and resolve_dns:
        resolved_ips = resolver(cleaned, port)

    loopback_allowed = allow_insecure_loopback and cleaned in _LOOPBACK_HOSTNAMES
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
            label = context_label or cleaned
            raise CollectorError(
                f"Refusing connection to '{label}': resolved destination address '{ip_str}' "
                "is in a restricted (loopback/private/link-local/reserved) range."
            )

    return resolved_ips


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
    resolved_ips = validate_host_addresses(
        host,
        port,
        context_label=url,
        allow_insecure_loopback=allow_insecure_loopback,
        allow_private_addresses=allow_private_addresses,
        resolve_dns=resolve_dns,
        resolver=resolver,
    )
    return url, tls_enabled, resolved_ips


class ValidatedAsyncNetworkBackend(httpcore.AnyIOBackend):
    """Socket-level DNS-binding network backend eliminating DNS-rebinding TOCTOU.

    Resolves the destination hostname exactly once inside ``connect_tcp``,
    validates EVERY returned IP address against restricted ranges, and opens
    the TCP socket directly to the validated IP address. ``httpcore`` still
    supplies the original hostname as TLS ``server_hostname`` for SNI and
    X.509 certificate hostname verification.
    """

    def __init__(
        self,
        *,
        allow_insecure_loopback: bool = False,
        allow_private_addresses: bool = False,
        resolver: ResolverFn = default_dns_resolver,
    ) -> None:
        super().__init__()
        self._allow_insecure_loopback = allow_insecure_loopback
        self._allow_private_addresses = allow_private_addresses
        self._resolver = resolver

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        validated_ips = validate_host_addresses(
            host,
            port,
            context_label=f"{host}:{port}",
            allow_insecure_loopback=self._allow_insecure_loopback,
            allow_private_addresses=self._allow_private_addresses,
            resolve_dns=True,
            resolver=self._resolver,
        )
        if not validated_ips:
            raise CollectorError(f"Refusing connection to '{host}:{port}': no validated IP.")
        # Bind TCP socket directly to the validated resolved IP (single-resolution binding)
        pinned_ip = validated_ips[0]
        return await super().connect_tcp(
            host=pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def create_validated_async_transport(
    *,
    allow_insecure_loopback: bool = False,
    allow_private_addresses: bool = False,
    verify: bool = True,
    resolver: ResolverFn = default_dns_resolver,
) -> httpx.AsyncHTTPTransport:
    """Create an ``httpx.AsyncHTTPTransport`` bound to ``ValidatedAsyncNetworkBackend``.

    Disables retries (``retries=0``) and ambient proxies (``trust_env=False``)
    while keeping TLS certificate verification enabled (``verify=True``).
    """
    transport = httpx.AsyncHTTPTransport(
        verify=verify,
        trust_env=False,
        retries=0,
    )
    ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
    backend = ValidatedAsyncNetworkBackend(
        allow_insecure_loopback=allow_insecure_loopback,
        allow_private_addresses=allow_private_addresses,
        resolver=resolver,
    )
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=ssl_context,
        http1=True,
        http2=False,
        retries=0,
        network_backend=backend,
    )
    return transport

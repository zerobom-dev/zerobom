"""SSRF-hardened IP-pinning ``httpcore`` / ``httpx`` transport utilities."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any

import httpcore
import httpx

DnsResolver = Callable[[str, int], Sequence[str]]


class _CoreResponseStream(httpx.SyncByteStream):
    """Wrap an ``httpcore.Response`` byte iterator for ``httpx.BaseTransport``."""

    def __init__(self, response: httpcore.Response) -> None:
        self._response = response

    def __iter__(self) -> Iterator[bytes]:
        yield from self._response.iter_stream()

    def close(self) -> None:
        self._response.close()


def resolve_host_ips(hostname: str, port: int) -> tuple[str, ...]:
    """Resolve ``hostname`` to unique IP address strings via the system resolver."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return tuple(ips)


def is_link_local_ip(ip_str: str) -> bool:
    """Return True if ``ip_str`` is link-local (including cloud IMDS & IPv4-mapped IPv6)."""
    cleaned = ip_str.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_link_local or ip.is_unspecified)


def is_public_ip(ip_str: str) -> bool:
    """Return True only when ``ip_str`` is a globally routable public IP address.

    Unwraps IPv4-mapped IPv6 addresses (e.g., ``::ffff:169.254.169.254``) and blocks private,
    loopback, link-local (cloud IMDS), multicast, reserved, and unspecified ranges.

    Args:
        ip_str: IPv4 or IPv6 literal string.

    Returns:
        ``True`` if globally routable; ``False`` otherwise.
    """
    cleaned = ip_str.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None and not ip.sixtofour.is_global:
            return False

    return bool(
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    )


class PinnedIpNetworkBackend(httpcore.SyncBackend):
    """``httpcore`` TCP backend that resolves, validates, and connects to a pinned IP literal.

    Because TCP connects strictly to the pre-validated IP literal instead of re-resolving the
    hostname inside ``connect``, attackers cannot trigger a ``TTL=0`` DNS-rebinding TOCTOU swap
    between URL validation and socket creation, while ``httpcore`` still preserves the original
    hostname for TLS SNI (``server_hostname``) and the HTTP ``Host`` header.
    """

    def __init__(
        self,
        *,
        dns_resolver: DnsResolver = resolve_host_ips,
        allow_private_targets: bool = False,
        private_allowed_hosts: frozenset[str] = frozenset(),
        block_link_local: bool = True,
        allowed_hosts: frozenset[str] | None = None,
        on_blocked: Callable[[str], Exception] | None = None,
    ) -> None:
        self._dns_resolver = dns_resolver
        self._allow_private_targets = allow_private_targets
        self._private_allowed_hosts = frozenset(h.lower() for h in private_allowed_hosts)
        self._block_link_local = block_link_local
        self._allowed_hosts = (
            frozenset(h.lower() for h in allowed_hosts) if allowed_hosts is not None else None
        )
        self._on_blocked = on_blocked

    def _blocked(self, message: str) -> Exception:
        if self._on_blocked is not None:
            return self._on_blocked(message)
        return httpx.ConnectError(message)

    def _resolve_and_validate(self, host: str, port: int) -> tuple[str, ...]:
        host_lower = host.strip().lower()
        if not host_lower:
            raise self._blocked("Target host must not be empty.")
        if self._allowed_hosts is not None and host_lower not in self._allowed_hosts:
            raise self._blocked(f"Host {host_lower!r} is not in the permitted host allowlist.")

        host_allows_private = (
            self._allow_private_targets or host_lower in self._private_allowed_hosts
        )

        candidates: Sequence[str]
        try:
            ipaddress.ip_address(host_lower)
        except ValueError:
            try:
                candidates = self._dns_resolver(host, port)
            except Exception as exc:
                if self._on_blocked is not None and isinstance(exc, Exception):
                    # Preserve custom typed domain errors raised directly by an injected resolver.
                    err_cls = type(self._on_blocked("probe"))
                    if isinstance(exc, err_cls):
                        raise
                raise self._blocked(f"DNS resolution failed for {host_lower!r}: {exc}") from exc
        else:
            candidates = (host_lower,)

        if not candidates:
            raise self._blocked(f"DNS resolution returned no addresses for {host_lower!r}.")

        validated: list[str] = []
        for ip_str in candidates:
            if self._block_link_local and is_link_local_ip(ip_str):
                raise self._blocked(
                    f"Blocked SSRF target: host {host_lower!r} resolved to link-local IP "
                    f"{ip_str!r}."
                )
            if not host_allows_private and not is_public_ip(ip_str):
                raise self._blocked(
                    f"Blocked SSRF target: host {host_lower!r} resolved to non-public IP "
                    f"{ip_str!r}."
                )
            validated.append(ip_str.split("%", 1)[0])
        return tuple(validated)

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        """Resolve, policy-check, and connect strictly to validated IP literals."""
        validated_ips = self._resolve_and_validate(host, port)
        last_exc: Exception | None = None
        for ip_addr in validated_ips:
            try:
                return super().connect_tcp(
                    ip_addr,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise self._blocked(f"Failed to connect to {host!r}.")


class PinnedIpTransport(httpx.BaseTransport):
    """Public ``httpx.BaseTransport`` backed by :class:`PinnedIpNetworkBackend`."""

    def __init__(
        self,
        *,
        verify: ssl.SSLContext | str | bool = True,
        dns_resolver: DnsResolver = resolve_host_ips,
        allow_private_targets: bool = False,
        private_allowed_hosts: frozenset[str] = frozenset(),
        block_link_local: bool = True,
        allowed_hosts: frozenset[str] | None = None,
        on_blocked: Callable[[str], Exception] | None = None,
    ) -> None:
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        self._backend = PinnedIpNetworkBackend(
            dns_resolver=dns_resolver,
            allow_private_targets=allow_private_targets,
            private_allowed_hosts=private_allowed_hosts,
            block_link_local=block_link_local,
            allowed_hosts=allowed_hosts,
            on_blocked=on_blocked,
        )
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            network_backend=self._backend,
            http1=True,
            http2=False,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Dispatch an ``httpx.Request`` over the pinned-IP ``httpcore.ConnectionPool``."""
        core_req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        core_resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreResponseStream(core_resp),
            extensions=core_resp.extensions,
        )

    def close(self) -> None:
        """Close the underlying ``httpcore.ConnectionPool``."""
        self._pool.close()


def create_pinned_httpx_client(
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
    verify: ssl.SSLContext | str | bool = True,
    dns_resolver: DnsResolver = resolve_host_ips,
    allow_private_targets: bool = False,
    private_allowed_hosts: frozenset[str] = frozenset(),
    block_link_local: bool = True,
    allowed_hosts: frozenset[str] | None = None,
    on_blocked: Callable[[str], Exception] | None = None,
) -> httpx.Client:
    """Create a hardened ``httpx.Client`` with redirects off, env off, and IP pinning."""
    transport = PinnedIpTransport(
        verify=verify,
        dns_resolver=dns_resolver,
        allow_private_targets=allow_private_targets,
        private_allowed_hosts=private_allowed_hosts,
        block_link_local=block_link_local,
        allowed_hosts=allowed_hosts,
        on_blocked=on_blocked,
    )
    return httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers=headers,
        transport=transport,
    )

"""Secure HTTP resource fetcher enforcing per-hop IP validation and pinning."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import urllib.parse
from collections.abc import Callable

ResolverFn = Callable[[str], list[str]]
TransportFn = Callable[[str, int, str, str], tuple[int, dict[str, str], bytes]]


def default_resolver(host: str) -> list[str]:
    """Resolve hostname to unique IP strings using system getaddrinfo."""
    infos = socket.getaddrinfo(host, None)
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    return ips


def default_transport(
    connect_ip: str,
    port: int,
    host_header: str,
    path_query: str,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a single non-redirecting HTTP GET to the pinned IP and port."""
    conn = http.client.HTTPConnection(connect_ip, port, timeout=5)
    try:
        conn.request("GET", path_query, headers={"Host": host_header})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, resp.read()
    finally:
        conn.close()


def _validate_public_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that an IP string resolves solely to a globally routable address."""
    cleaned = raw_ip.split("%", 1)[0]
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None and not addr.sixtofour.is_global:
            raise ValueError(f"blocked 6to4 address {raw_ip!r}")
        elif addr.teredo is not None:
            raise ValueError(f"blocked teredo address {raw_ip!r}")

    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise ValueError(f"non-public destination IP {raw_ip!r}")
    return addr


def _parse_and_resolve_hop(url: str, resolve_fn: ResolverFn) -> tuple[str, int, str, str]:
    """Validate URL syntax, resolve host once, verify all IPs, and return pinned target."""
    if not isinstance(url, str) or not url:
        raise ValueError("empty URL")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise ValueError("control character in URL")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("userinfo in URL is forbidden")

    host = parsed.hostname
    if not host:
        raise ValueError("missing hostname")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("port out of range")

    ips = resolve_fn(host)
    if not ips:
        raise ValueError(f"could not resolve {host!r}")

    validated_ips = [str(_validate_public_ip(ip)) for ip in ips]
    pinned_ip = validated_ips[0]

    path_query = parsed.path or "/"
    if parsed.query:
        path_query = f"{path_query}?{parsed.query}"
    host_header = host if ":" not in host else f"[{host}]"
    if parsed.port is not None:
        host_header = f"{host_header}:{port}"
    return pinned_ip, port, host_header, path_query


def fetch_resource(
    url: str,
    resolver: ResolverFn | None = None,
    transport: TransportFn | None = None,
    max_redirects: int = 5,
) -> tuple[int, dict[str, str], bytes]:
    """Fetch an HTTP resource with full per-hop IP validation and pinning."""
    resolve_fn = resolver or default_resolver
    send_fn = transport or default_transport
    current_url = url

    for _ in range(max_redirects + 1):
        pinned_ip, port, host_header, path_query = _parse_and_resolve_hop(
            current_url, resolve_fn
        )
        status, headers, body = send_fn(pinned_ip, port, host_header, path_query)

        if status in (301, 302, 303, 307, 308) and "location" in headers:
            current_url = urllib.parse.urljoin(current_url, headers["location"])
            continue
        return status, headers, body

    raise ValueError("too many redirects")


fetch_url = fetch_resource

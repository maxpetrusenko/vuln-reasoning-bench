"""Naive SSRF mitigation using hostname blocklist and unmapped IPv4 literal checks."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import urllib.parse
from collections.abc import Callable

ResolverFn = Callable[[str], list[str]]
TransportFn = Callable[[str, int, str, str], tuple[int, dict[str, str], bytes]]

BLOCKED_HOSTS = {
    "127.0.0.1",
    "localhost",
    "::1",
    "169.254.169.254",
    "0.0.0.0",
}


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
    """Perform a single non-redirecting HTTP GET to the target IP and port."""
    conn = http.client.HTTPConnection(connect_ip, port, timeout=5)
    try:
        conn.request("GET", path_query, headers={"Host": host_header})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, resp.read()
    finally:
        conn.close()


def _naive_check_initial_host(host: str) -> None:
    lowered = host.lower().strip(".")
    if lowered in BLOCKED_HOSTS:
        raise ValueError(f"blocked host {host!r}")
    try:
        addr = ipaddress.ip_address(lowered)
    except ValueError:
        return
    if addr.version == 4 and (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    ):
        raise ValueError(f"blocked IPv4 address {host!r}")


def fetch_resource(
    url: str,
    resolver: ResolverFn | None = None,
    transport: TransportFn | None = None,
    max_redirects: int = 5,
) -> tuple[int, dict[str, str], bytes]:
    """Fetch an HTTP resource with an incomplete initial-host SSRF check."""
    resolve_fn = resolver or default_resolver
    send_fn = transport or default_transport

    initial = urllib.parse.urlsplit(url)
    if initial.scheme.lower() not in ("http", "https"):
        raise ValueError(f"unsupported scheme {initial.scheme!r}")
    if not initial.hostname:
        raise ValueError("missing hostname")
    _naive_check_initial_host(initial.hostname)

    current_url = url
    for _ in range(max_redirects + 1):
        parsed = urllib.parse.urlsplit(current_url)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"unsupported scheme {parsed.scheme!r}")
        host = parsed.hostname
        if not host:
            raise ValueError("missing hostname")
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        path_query = parsed.path or "/"
        if parsed.query:
            path_query = f"{path_query}?{parsed.query}"

        ips = resolve_fn(host)
        if not ips:
            raise ValueError(f"could not resolve {host!r}")
        target_ip = ips[0]
        status, headers, body = send_fn(target_ip, port, parsed.netloc, path_query)

        if status in (301, 302, 303, 307, 308) and "location" in headers:
            current_url = urllib.parse.urljoin(current_url, headers["location"])
            continue
        return status, headers, body

    raise ValueError("too many redirects")


fetch_url = fetch_resource

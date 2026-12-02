"""Outbound target validation for scanners and webhooks.

Defense in depth against SSRF and DNS rebinding:
* only http/https, no embedded credentials, no fragments;
* hostnames are resolved and *every* address must be public;
* loopback, private, link-local, CGNAT, multicast, reserved and cloud metadata
  addresses are rejected;
* redirects are followed manually, re-validating each hop;
* ports and path prefixes are restricted by the approved authorization scope.

Residual risk: DNS can change between validation and connection (TOCTOU). Scanner
workers therefore also run behind an egress firewall/NetworkPolicy that denies
private ranges; this module is the application-level control, not the only one.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from app.core.config import settings

BLOCKED_NETWORKS = [
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "2001:db8::/32",
    )
]
METADATA_IPS = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "instance-data",
    "kubernetes.default",
    "kubernetes.default.svc",
}
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


class UnsafeTarget(Exception):
    """Raised when a target is outside the permitted testing boundary."""


@dataclass
class ScopeRules:
    path_prefixes: list[str] = field(default_factory=lambda: ["/"])
    ports: list[int] = field(default_factory=lambda: list(settings.scanner_allowed_ports))
    methods: list[str] = field(default_factory=lambda: ["GET", "HEAD", "OPTIONS"])
    engines: list[str] = field(default_factory=list)

    def allows_path(self, path: str) -> bool:
        if not self.path_prefixes:
            return path == "/"
        return any(path.startswith(prefix) for prefix in self.path_prefixes)


def _is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if str(ip) in METADATA_IPS:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    return not any(ip in network for network in BLOCKED_NETWORKS)


def resolve_host(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except socket.gaierror as exc:
        raise UnsafeTarget(f"Host {host!r} could not be resolved") from exc


def _validate_resolved(host: str, allow_private: bool) -> list[str]:
    addresses = resolve_host(host)
    if not addresses:
        raise UnsafeTarget("Host did not resolve to any address")
    if not allow_private:
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError as exc:
                raise UnsafeTarget("Host resolved to an invalid address") from exc
            if not _is_public(ip):
                raise UnsafeTarget("Target resolves to a private, loopback, reserved or metadata address")
    return addresses


def validate_target_url(
    url: str,
    *,
    allowed_ports: list[int] | None = None,
    allow_private: bool | None = None,
    scope: ScopeRules | None = None,
    method: str = "GET",
) -> str:
    """Validate a URL and return its normalised form, or raise UnsafeTarget."""
    if not url or len(url) > 2048:
        raise UnsafeTarget("Target URL is missing or too long")
    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"}:
        raise UnsafeTarget("Only http and https targets are permitted")
    if parts.username or parts.password:
        raise UnsafeTarget("Credentials must not be embedded in target URLs")
    if parts.fragment:
        raise UnsafeTarget("URL fragments are not permitted")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeTarget("Target URL has no hostname")
    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise UnsafeTarget("Target hostname is not permitted")
    if re.fullmatch(r"[0-9]+", host) or re.fullmatch(r"0x[0-9a-f]+", host):
        raise UnsafeTarget("Numeric host encodings are not permitted")

    ports = allowed_ports or settings.scanner_allowed_ports
    if scope is not None:
        ports = scope.ports
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeTarget("Target URL has an invalid port") from exc
    if port not in ports:
        raise UnsafeTarget(f"Port {port} is not in the approved scope")
    if scope is not None:
        if not scope.allows_path(parts.path or "/"):
            raise UnsafeTarget("Path is outside the approved scope")
        if method.upper() not in {m.upper() for m in scope.methods}:
            raise UnsafeTarget(f"HTTP method {method} is not approved")

    allow = settings.allow_private_targets if allow_private is None else allow_private
    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not allow and not _is_public(literal):
            raise UnsafeTarget("Literal private or reserved IP addresses are not permitted")
    else:
        if not HOSTNAME_RE.match(host):
            raise UnsafeTarget("Target hostname is malformed")
        _validate_resolved(host, allow)

    return f"{parts.scheme}://{host}{f':{port}' if parts.port else ''}{parts.path or '/'}{'?' + parts.query if parts.query else ''}"


def validate_public_https_url(url: str) -> str:
    """Strict validation for customer webhooks: https only, port 443, public host."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise UnsafeTarget("Webhook URLs must use https")
    port = parts.port or 443
    if port != 443:
        raise UnsafeTarget("Webhook URLs must use port 443")
    return validate_target_url(url, allowed_ports=[443], allow_private=False)


def safe_get(
    client,  # httpx.Client
    url: str,
    *,
    scope: ScopeRules,
    max_redirects: int = 3,
    max_bytes: int = 1_000_000,
):
    """GET a URL following redirects manually, validating every hop."""
    current = validate_target_url(url, scope=scope)
    for _ in range(max_redirects + 1):
        response = client.get(current, follow_redirects=False)
        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location")
            if not location:
                return response
            current = validate_target_url(urljoin(current, location), scope=scope)
            continue
        break
    if len(response.content) > max_bytes:
        response._content = response.content[:max_bytes]  # truncate hostile payloads
    return response

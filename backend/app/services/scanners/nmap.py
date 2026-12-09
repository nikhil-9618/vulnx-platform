"""Authorized network discovery with Nmap, limited to the approved scope."""
from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from app.core.config import settings
from app.core.constants import Severity

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, require_binary, run_subprocess

HOST_RE = re.compile(r"^[a-zA-Z0-9.\-:\[\]]+$")


def _host_of(identifier: str) -> str:
    if "://" in identifier:
        host = urlsplit(identifier).hostname or ""
    else:
        host = identifier
    host = host.strip().strip("[]")
    if not HOST_RE.match(host):
        raise ScannerUnavailable("Asset identifier is not a valid host", code="invalid_asset")
    return host


def _is_private(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


class NmapScanner(Scanner):
    engine = "nmap"
    display_name = "Nmap (authorized discovery)"
    supported_types = {"domain", "website"}

    def health(self) -> dict:
        try:
            path = require_binary(settings.nmap_bin, "https://nmap.org/download.html")
            return {"engine": self.engine, "available": True, "detail": path}
        except ScannerUnavailable as exc:
            return {"engine": self.engine, "available": False, "detail": exc.message}

    def run(self, ctx: ScanContext) -> ScanResult:
        binary = require_binary(settings.nmap_bin, "Install nmap in the pinned worker image")
        host = _host_of(ctx.identifier)
        if _is_private(host) and not settings.allow_private_targets:
            raise ScannerUnavailable("Private and loopback addresses are blocked.", code="private_target_blocked")
        ports = [int(p) for p in (ctx.scope.ports or [])]
        if not ports:
            raise ScannerUnavailable(
                "No ports are approved in the authorization scope.", code="scope_empty",
                hint="Approve the ports you intend to test before running Nmap.",
            )
        ctx.check_alive()
        args = [
            binary, "-Pn", "-sT", "-T3", "--version-light", "--host-timeout", "5m",
            "-p", ",".join(str(p) for p in sorted(set(ports))), "-oX", "-", host,
        ]
        result = run_subprocess(args, timeout=min(420, int(ctx.settings.get("timeout", 300))))
        output = result.stdout or ""
        if "<nmaprun" not in output:
            raise ScannerUnavailable(
                f"Nmap produced no XML (exit {result.returncode}): {(result.stderr or '')[-500:]}",
                code="scanner_failed",
            )
        try:
            root = ET.fromstring(output)
        except ET.ParseError as exc:
            raise ScannerUnavailable("Nmap returned unparseable XML", code="scanner_output_invalid") from exc

        findings: list[RawFinding] = []
        open_ports: list[str] = []
        for port in root.findall(".//port"):
            state = (port.findtext("state") or "").lower()
            if state != "open":
                continue
            number = port.get("portid")
            protocol = port.get("protocol")
            service = port.find("service")
            service_name = (service.get("name") if service is not None else "") or "unknown"
            product = (service.get("product") if service is not None else "") or ""
            version = (service.get("version") if service is not None else "") or ""
            open_ports.append(f"{number}/{protocol} {service_name}")
            findings.append(
                RawFinding(
                    title=f"Open {protocol} port {number} ({service_name})"[:300],
                    description=(
                        f"Nmap observed an open {protocol} port {number} on {host} running {service_name}. "
                        "Open ports are inventory data: confirm the service is intended and reachable only where needed."
                    )[:4000],
                    category="Network Exposure",
                    severity=Severity.LOW,
                    confidence=0.85,
                    location=f"{host}:{number}/{protocol}",
                    parameter=f"{protocol}/{number}",
                    evidence=f"{number}/{protocol} open service={service_name} product={product} version={version}".strip(),
                    remediation="Restrict the port to trusted networks with a firewall rule or close the service if it is not required.",
                    metadata={
                        "port": int(number) if number and number.isdigit() else None,
                        "protocol": protocol,
                        "service": service_name,
                        "product": product,
                        "version": version,
                        "source": "nmap",
                    },
                )
            )
        return ScanResult(
            findings=findings,
            stats={"open_ports": open_ports, "scanned": [host], "findings": len(findings)},
            notes=["Nmap ran only against the scoped ports. Absence of open ports is not proof of isolation."],
        )

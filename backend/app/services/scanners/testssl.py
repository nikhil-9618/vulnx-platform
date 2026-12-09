"""TLS configuration assessment with testssl.sh (JSON output)."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from app.core.config import settings
from app.core.constants import Severity

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, require_binary, run_subprocess

SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "WARN": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "OK": Severity.INFO,
}


class TestSslScanner(Scanner):
    engine = "testssl"
    display_name = "testssl.sh (TLS configuration)"
    supported_types = {"website", "api", "domain"}

    def health(self) -> dict:
        try:
            path = require_binary(settings.testssl_bin, "https://github.com/drwetter/testssl.sh")
            return {"engine": self.engine, "available": True, "detail": path}
        except ScannerUnavailable as exc:
            return {"engine": self.engine, "available": False, "detail": exc.message}

    def run(self, ctx: ScanContext) -> ScanResult:
        binary = require_binary(settings.testssl_bin, "Install testssl.sh in the pinned worker image")
        host = urlsplit(ctx.identifier).hostname if "://" in ctx.identifier else ctx.identifier
        if not host:
            raise ScannerUnavailable("Asset identifier is not a valid host", code="invalid_asset")
        allowed = [int(p) for p in (ctx.scope.ports or [])]
        tls_ports = [p for p in allowed if p in {443, 8443}]
        port = tls_ports[0] if tls_ports else (443 if 443 in allowed else (allowed[0] if allowed else None))
        if port is None:
            raise ScannerUnavailable("No TLS port is approved in the authorization scope.", code="scope_empty")
        ctx.check_alive()
        report = ctx.workdir / "testssl.json"
        if report.exists():
            report.unlink()
        args = [
            binary, "--quiet", "--warnings", "off", "--jsonfile", str(report),
            "--severity", "LOW", "--sneaky", f"{host}:{port}",
        ]
        result = run_subprocess(args, timeout=min(420, int(ctx.settings.get("timeout", 300))))
        if not report.exists():
            raise ScannerUnavailable(
                f"testssl.sh produced no report (exit {result.returncode}): {(result.stderr or '')[-500:]}",
                code="scanner_failed",
                hint="Confirm the worker can reach the host and that testssl.sh is executable.",
            )
        try:
            payload = json.loads(report.read_text(encoding="utf-8") or "[]")
        except json.JSONDecodeError as exc:
            raise ScannerUnavailable("testssl.sh returned unparseable JSON", code="scanner_output_invalid") from exc
        if isinstance(payload, dict):
            payload = [payload]

        findings: list[RawFinding] = []
        for item in payload or []:
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or "")
            severity_label = str(item.get("severity") or "INFO").upper()
            if item_id in {"scanTime", "version", "start_time", "engine_problem", ""}:
                continue
            if severity_label == "OK":
                continue
            severity = SEVERITY_MAP.get(severity_label, Severity.INFO)
            finding_text = str(item.get("finding") or "").strip()
            if not finding_text:
                continue
            findings.append(
                RawFinding(
                    title=f"TLS: {finding_text[:200]}",
                    description=(
                        f"testssl.sh reported {severity_label} for check '{item_id}': {finding_text}"
                    )[:4000],
                    category="Transport Security",
                    severity=severity,
                    confidence=0.9,
                    cwe_id="CWE-326" if "protocol" in item_id.lower() or "cipher" in item_id.lower() else None,
                    location=f"{host}:{port}",
                    parameter=item_id or None,
                    evidence=json.dumps(item, indent=2)[:4000],
                    remediation=str(item.get("cve") or "Follow the check-specific guidance in the testssl.sh output and disable the weak protocol or cipher.")[:2000],
                    metadata={"check": item_id, "severity_label": severity_label, "source": "testssl"},
                )
            )
        return ScanResult(
            findings=findings,
            stats={"checks": len(payload or []), "findings": len(findings), "port": port, "host": host},
            notes=["Only LOW and above findings are reported. Re-test after any TLS configuration change."],
        )

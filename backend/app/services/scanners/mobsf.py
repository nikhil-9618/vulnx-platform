"""MobSF static analysis for Android/iOS builds.

Uploaded applications are never executed. Files are size/extension checked,
hashed, optionally scanned by a local antivirus engine when one is installed, and
processed by a remote MobSF instance that performs static analysis only.
"""
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import httpx

from app.core.config import settings
from app.core.constants import Severity
from app.services.net_guard import validate_public_https_url
from app.services.sanitize import clean_scanner_output, scrub_secrets

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, safe_artifact_path

MAX_BYTES = 200 * 1024 * 1024
SEVERITY_MAP = {
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "medium": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.LOW,
    "secure": Severity.INFO,
    "hotspot": Severity.MEDIUM,
}


class MobsfScanner(Scanner):
    engine = "mobsf"
    display_name = "MobSF (mobile static analysis)"
    supported_types = {"android", "ios"}

    def health(self) -> dict:
        if not settings.mobsf_url or not settings.mobsf_api_key:
            return {"engine": self.engine, "available": False, "detail": "VULNX_MOBSF_URL / VULNX_MOBSF_API_KEY not configured"}
        return {"engine": self.engine, "available": True, "detail": settings.mobsf_url}

    def _antivirus(self, path: Path) -> dict:
        scanner = shutil.which("clamdscan") or shutil.which("clamscan")
        if not scanner:
            return {"engine": None, "status": "not_run", "detail": "No antivirus engine configured on the worker"}
        from .base import run_subprocess

        result = run_subprocess([scanner, "--no-summary", str(path)], timeout=120)
        clean = result.returncode == 0
        return {"engine": Path(scanner).name, "status": "clean" if clean else "infected_or_error", "exit": result.returncode}

    def run(self, ctx: ScanContext) -> ScanResult:
        if not settings.mobsf_url or not settings.mobsf_api_key:
            raise ScannerUnavailable(
                "MobSF is not configured for this deployment.",
                hint="Set VULNX_MOBSF_URL and VULNX_MOBSF_API_KEY, or self-host MobSF inside the scan network.",
            )
        try:
            validate_public_https_url(settings.mobsf_url)
        except Exception:  # noqa: BLE001 - internal MobSF hosts are allowed via explicit config
            if settings.is_production and settings.mobsf_url.startswith("http://"):
                raise ScannerUnavailable("MobSF must be reachable over HTTPS in production", code="insecure_integration")
        path = safe_artifact_path(ctx.metadata, Path(settings.storage_dir))
        suffix = path.suffix.lower()
        expected = {".apk", ".aab"} if ctx.asset_type == "android" else {".ipa"}
        if suffix not in expected:
            raise ScannerUnavailable(f"Expected {expected} for a {ctx.asset_type} build, got {suffix}", code="invalid_artifact")
        if path.stat().st_size > MAX_BYTES:
            raise ScannerUnavailable("Build artifact exceeds the 200 MB limit", code="artifact_too_large")

        with path.open("rb") as handle:
            header = handle.read(4)
        if header[:2] != b"PK":
            raise ScannerUnavailable("Artifact is not a valid ZIP-based package", code="invalid_artifact")

        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        av = self._antivirus(path)
        if av["status"] == "infected_or_error":
            raise ScannerUnavailable("Antivirus rejected the uploaded build", code="malware_detected")

        scan_type = "apk" if suffix in {".apk", ".aab"} else "ipa"
        base = settings.mobsf_url.rstrip("/")
        headers = {"Authorization": settings.mobsf_api_key}
        with httpx.Client(timeout=120, headers=headers) as client:
            with path.open("rb") as handle:
                upload = client.post(
                    f"{base}/api/v1/upload",
                    files={"file": (path.name, handle, "application/octet-stream")},
                )
            if upload.status_code != 200:
                raise ScannerUnavailable(
                    f"MobSF upload failed (HTTP {upload.status_code}): {clean_scanner_output(upload.text, 300)}",
                    code="scanner_failed",
                )
            uploaded = upload.json()
            file_hash = uploaded.get("hash")
            file_name = uploaded.get("file_name") or path.name
            if not file_hash:
                raise ScannerUnavailable("MobSF did not return a file hash", code="scanner_output_invalid")
            scan = client.post(
                f"{base}/api/v1/scan",
                data={"hash": file_hash, "scan_type": scan_type, "file_name": file_name},
            )
            if scan.status_code != 200:
                raise ScannerUnavailable(
                    f"MobSF scan failed (HTTP {scan.status_code}): {clean_scanner_output(scan.text, 300)}",
                    code="scanner_failed",
                )
            report = scan.json()

        findings = self._parse_report(report, ctx, sha256=digest)
        return ScanResult(
            findings=findings,
            stats={
                "sha256": digest,
                "bytes": path.stat().st_size,
                "antivirus": av,
                "mobsf_file_hash": report.get("md5") or file_hash,
                "app_name": report.get("app_name"),
                "package_name": report.get("package_name"),
                "version_name": report.get("version_name"),
                "findings": len(findings),
            },
            notes=[
                "MobSF performs static analysis only; no application code is executed by VulnX.",
                "Antivirus status is reported separately from MobSF findings.",
            ],
        )

    def _parse_report(self, report: dict, ctx: ScanContext, sha256: str) -> list[RawFinding]:
        findings: list[RawFinding] = []

        def add(item: dict, *, category: str, location: str | None = None, parameter: str | None = None, evidence: str | None = None) -> None:
            title = str(item.get("title") or item.get("name") or item.get("description") or "Mobile finding")
            severity = SEVERITY_MAP.get(str(item.get("severity", "info")).lower(), Severity.LOW)
            if severity == Severity.INFO:
                return
            description = str(item.get("description") or item.get("desc") or title)
            findings.append(
                RawFinding(
                    title=title[:300],
                    description=description[:4000],
                    category=category,
                    severity=severity,
                    confidence=0.8,
                    cwe_id=(str(item.get("cwe")) if str(item.get("cwe", "")).startswith("CWE") else (f"CWE-{item['cwe']}" if str(item.get("cwe", "")).isdigit() else None)),
                    owasp_category=str(item.get("owasp-mobile") or item.get("owasp") or "")[:80] or None,
                    location=location,
                    parameter=parameter,
                    evidence=scrub_secrets(evidence or description)[:4000],
                    remediation=str(item.get("remediation") or item.get("solution") or "Review MobSF guidance and harden the build."),
                    metadata={"source": "mobsf", "platform": ctx.asset_type, "sha256": sha256},
                )
            )

        for item in report.get("appsec") or []:
            if isinstance(item, dict):
                add(item, category=str(item.get("section") or "Mobile Security"), location=f"{ctx.identifier} (appsec)")
        for item in report.get("manifest_analysis") or []:
            if isinstance(item, dict):
                add(item, category="Android Manifest", location="AndroidManifest.xml")
        for section, items in (report.get("code_analysis") or {}).get("findings", {}).items() if isinstance(report.get("code_analysis"), dict) else []:
            if not isinstance(items, dict):
                continue
            meta = items.get("metadata") or {}
            files = items.get("files") or []
            location = None
            evidence = None
            if files:
                first = files[0]
                location = f"{first.get('file_path') or first.get('path')}:{(first.get('match_lines') or ['?'])[0]}"
                evidence = first.get("match_string") or first.get("code")
            add(
                {"title": meta.get("description") or section, "severity": meta.get("severity", "warning"), "description": meta.get("description") or section, "cwe": meta.get("cwe")},
                category=str(meta.get("category") or "Code Analysis"),
                location=location or str(section),
                evidence=evidence,
            )
        for secret in report.get("secrets") or []:
            if isinstance(secret, dict):
                add(
                    {"title": f"Hardcoded secret: {secret.get('rule', 'credential')}", "severity": "high", "description": "A credential-like string was found in the build."},
                    category="Hardcoded Secret",
                    location=str(secret.get("file") or "binary"),
                    evidence=f"match: {secret.get('match', '[REDACTED]')}",
                )
        cert = report.get("certificate_analysis")
        if isinstance(cert, dict):
            for entry in cert.get("certificate_findings") or []:
                if isinstance(entry, (list, tuple)) and len(entry) >= 2:
                    add({"title": str(entry[1]), "severity": entry[0], "description": str(entry[2]) if len(entry) > 2 else ""}, category="Code Signing")
        return findings[:500]

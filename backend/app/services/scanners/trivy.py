"""Trivy container image / filesystem vulnerability integration."""
from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.core.constants import Severity

from .base import Component, RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, require_binary, run_subprocess, safe_artifact_path

SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


class TrivyScanner(Scanner):
    engine = "trivy"
    display_name = "Trivy (container & dependencies)"
    supported_types = {"container", "repository"}

    def health(self) -> dict:
        try:
            path = require_binary(settings.trivy_bin, "https://trivy.dev/latest/docs/installation/")
            return {"engine": self.engine, "available": True, "detail": path}
        except ScannerUnavailable as exc:
            return {"engine": self.engine, "available": False, "detail": exc.message}

    def _target_args(self, ctx: ScanContext) -> list[str]:
        if ctx.asset_type == "container":
            reference = ctx.identifier
            if ctx.metadata.get("trivy_archive"):
                return ["image", "--input", str(safe_artifact_path(ctx.metadata, Path(settings.storage_dir)))]
            if not reference or "://" in reference:
                raise ScannerUnavailable("Container asset identifier is not a valid image reference", code="invalid_asset")
            return ["image", reference]
        return ["fs", str(safe_artifact_path(ctx.metadata, Path(settings.storage_dir)))]

    def run(self, ctx: ScanContext) -> ScanResult:
        binary = require_binary(settings.trivy_bin, "https://trivy.dev/latest/docs/installation/")
        args = [binary, *self._target_args(ctx), "--format", "json", "--quiet", "--scanners", "vuln", "--timeout", "8m"]
        result = run_subprocess(args, timeout=min(600, ctx.settings.get("timeout", 520)))
        if not (result.stdout or "").strip():
            raise ScannerUnavailable(
                f"Trivy produced no output (exit {result.returncode}): {(result.stderr or '')[-800:]}",
                code="scanner_failed",
                hint="Ensure the vulnerability database is available and the image is pullable from the worker.",
            )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ScannerUnavailable("Trivy returned unparseable JSON", code="scanner_output_invalid") from exc

        findings: list[RawFinding] = []
        components: list[Component] = []
        for target in payload.get("Results", []) or []:
            target_name = target.get("Target", "")
            target_class = target.get("Class") or target.get("Type") or "image"
            for vuln in target.get("Vulnerabilities") or []:
                severity = SEVERITY_MAP.get(str(vuln.get("Severity", "")).upper(), Severity.MEDIUM)
                package = vuln.get("PkgName", "")
                installed = vuln.get("InstalledVersion")
                fixed = vuln.get("FixedVersion") or "not published"
                vuln_id = vuln.get("VulnerabilityID", "")
                cvss = None
                for source in (vuln.get("CVSS") or {}).values():
                    if isinstance(source, dict):
                        for key in ("V3Score", "V2Score"):
                            if isinstance(source.get(key), (int, float)):
                                cvss = max(cvss or 0, float(source[key]))
                components.append(Component(name=package, version=installed, ecosystem=target_class))
                findings.append(
                    RawFinding(
                        title=f"{package} {installed or ''}: {vuln.get('Title') or vuln_id}"[:300],
                        description=str(vuln.get("Description") or "Published container/package vulnerability.")[:4000],
                        category="Container Vulnerability" if ctx.asset_type == "container" else "Vulnerable Dependency",
                        severity=severity,
                        confidence=0.92,
                        cvss_score=cvss,
                        location=f"{target_name}:{package}",
                        evidence=json.dumps(
                            {
                                "id": vuln_id,
                                "package": package,
                                "installed": installed,
                                "fixed": fixed,
                                "primary_url": vuln.get("PrimaryURL"),
                                "target": target_name,
                            },
                            indent=2,
                        )[:6000],
                        remediation=f"Rebuild with {package} upgraded to {fixed}. Review the base image and rebuild pipelines instead of patching containers in place.",
                        metadata={
                            "package": package, "version": installed, "vulnerability_id": vuln_id,
                            "fixed_versions": fixed, "cwe_ids": vuln.get("CweIDs", []), "source": "trivy",
                        },
                    )
                )
        return ScanResult(
            findings=findings,
            components=components,
            stats={"targets": len(payload.get("Results", []) or []), "packages": len(components), "findings": len(findings)},
            notes=["Trivy results depend on the vulnerability database version bundled with the worker."],
        )

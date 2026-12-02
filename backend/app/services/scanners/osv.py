"""OSV-Scanner dependency vulnerability integration."""
from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.core.constants import Severity

from .base import Component, RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, require_binary, run_subprocess, safe_artifact_path

SEVERITY_MAP = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def severity_from_osv(vuln: dict) -> Severity:
    db = vuln.get("database_specific") or {}
    label = str(db.get("severity", "")).upper()
    if label in SEVERITY_MAP:
        return SEVERITY_MAP[label]
    for entry in vuln.get("severity") or []:
        score = str(entry.get("score", ""))
        if entry.get("type", "").startswith("CVSS") and score:
            if score.startswith("CVSS:4") or score.startswith("CVSS:3"):
                try:
                    numeric = float(score.split("/")[0].split(":")[1]) if ":" in score.split("/")[0] else 0
                except (ValueError, IndexError):
                    numeric = 0
                if numeric >= 9:
                    return Severity.CRITICAL
                if numeric >= 7:
                    return Severity.HIGH
                if numeric >= 4:
                    return Severity.MEDIUM
                return Severity.LOW
        if entry.get("type") == "CVSS_V3" and score:
            try:
                numeric = float(score.split("/")[0].split(":")[1])
                if numeric >= 9:
                    return Severity.CRITICAL
                if numeric >= 7:
                    return Severity.HIGH
                if numeric >= 4:
                    return Severity.MEDIUM
                return Severity.LOW
            except (ValueError, IndexError):
                pass
    return Severity.MEDIUM


def fixed_versions(vuln: dict) -> str:
    versions: set[str] = set()
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    versions.add(str(event["fixed"]))
    return ", ".join(sorted(versions)) or "not published"


class OsvScanner(Scanner):
    engine = "osv"
    display_name = "OSV-Scanner (SCA)"
    supported_types = {"repository"}

    def health(self) -> dict:
        try:
            path = require_binary(settings.osv_scanner_bin, "https://google.github.io/osv-scanner/installation/")
            return {"engine": self.engine, "available": True, "detail": path}
        except ScannerUnavailable as exc:
            return {"engine": self.engine, "available": False, "detail": exc.message}

    def run(self, ctx: ScanContext) -> ScanResult:
        binary = require_binary(settings.osv_scanner_bin, "https://google.github.io/osv-scanner/installation/")
        source = safe_artifact_path(ctx.metadata, Path(settings.storage_dir))
        args = [binary, "--format", "json", "--recursive", str(source)]
        result = run_subprocess(args, cwd=source, timeout=min(600, ctx.settings.get("timeout", 480)))
        output = result.stdout or ""
        if not output.strip():
            raise ScannerUnavailable(
                f"OSV-Scanner produced no output (exit {result.returncode}): {(result.stderr or '')[-600:]}",
                code="scanner_failed",
            )
        try:
            payload = json.loads(output)
        except json.JSONDecodeError as exc:
            raise ScannerUnavailable("OSV-Scanner returned unparseable JSON", code="scanner_output_invalid") from exc

        findings: list[RawFinding] = []
        components: list[Component] = []
        seen: set[str] = set()
        for result_block in payload.get("results", []):
            source_path = (result_block.get("source") or {}).get("path", "")
            packages = result_block.get("packages") or []
            for package_block in packages:
                package = package_block.get("package") or {}
                name = package.get("name", "")
                version = package.get("version")
                ecosystem = package.get("ecosystem")
                if name:
                    components.append(Component(name=name, version=version, ecosystem=ecosystem))
                for vuln in package_block.get("vulnerabilities") or []:
                    vuln_id = str(vuln.get("id", ""))
                    key = f"{source_path}:{name}@{version}:{vuln_id}"
                    if key in seen:
                        continue
                    seen.add(key)
                    fixed = fixed_versions(vuln)
                    summary = str(vuln.get("summary") or vuln_id or "Dependency vulnerability")[:300]
                    findings.append(
                        RawFinding(
                            title=f"{name}{'@' + str(version) if version else ''}: {summary}",
                            description=(str(vuln.get("details") or summary))[:4000],
                            category="Vulnerable Dependency",
                            severity=severity_from_osv(vuln),
                            confidence=0.9,
                            cwe_id=None,
                            location=f"{source_path or 'dependency manifest'} ({ecosystem or 'unknown ecosystem'})",
                            evidence=json.dumps(
                                {
                                    "id": vuln_id,
                                    "aliases": vuln.get("aliases", []),
                                    "package": f"{name}@{version}",
                                    "fixed_versions": fixed,
                                },
                                indent=2,
                            )[:6000],
                            remediation=(
                                f"Upgrade {name} to a fixed release ({fixed}) through your normal review process. "
                                "VulnX never upgrades production dependencies automatically."
                            ),
                            metadata={
                                "package": name, "version": version, "ecosystem": ecosystem,
                                "vulnerability_id": vuln_id, "fixed_versions": fixed, "source": "osv",
                            },
                        )
                    )
        return ScanResult(
            findings=findings,
            components=components,
            stats={"packages": len(components), "vulnerable_packages": len({c.name for c in components}), "findings": len(findings)},
            notes=["OSV data is fetched from the OSV database at scan time; results are a point-in-time snapshot."],
        )

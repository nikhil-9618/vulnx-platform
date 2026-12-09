"""Gitleaks secret detection (subprocess, JSON report)."""
from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.core.constants import Severity

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, require_binary, run_subprocess, safe_artifact_path

HIGH_TAGS = {"key", "token", "secret", "credential", "aws", "private-key"}


class GitleaksScanner(Scanner):
    engine = "gitleaks"
    display_name = "Gitleaks (secret detection)"
    supported_types = {"repository"}

    def health(self) -> dict:
        try:
            path = require_binary(settings.gitleaks_bin, "https://github.com/gitleaks/gitleaks#installing")
            return {"engine": self.engine, "available": True, "detail": path}
        except ScannerUnavailable as exc:
            return {"engine": self.engine, "available": False, "detail": exc.message}

    def run(self, ctx: ScanContext) -> ScanResult:
        binary = require_binary(settings.gitleaks_bin, "Install a pinned Gitleaks release in the worker image")
        source = safe_artifact_path(ctx.metadata, Path(settings.storage_dir))
        if source.is_file():
            raise ScannerUnavailable("Gitleaks requires a source tree upload.", code="invalid_artifact")
        report = ctx.workdir / "gitleaks.json"
        if report.exists():
            report.unlink()
        args = [
            binary, "detect", "--no-git", "--source", str(source),
            "--report-format", "json", "--report-path", str(report),
            "--exit-code", "0", "--no-banner", "--redact", "--log-level", "error",
        ]
        result = run_subprocess(args, cwd=source, timeout=min(600, ctx.settings.get("timeout", 420)))
        if not report.exists():
            raise ScannerUnavailable(
                f"Gitleaks produced no report (exit {result.returncode}): {(result.stderr or '')[-600:]}",
                code="scanner_failed",
                hint="Confirm the scanner worker may write to its scratch directory.",
            )
        try:
            payload = json.loads(report.read_text(encoding="utf-8") or "[]")
        except json.JSONDecodeError as exc:
            raise ScannerUnavailable("Gitleaks returned unparseable JSON", code="scanner_output_invalid") from exc

        findings: list[RawFinding] = []
        for item in payload or []:
            tags = {str(tag).lower() for tag in (item.get("Tags") or [])}
            rule = str(item.get("RuleID") or "secret")
            severity = Severity.CRITICAL if tags & HIGH_TAGS else Severity.HIGH
            path = item.get("File") or ""
            # Secrets are redacted by Gitleaks itself; VulnX never stores the raw value.
            evidence = json.dumps(
                {
                    "rule": rule,
                    "file": path,
                    "line": item.get("StartLine"),
                    "match": item.get("Match"),
                    "commit": item.get("Commit"),
                    "redacted": True,
                    "author": item.get("Author"),
                },
                indent=2,
            )[:4000]
            findings.append(
                RawFinding(
                    title=f"Secret detected: {item.get('Description') or rule}"[:300],
                    description=(
                        f"Gitleaks rule '{rule}' matched a credential-like value in {path}. "
                        "Rotate the credential before removing it from history."
                    )[:4000],
                    category="Exposed Secret",
                    severity=severity,
                    confidence=0.9,
                    cwe_id="CWE-798",
                    owasp_category="A07:2021 Identification and Authentication Failures",
                    location=f"{path}:{item.get('StartLine')}",
                    line_start=item.get("StartLine"),
                    line_end=item.get("EndLine"),
                    evidence=evidence,
                    remediation="Revoke and rotate the exposed credential, purge it from history, and load it from a secret manager.",
                    metadata={"rule": rule, "source": "gitleaks", "entropy": item.get("Entropy")},
                )
            )
        return ScanResult(
            findings=findings,
            stats={"findings": len(findings), "scanned_bytes": None},
            notes=["Secrets are reported in redacted form; absence of leaks is not proof of a clean history."],
        )

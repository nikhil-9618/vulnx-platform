"""Semgrep SAST integration (subprocess, JSON output)."""
from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.core.constants import Severity

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, ScanTimeout, require_binary, run_subprocess, safe_artifact_path

SEMGREP_CONFIGS = ["p/security-audit", "p/secrets", "p/owasp-top-ten"]
SEVERITY_MAP = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


class SemgrepScanner(Scanner):
    engine = "semgrep"
    display_name = "Semgrep SAST"
    supported_types = {"repository"}

    def health(self) -> dict:
        try:
            path = require_binary(settings.semgrep_bin, "See https://semgrep.dev/docs/getting-started/")
            return {"engine": self.engine, "available": True, "detail": path}
        except ScannerUnavailable as exc:
            return {"engine": self.engine, "available": False, "detail": exc.message}

    def run(self, ctx: ScanContext) -> ScanResult:
        binary = require_binary(settings.semgrep_bin, "pip install semgrep==1.95.0 in the worker image")
        source = safe_artifact_path(ctx.metadata, Path(settings.storage_dir))
        if source.is_file():
            raise ScannerUnavailable("Semgrep requires a source tree upload, not a single file.", code="invalid_artifact")
        args = [binary, "scan", "--json", "--quiet", "--metrics=off", "--timeout", "60"]
        for config in (ctx.metadata.get("semgrep_configs") or SEMGREP_CONFIGS):
            args += ["--config", config]
        args.append(str(source))
        result = run_subprocess(args, cwd=source, timeout=min(600, ctx.settings.get("timeout", 480)))
        if result.returncode not in (0, 1):  # semgrep returns 1 when findings exist
            detail = (result.stderr or result.stdout or "")[-1200:]
            raise ScannerUnavailable(
                f"Semgrep failed (exit {result.returncode}). {detail}",
                code="scanner_failed",
                hint="Confirm the rule packs are reachable from the worker and the source tree is readable.",
            )
        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise ScannerUnavailable("Semgrep returned unparseable output", code="scanner_output_invalid") from exc
        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            extra = item.get("extra") or {}
            metadata = extra.get("metadata") or {}
            cwe_values = metadata.get("cwe") or []
            if isinstance(cwe_values, str):
                cwe_values = [cwe_values]
            cwe = None
            for value in cwe_values:
                text = str(value)
                if "CWE-" in text:
                    cwe = text[text.find("CWE-"):].split(":")[0][:20]
                    break
            path = item.get("path", "")
            try:
                relative = str(Path(path).resolve().relative_to(source))
            except ValueError:
                relative = path
            finding = RawFinding(
                title=str(extra.get("message") or item.get("check_id") or "Semgrep finding").split("\n")[0][:300],
                description=(extra.get("message") or "Semgrep rule matched this code.")[:4000],
                category=str(metadata.get("category") or "Static Analysis"),
                severity=SEVERITY_MAP.get(str(extra.get("severity", "WARNING")).upper(), Severity.MEDIUM),
                confidence=float(metadata.get("confidence", 0.75)) if isinstance(metadata.get("confidence"), (int, float)) else 0.75,
                cwe_id=cwe,
                owasp_category=str((metadata.get("owasp") or [""])[0])[:80] or None,
                location=f"{relative}:{item.get('start', {}).get('line', '')}",
                line_start=item.get("start", {}).get("line"),
                line_end=item.get("end", {}).get("line"),
                evidence=str(extra.get("lines") or "")[:4000],
                remediation=str(metadata.get("fix") or metadata.get("references", [""])[0] if metadata.get("fix") or metadata.get("references") else "") or None,
                metadata={"check_id": item.get("check_id"), "source": "semgrep", "rule_metadata": {k: v for k, v in metadata.items() if k in {"references", "technology", "subcategory"}}},
            )
            findings.append(finding)
        langs = list(((payload.get("paths") or {}).get("scanned") or [])[:100])
        return ScanResult(
            findings=findings,
            stats={"rules": len(SEMGREP_CONFIGS), "scanned_paths": len(langs), "findings": len(findings), "version": payload.get("version")},
            notes=["Semgrep findings reflect the configured rule packs; absence of findings is not proof of safety."],
        )

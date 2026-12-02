"""Scanner adapter contract.

Every adapter performs real work: an HTTP assessment against the authorized
target, or a subprocess/REST call to an external engine. Adapters never fabricate
findings. When an engine is not installed/configured they raise
ScannerUnavailable and the assessment records an actionable integration error.
"""
from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from app.core.constants import AssetType, Severity
from app.services.net_guard import ScopeRules


class ScannerUnavailable(Exception):
    def __init__(self, message: str, *, code: str = "integration_unavailable", hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.hint = hint


class ScanCancelled(Exception):
    pass


class ScanTimeout(Exception):
    pass


@dataclass
class RawFinding:
    title: str
    description: str
    category: str
    severity: Severity
    confidence: float = 0.8
    cwe_id: str | None = None
    owasp_category: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    location: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    parameter: str | None = None
    evidence: str | None = None
    remediation: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class Component:
    name: str
    version: str | None = None
    ecosystem: str | None = None
    purl: str | None = None
    license: str | None = None
    is_direct: bool = True


@dataclass
class ScanContext:
    organization_id: str
    assessment_id: str
    asset_id: str
    asset_type: str
    identifier: str
    profile: str
    scope: ScopeRules
    workdir: Path
    deadline: datetime
    cancelled: Callable[[], bool]
    settings: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)

    def check_alive(self) -> None:
        from datetime import timezone

        if self.cancelled():
            raise ScanCancelled()
        now = datetime.now(timezone.utc)
        deadline = self.deadline if self.deadline.tzinfo else self.deadline.replace(tzinfo=timezone.utc)
        if now >= deadline:
            raise ScanTimeout("Assessment exceeded its time budget")


@dataclass
class ScanResult:
    findings: list[RawFinding] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)


class Scanner(ABC):
    engine: str
    supported_types: set[str]
    display_name: str

    def supports(self, asset_type: str) -> bool:
        return asset_type in self.supported_types

    @abstractmethod
    def run(self, ctx: ScanContext) -> ScanResult:  # pragma: no cover - interface
        raise NotImplementedError

    def health(self) -> dict:
        return {"engine": self.engine, "available": True, "detail": "ready"}


def require_binary(binary: str, install_hint: str) -> str:
    path = shutil.which(binary)
    if not path:
        raise ScannerUnavailable(
            f"{binary} is not installed on this scanner worker.",
            hint=f"Install {binary} and pin it in the worker image. {install_hint}",
        )
    return path


def run_subprocess(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 300,
    cancel: Callable[[], bool] | None = None,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(cwd or Path.home()), "TZ": "UTC", "LC_ALL": "C.UTF-8"},
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanTimeout(f"{args[0]} exceeded {timeout}s") from exc


def safe_artifact_path(metadata: dict, storage_root: Path) -> Path:
    """Resolve an upload path supplied by the platform, never by the browser."""
    raw = metadata.get("local_path")
    if not raw:
        raise ScannerUnavailable(
            "No uploaded source/binary artifact is associated with this asset.",
            hint="Upload the artifact from the asset page before running this engine.",
        )
    path = Path(raw).resolve()
    root = storage_root.resolve()
    if not str(path).startswith(str(root)):
        raise ScannerUnavailable("Artifact path is outside the managed storage root.", code="invalid_artifact_path")
    if not path.exists():
        raise ScannerUnavailable("The uploaded artifact could not be found.", code="artifact_missing")
    return path

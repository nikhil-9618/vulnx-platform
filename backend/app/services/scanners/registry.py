"""Scanner registry and health reporting."""
from __future__ import annotations

from app.services.scanners.base import Scanner, ScannerUnavailable
from app.services.scanners.gitleaks import GitleaksScanner
from app.services.scanners.http_passive import HttpPassiveScanner
from app.services.scanners.mobsf import MobsfScanner
from app.services.scanners.nmap import NmapScanner
from app.services.scanners.openapi import OpenApiScanner
from app.services.scanners.osv import OsvScanner
from app.services.scanners.semgrep import SemgrepScanner
from app.services.scanners.testssl import TestSslScanner
from app.services.scanners.trivy import TrivyScanner
from app.services.scanners.zap import ZapScanner

_SCANNERS: dict[str, Scanner] = {
    scanner.engine: scanner
    for scanner in (
        HttpPassiveScanner(),
        OpenApiScanner(),
        ZapScanner(),
        SemgrepScanner(),
        OsvScanner(),
        TrivyScanner(),
        MobsfScanner(),
        GitleaksScanner(),
        NmapScanner(),
        TestSslScanner(),
    )
}


def get_scanner(engine: str) -> Scanner:
    scanner = _SCANNERS.get(engine)
    if scanner is None:
        raise ScannerUnavailable(f"Unknown scan engine: {engine}", code="unknown_engine")
    return scanner


def supports(engine: str, asset_type: str) -> bool:
    scanner = _SCANNERS.get(engine)
    return bool(scanner and scanner.supports(asset_type))


def engine_catalog() -> list[dict]:
    return [
        {
            "engine": scanner.engine,
            "name": scanner.display_name,
            "asset_types": sorted(scanner.supported_types),
        }
        for scanner in _SCANNERS.values()
    ]


def scanner_health() -> list[dict]:
    results = []
    for scanner in _SCANNERS.values():
        try:
            results.append(scanner.health())
        except Exception as exc:  # noqa: BLE001 - health must never crash the admin view
            results.append({"engine": scanner.engine, "available": False, "detail": f"{type(exc).__name__}: {exc}"[:200]})
    return results

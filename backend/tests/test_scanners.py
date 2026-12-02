"""Scanner adapter parsing and availability behaviour."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.net_guard import ScopeRules
from app.services.scanners.base import ScanContext, ScannerUnavailable
from app.services.scanners.openapi import OpenApiScanner
from app.services.scanners.osv import OsvScanner, fixed_versions, severity_from_osv
from app.services.scanners.registry import get_scanner, scanner_health
from app.services.scanners.zap import ZapScanner

OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Orders API", "version": "1.0"},
    "servers": [{"url": "http://api.example.test/v1"}],
    "components": {
        "securitySchemes": {
            "apiKeyQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
        }
    },
    "paths": {
        "/orders": {
            "get": {"security": [{"apiKeyQuery": []}], "parameters": [{"name": "limit", "in": "query", "schema": {}}]},
            "delete": {"responses": {"204": {"description": "deleted"}}},
        },
        "/legacy": {"get": {"deprecated": True, "security": [{"apiKeyQuery": []}]}},
    },
}


def _context(**overrides) -> ScanContext:
    data = dict(
        organization_id="org",
        assessment_id="assessment",
        asset_id="asset",
        asset_type="api",
        identifier="https://api.example.test/v1",
        profile="api_security",
        scope=ScopeRules(path_prefixes=["/"], ports=[443], methods=["GET", "HEAD", "OPTIONS"]),
        workdir=Path("/tmp"),
        deadline=datetime.now(timezone.utc) + timedelta(minutes=5),
        cancelled=lambda: False,
        settings={},
        metadata={},
    )
    data.update(overrides)
    return ScanContext(**data)


def test_openapi_inventory_and_authorization_findings():
    ctx = _context(metadata={"openapi_spec": OPENAPI_SPEC})
    result = OpenApiScanner().run(ctx)
    assert result.stats["endpoint_count"] == 3
    assert result.stats["unsecured_endpoints"] == 1
    assert result.stats["deprecated_endpoints"] == 1
    titles = " ".join(f.title for f in result.findings)
    assert "Unauthenticated DELETE /orders" in titles
    assert "query string" in titles
    assert any("plain HTTP" in f.title for f in result.findings)
    unsecured = [f for f in result.findings if "Unauthenticated DELETE" in f.title][0]
    assert unsecured.severity.value == "high"
    assert unsecured.cwe_id == "CWE-306"


def test_zap_reports_unconfigured_integration(monkeypatch):
    monkeypatch.setattr(settings, "zap_api_url", "")
    health = ZapScanner().health()
    assert health["available"] is False
    with pytest.raises(ScannerUnavailable) as exc:
        ZapScanner().run(_context())
    assert exc.value.code == "integration_unavailable"


def test_unavailable_scanners_are_reported_not_faked(monkeypatch):
    monkeypatch.setattr(settings, "semgrep_bin", "definitely-not-installed-semgrep")
    health = {item["engine"]: item for item in scanner_health()}
    assert health["semgrep"]["available"] is False
    with pytest.raises(ScannerUnavailable):
        get_scanner("semgrep").run(_context(asset_type="repository", identifier="https://github.com/x/y.git"))


def test_osv_severity_and_fixed_versions():
    vulnerability = {
        "database_specific": {"severity": "HIGH"},
        "affected": [{"ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.4.2"}]}]}],
    }
    assert severity_from_osv(vulnerability).value == "high"
    assert fixed_versions(vulnerability) == "1.4.2"


def test_osv_output_parsing(monkeypatch, tmp_path):
    source = tmp_path / "repo"
    source.mkdir()
    (source / "package-lock.json").write_text("{}")
    payload = {
        "results": [
            {
                "source": {"path": str(source / "package-lock.json")},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.17.4", "ecosystem": "npm"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-35jh-r3h4-6jhm",
                                "summary": "Command injection in lodash",
                                "details": "Template injection in lodash.template.",
                                "database_specific": {"severity": "HIGH"},
                                "affected": [{"ranges": [{"events": [{"fixed": "4.17.21"}]}]}],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    class Completed:
        returncode = 0
        stdout = json.dumps(payload)
        stderr = ""

    monkeypatch.setattr("app.services.scanners.osv.require_binary", lambda *_args, **_kwargs: "/usr/bin/osv-scanner")
    monkeypatch.setattr("app.services.scanners.osv.run_subprocess", lambda *_args, **_kwargs: Completed())
    monkeypatch.setattr("app.services.scanners.osv.safe_artifact_path", lambda *_args, **_kwargs: source)
    result = OsvScanner().run(_context(asset_type="repository", identifier="https://github.com/acme/api.git", metadata={"local_path": str(source)}))
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity.value == "high"
    assert "lodash" in finding.title
    assert result.components and result.components[0].name == "lodash"
    assert finding.metadata["fixed_versions"] == "4.17.21"


def test_openapi_without_spec_fails_clearly(monkeypatch):
    monkeypatch.setattr(settings, "allow_private_targets", False)
    ctx = _context(identifier="https://127.0.0.1:9/v1", metadata={})
    with pytest.raises(ScannerUnavailable):
        OpenApiScanner().run(ctx)

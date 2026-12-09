"""Integration dashboard, credential handling and authorization tests."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.services.integrations import http as http_module


@pytest.fixture
def mock_http(monkeypatch):
    state: dict = {"result": http_module.HttpResult(status_code=200, body={"ok": True}), "handler": None}
    calls: list[tuple] = []

    def fake(method, url, **kwargs):
        calls.append((method, url, kwargs))
        if state["handler"] is not None:
            return state["handler"](method, url, kwargs)
        return state["result"]

    monkeypatch.setattr(http_module, "request", fake)
    return SimpleNamespace(calls=calls, state=state)


def test_provider_catalog_is_complete(client, register):
    auth = register()
    response = client.get("/api/v1/integrations/providers", headers=auth["headers"])
    assert response.status_code == 200, response.text
    providers = response.json()["providers"]
    ids = {row["id"] for row in providers}
    assert len(providers) == 20
    assert {"gemini", "groq", "github", "osv", "nvd", "cisa_kev", "epss", "github_advisories", "circl",
            "resend", "supabase", "sentry", "cloudflare", "zap", "semgrep", "trivy", "mobsf", "nmap",
            "gitleaks", "testssl"} <= ids
    # Nothing is configured, and nothing claims to be connected.
    assert all(row["status"] in {"unconfigured", "unverified"} for row in providers)
    assert all(row["status"] != "connected" for row in providers)
    assert all(not row["configured"] for row in providers if row["missing_fields"] or row["id"] == "github")


def test_configure_requires_required_fields(client, register, mock_http):
    auth = register()
    response = client.post(
        "/api/v1/integrations/providers/gemini/configure",
        json={"values": {"model": "gemini-2.0-flash"}},
        headers=auth["headers"],
    )
    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "missing_credentials"


def test_configure_masks_secret_and_never_returns_it(client, register, mock_http):
    auth = register()
    mock_http.state["result"] = http_module.HttpResult(status_code=200, body={"models": [{"name": "gemini-2.0-flash"}]})
    response = client.post(
        "/api/v1/integrations/providers/gemini/configure",
        json={"values": {"api_key": "AIzaSECRET-value-1234"}, "enabled": True},
        headers=auth["headers"],
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "connected", body
    assert body["configured"] is True
    assert "AIzaSECRET-value-1234" not in response.text
    assert body["values"]["api_key"].endswith("1234")
    assert body["values"]["api_key"].count("*") >= 8

    listing = client.get("/api/v1/integrations/providers", headers=auth["headers"])
    assert "AIzaSECRET-value-1234" not in listing.text

    # Stored value is encrypted, not plaintext.
    from app.core.db import SessionLocal
    from app.models import Integration
    from sqlalchemy import select

    with SessionLocal() as db:
        row = db.execute(select(Integration).where(Integration.kind == "gemini")).scalars().first()
        assert row is not None
        assert "AIzaSECRET" not in row.config_enc


def test_failed_check_reports_error_not_connected(client, register, mock_http):
    auth = register()
    mock_http.state["result"] = http_module.HttpResult(status_code=401, body={"error": "bad key"})
    response = client.post(
        "/api/v1/integrations/providers/groq/configure",
        json={"values": {"api_key": "gsk_test_key"}},
        headers=auth["headers"],
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert "401" in (body["last_error"] or "")


def test_test_endpoint_and_toggle_and_delete(client, register, mock_http):
    auth = register()
    mock_http.state["result"] = http_module.HttpResult(status_code=200, body={"data": []})
    configured = client.post(
        "/api/v1/integrations/providers/groq/configure",
        json={"values": {"api_key": "gsk_abcdefghijkl"}},
        headers=auth["headers"],
    )
    assert configured.status_code == 200, configured.text

    tested = client.post("/api/v1/integrations/providers/groq/test", headers=auth["headers"])
    assert tested.status_code == 200, tested.text
    assert tested.json()["ok"] is True
    assert tested.json()["status"]["status"] == "connected"

    toggled = client.patch(
        "/api/v1/integrations/providers/groq/toggle", json={"enabled": False}, headers=auth["headers"]
    )
    assert toggled.status_code == 200
    status = client.get("/api/v1/integrations/providers/groq", headers=auth["headers"]).json()
    assert status["status"] == "disabled"

    removed = client.delete("/api/v1/integrations/providers/groq", headers=auth["headers"])
    assert removed.status_code == 204
    status = client.get("/api/v1/integrations/providers/groq", headers=auth["headers"]).json()
    assert status["configured"] is False
    assert status["status"] == "unconfigured"


def test_unknown_provider_is_404(client, register):
    auth = register()
    response = client.get("/api/v1/integrations/providers/does-not-exist", headers=auth["headers"])
    assert response.status_code == 404
    bad = client.post("/api/v1/integrations/providers/nope/configure", json={"values": {}}, headers=auth["headers"])
    assert bad.status_code == 404


def test_developer_cannot_manage_integrations(client, register, second_member):
    owner = register()
    developer = second_member(owner, "developer")
    response = client.post(
        "/api/v1/integrations/providers/gemini/configure",
        json={"values": {"api_key": "AIza-key"}},
        headers=developer["headers"],
    )
    assert response.status_code == 403


def test_credentials_are_organization_scoped(client, register, mock_http):
    first = register()
    second = register()
    mock_http.state["result"] = http_module.HttpResult(status_code=200, body={"models": []})
    client.post(
        "/api/v1/integrations/providers/gemini/configure",
        json={"values": {"api_key": "AIza-org-one-key"}},
        headers=first["headers"],
    )
    other = client.get("/api/v1/integrations/providers/gemini", headers=second["headers"])
    assert other.status_code == 200, other.text
    assert other.json()["configured"] is False
    assert other.json()["status"] == "unconfigured"
    assert "AIza-org-one-key" not in other.text

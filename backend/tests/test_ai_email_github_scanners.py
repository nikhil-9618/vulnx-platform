"""AI provider abstraction, email, GitHub OAuth, scanners and monitoring tests."""
from __future__ import annotations

import json

import httpx
import pytest

from app.core.config import settings
from app.services.ai import provider as ai
from app.services.integrations import http as http_module


class FakeResponse:
    def __init__(self, status_code: int, payload: dict | list | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    @property
    def text(self) -> str:
        return json.dumps(self._payload)

    def json(self):  # noqa: ANN201
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("provider error", request=None, response=None)  # type: ignore[arg-type]


@pytest.fixture
def ai_calls(monkeypatch):
    queue: list[FakeResponse] = []
    calls: list[dict] = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None):  # noqa: A002
            calls.append({"url": url, "json": json, "headers": headers})
            if not queue:
                return FakeResponse(200, {"choices": [{"message": {"content": '{"ok": true}'}}]})
            return queue.pop(0)

    monkeypatch.setattr(ai.httpx, "Client", FakeClient)
    return SimpleNamespace(queue=queue, calls=calls)


from types import SimpleNamespace  # noqa: E402


def gemini_config(**overrides) -> ai.AiConfig:
    base = dict(provider="gemini", base_url="https://generativelanguage.example/v1beta", model="gemini-2.0-flash",
                api_key="k-test", source="org", label="Google Gemini")
    base.update(overrides)
    return ai.AiConfig(**base)


def groq_config(allow_fallback: bool = True) -> ai.AiConfig:
    return ai.AiConfig(provider="groq", base_url="https://groq.example/openai/v1", model="llama",
                       api_key="g-test", source="org", allow_fallback=allow_fallback)


def test_gemini_response_is_parsed(ai_calls):
    ai_calls.queue.append(FakeResponse(200, {"candidates": [{"content": {"parts": [{"text": '```json\n{"answer": "explained"}\n```'}]}}]}))
    parsed, latency, error, used, model = ai.complete_json_ex(gemini_config(), "sys", "user")
    assert error is None
    assert parsed == {"answer": "explained"}
    assert used == "gemini"
    assert model == "gemini-2.0-flash"
    assert latency >= 0
    payload = ai_calls.calls[0]["json"]
    assert "Untrusted data policy" in payload["systemInstruction"]["parts"][0]["text"]
    assert ai_calls.calls[0]["headers"]["x-goog-api-key"] == "k-test"


def test_rate_limit_falls_back_to_second_provider(ai_calls):
    primary = groq_config()
    primary.fallbacks = [gemini_config()]
    ai_calls.queue.append(FakeResponse(429, {"error": "rate limit"}))
    ai_calls.queue.append(FakeResponse(200, {"candidates": [{"content": {"parts": [{"text": '{"answer": "ok"}'}]}}]}))
    parsed, _latency, error, used, _model = ai.complete_json_ex(primary, "sys", "user")
    assert parsed == {"answer": "ok"}
    assert used == "gemini"
    assert error is None


def test_no_fallback_when_disabled(ai_calls):
    config = groq_config(allow_fallback=False)
    config.fallbacks = [gemini_config()]
    ai_calls.queue.append(FakeResponse(429, {"error": "rate limit"}))
    parsed, _latency, error, used, _model = ai.complete_json_ex(config, "sys", "user")
    assert parsed is None
    assert error == "rate_limited"
    assert used == "deterministic"
    assert len(ai_calls.calls) == 1


def test_invalid_json_response_is_rejected(ai_calls):
    ai_calls.queue.append(FakeResponse(200, {"choices": [{"message": {"content": "not json at all"}}]}))
    parsed, _latency, error, used, _model = ai.complete_json_ex(groq_config(), "sys", "user")
    assert parsed is None
    assert used == "deterministic"
    assert error is not None


def test_disabled_provider_returns_no_call(ai_calls):
    config = ai.AiConfig(provider="disabled", base_url="", model="", api_key="", source="environment")
    parsed, _latency, error, used, _model = ai.complete_json_ex(config, "sys", "user")
    assert parsed is None and error == "provider_disabled" and used == "deterministic"
    assert ai_calls.calls == []


# --------------------------------------------------------------------------- email
@pytest.fixture
def resend_mock(monkeypatch):
    calls: list[dict] = []
    state = {"status": 200, "body": {"id": "email_1"}}

    def fake(method, url, **kwargs):
        calls.append({"method": method, "url": url, **kwargs})
        return http_module.HttpResult(status_code=state["status"], body=state["body"])

    monkeypatch.setattr(settings, "resend_api_key", "re_test_key")
    monkeypatch.setattr(http_module, "request", fake)
    return SimpleNamespace(calls=calls, state=state)


def test_resend_delivery_success(resend_mock, monkeypatch):
    from app.services import email as email_service

    monkeypatch.setattr(email_service, "OUTBOX", settings.storage_path / "outbox-test.jsonl")
    assert email_service.send_email("security@example.com", "Subject", "Body") is True
    assert resend_mock.calls[0]["url"].endswith("/emails")
    assert resend_mock.calls[0]["headers"]["Authorization"].startswith("Bearer re_test")


def test_invalid_recipient_is_rejected_without_network(resend_mock):
    from app.services import email as email_service

    assert email_service.send_email("not-an-email", "Subject", "Body") is False
    assert email_service.send_email("user@example.com\nBcc: evil@example.com", "S", "B") is False
    assert resend_mock.calls == []


def test_email_dedupe_prevents_duplicate_delivery(resend_mock):
    from app.core.db import SessionLocal
    from app.services import email as email_service

    with SessionLocal() as db:
        first = email_service.send_email("dedupe@example.com", "Scan done", "Body", db=db, dedupe_key="scan-123")
        db.commit()
        second = email_service.send_email("dedupe@example.com", "Scan done", "Body", db=db, dedupe_key="scan-123")
        db.commit()
    assert first is True
    assert second is False
    assert len(resend_mock.calls) == 1


def test_email_delivery_log_records_status(resend_mock):
    from app.core.db import SessionLocal
    from app.models import EmailDelivery
    from app.services import email as email_service
    from sqlalchemy import select

    with SessionLocal() as db:
        email_service.send_email("log@example.com", "Hello", "Body", db=db, dedupe_key="log-1", template="scan_completed")
        db.commit()
        row = db.execute(select(EmailDelivery).where(EmailDelivery.dedupe_key == "log-1")).scalar_one()
        assert row.provider == "resend"
        assert row.status == "sent"
        assert row.template == "scan_completed"


# --------------------------------------------------------------------------- GitHub
def test_github_callback_rejects_forged_state(client):
    response = client.get("/api/v1/github/callback", params={"code": "abc", "state": "forged"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] in {"invalid_oauth_state", "oauth_state_mismatch"}


def test_github_callback_rejects_non_member_state(client, register):
    from app.services.github import oauth

    auth = register()
    state = oauth.create_state("not-a-real-org", "not-a-real-user")
    response = client.get("/api/v1/github/callback", params={"code": "abc", "state": state})
    assert response.status_code == 403


def test_github_connect_requires_configured_oauth(client, register, monkeypatch):
    auth = register()
    monkeypatch.setattr(settings, "github_client_id", "")
    response = client.get("/api/v1/github/connect", headers=auth["headers"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "integration_unavailable"


def test_repository_scan_requires_explicit_confirmation(client, register, monkeypatch):
    from app.core.db import SessionLocal
    from app.models import GitHubConnection, Repository
    from app.core.crypto import encrypt_str

    auth = register()
    with SessionLocal() as db:
        connection = GitHubConnection(
            organization_id=auth["org_id"], user_id=auth["user_id"], login="octocat",
            access_token_enc=encrypt_str("gho_test_token"), scopes="repo",
        )
        db.add(connection)
        db.flush()
        repo = Repository(
            organization_id=auth["org_id"], connection_id=connection.id, external_id="42",
            full_name="acme/api", private=True, default_branch="main",
        )
        db.add(repo)
        db.commit()
        repo_id = repo.id

    rejected = client.post(
        f"/api/v1/github/repositories/{repo_id}/scan",
        json={"confirm": False},
        headers=auth["headers"],
    )
    assert rejected.status_code == 409
    assert rejected.json()["error"]["code"] == "explicit_authorization_required"


def test_repository_scan_needs_connection(client, register):
    from app.core.db import SessionLocal
    from app.models import GitHubConnection, Repository
    from app.core.crypto import encrypt_str

    auth = register()
    with SessionLocal() as db:
        connection = GitHubConnection(
            organization_id=auth["org_id"], user_id=auth["user_id"], login="revoked",
            access_token_enc=encrypt_str("gho_x"), scopes="repo",
        )
        db.add(connection)
        db.flush()
        repo = Repository(organization_id=auth["org_id"], connection_id=connection.id, external_id="7",
                          full_name="acme/other", private=True, default_branch="main")
        db.add(repo)
        db.commit()
        repo_id = repo.id
        connection.revoked_at = __import__("app.core.db", fromlist=["utcnow"]).utcnow()
        db.commit()

    response = client.post(f"/api/v1/github/repositories/{repo_id}/scan", json={"confirm": True}, headers=auth["headers"])
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "github_not_connected"


def _tarball(files: dict[str, str]) -> bytes:
    """Build a GitHub-style repository archive with one top-level directory."""
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            payload = content.encode()
            info = tarfile.TarInfo(name=f"acme-api-abc123/{name}")
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def test_repository_scan_downloads_and_queues_assessment(client, register, monkeypatch):
    from app.core.crypto import encrypt_str
    from app.core.db import SessionLocal
    from app.models import Asset, Assessment, Authorization, GitHubConnection, Repository, ScanJob
    from app.services.github import repositories as repo_service
    from sqlalchemy import select

    auth = register()
    with SessionLocal() as db:
        connection = GitHubConnection(
            organization_id=auth["org_id"], user_id=auth["user_id"], login="octocat",
            access_token_enc=encrypt_str("gho_scan_token"), scopes="repo",
        )
        db.add(connection)
        db.flush()
        repo = Repository(
            organization_id=auth["org_id"], connection_id=connection.id, external_id="99",
            full_name="acme/api", private=True, default_branch="main",
            html_url="https://github.com/acme/api",
        )
        db.add(repo)
        db.commit()
        repo_id = repo.id

    downloads: list[dict] = []
    archive = _tarball({"README.md": "# acme api\n", "app.py": "print('hello')\n"})

    def fake_download(url, **kwargs):
        downloads.append({"url": url, **kwargs})
        return archive, None

    queued: list[str] = []
    monkeypatch.setattr(repo_service.http, "download", fake_download)
    monkeypatch.setattr(repo_service, "enqueue_assessment", lambda assessment_id: queued.append(assessment_id))

    response = client.post(
        f"/api/v1/github/repositories/{repo_id}/scan",
        json={"confirm": True, "attestation": "I own this repository."},
        headers=auth["headers"],
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["state"] == "queued"
    assert body["engines"] == repo_service.REPO_ENGINES
    assert queued == [body["assessment_id"]]

    assert len(downloads) == 1
    assert downloads[0]["url"].endswith("/repos/acme/api/tarball/main")
    assert downloads[0]["headers"]["Authorization"] == "Bearer gho_scan_token"

    with SessionLocal() as db:
        repository = db.get(Repository, repo_id)
        assert repository.asset_id
        assert repository.last_scanned_at is not None
        asset = db.get(Asset, repository.asset_id)
        assert asset.type == "repository"
        assert asset.verification_method == "github_oauth"
        assert asset.metadata_json["source"] == "github"
        assert asset.metadata_json["extracted_files"] == 2
        source = asset.metadata_json["local_path"]
        from pathlib import Path

        assert (Path(source) / "acme-api-abc123" / "app.py").read_text() == "print('hello')\n"

        assessment = db.get(Assessment, body["assessment_id"])
        assert assessment.asset_id == asset.id
        assert assessment.profile == "sast"
        jobs = db.execute(select(ScanJob).where(ScanJob.assessment_id == assessment.id)).scalars().all()
        assert sorted(job.engine for job in jobs) == sorted(repo_service.REPO_ENGINES)
        authorization = db.get(Authorization, assessment.authorization_id)
        assert authorization.status == "approved"
        assert authorization.attestation == "I own this repository."


def test_repository_scan_reports_download_failure(client, register, monkeypatch):
    from app.core.crypto import encrypt_str
    from app.core.db import SessionLocal
    from app.models import GitHubConnection, Repository
    from app.services.github import repositories as repo_service

    auth = register()
    with SessionLocal() as db:
        connection = GitHubConnection(
            organization_id=auth["org_id"], user_id=auth["user_id"], login="octocat",
            access_token_enc=encrypt_str("gho_scan_token"), scopes="repo",
        )
        db.add(connection)
        db.flush()
        repo = Repository(organization_id=auth["org_id"], connection_id=connection.id, external_id="100",
                          full_name="acme/broken", private=True, default_branch="main")
        db.add(repo)
        db.commit()
        repo_id = repo.id

    monkeypatch.setattr(repo_service.http, "download", lambda url, **kwargs: (None, "HTTP 404"))
    response = client.post(
        f"/api/v1/github/repositories/{repo_id}/scan",
        json={"confirm": True},
        headers=auth["headers"],
    )
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "github_download_failed"


# --------------------------------------------------------------------------- scanners
def test_nmap_blocks_private_targets(monkeypatch):
    from app.core.constants import AssessmentProfile
    from app.services.net_guard import ScopeRules
    from app.services.scanners import nmap as nmap_module
    from app.services.scanners.base import ScanContext, ScannerUnavailable
    from datetime import datetime, timedelta, timezone
    from pathlib import Path

    monkeypatch.setattr(nmap_module, "require_binary", lambda binary, hint: "/usr/bin/nmap")
    monkeypatch.setattr(nmap_module.settings, "allow_private_targets", False)
    context = ScanContext(
        organization_id="org", assessment_id="assessment", asset_id="asset", asset_type="domain",
        identifier="127.0.0.1", profile=AssessmentProfile.BASELINE.value,
        scope=ScopeRules(path_prefixes=["/"], ports=[80, 443], methods=["GET"], engines=["nmap"]),
        workdir=Path("/tmp"), deadline=datetime.now(timezone.utc) + timedelta(minutes=5),
        cancelled=lambda: False, settings={}, metadata={},
    )
    with pytest.raises(ScannerUnavailable) as excinfo:
        nmap_module.NmapScanner().run(context)
    assert excinfo.value.code == "private_target_blocked"


def test_gitleaks_reports_missing_binary(monkeypatch):
    from app.services.scanners import base as base_module
    from app.services.scanners.gitleaks import GitleaksScanner

    monkeypatch.setattr(base_module.shutil, "which", lambda _name: None)
    health = GitleaksScanner().health()
    assert health["available"] is False
    assert "not installed" in health["detail"]


def test_scanner_health_endpoint(client, register):
    auth = register()
    response = client.get("/api/v1/scanners/health", headers=auth["headers"])
    assert response.status_code == 200, response.text
    body = response.json()
    engines = {row["engine"] for row in body["scanners"]}
    assert {"http_passive", "semgrep", "osv", "trivy", "mobsf", "zap", "gitleaks", "nmap", "testssl"} <= engines
    assert body["total"] == len(body["scanners"])


# --------------------------------------------------------------------------- monitoring
def test_sentry_scrubbing_removes_secrets():
    from app.services import monitoring

    event = {
        "request": {"headers": {"Authorization": "Bearer abc123", "Content-Type": "application/json"}, "data": {"password": "x"}},
        "extra": {"api_key": "re_secret", "note": "token=abcdef123456", "nested": [{"access_token": "t"}]},
        "message": "call failed with gsk_abcdefghijklmnop",
    }
    cleaned = monitoring.scrub_event(event)
    assert "data" not in cleaned["request"]
    assert cleaned["request"]["headers"]["Authorization"] == "[redacted]"
    assert cleaned["extra"]["api_key"] == "[redacted]"
    assert cleaned["extra"]["nested"][0]["access_token"] == "[redacted]"
    assert "gsk_" not in cleaned["message"]


def test_notification_test_endpoint_uses_templates(client, register, resend_mock):
    auth = register()
    response = client.post("/api/v1/notifications/test", json={"template": "notification"}, headers=auth["headers"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["template"] == "notification"
    assert body["recipient"] == auth["email"]
    assert body["deliveries"]
    assert resend_mock.calls, "a real send must be attempted"


def test_notification_test_requires_manage_permission(client, register, second_member):
    owner = register()
    developer = second_member(owner, "developer")
    response = client.post("/api/v1/notifications/test", json={}, headers=developer["headers"])
    assert response.status_code == 403

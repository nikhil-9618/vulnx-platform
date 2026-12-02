"""Test configuration. Environment must be set before importing the application."""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TEST_ROOT = Path(tempfile.mkdtemp(prefix="vulnx-tests-"))
os.environ.update(
    {
        "VULNX_ENVIRONMENT": "test",
        "VULNX_DATABASE_URL": f"sqlite:///{TEST_ROOT}/test.db",
        "VULNX_STORAGE_DIR": str(TEST_ROOT / "storage"),
        "VULNX_SECRET_KEY": "test-secret-key-for-vulnx-integration-tests",
        "VULNX_ALLOW_PRIVATE_TARGETS": "true",
        "VULNX_QUEUE_MODE": "inline",
        "VULNX_AI_PROVIDER": "disabled",
        "VULNX_CORS_ORIGINS": "http://localhost:3000",
        "VULNX_COOKIE_SECURE": "false",
    }
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.db import Base, engine  # noqa: E402
from app.core.ratelimit import memory_limiter  # noqa: E402
from app.main import app  # noqa: E402
from app.services.email import read_outbox  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _schema():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    shutil.rmtree(TEST_ROOT, ignore_errors=True)


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    memory_limiter.reset()
    yield


@pytest.fixture
def register(client):
    counter = {"n": 0}

    def _register(email: str | None = None, password: str = "Sup3rSecret!Passw0rd", org: str | None = None):
        counter["n"] += 1
        email = email or f"user{counter['n']}-{os.urandom(3).hex()}@example.com"
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "full_name": f"Tester {counter['n']}", "organization_name": org or f"Org {counter['n']}"},
        )
        assert response.status_code == 201, response.text
        body = response.json()
        return {
            "email": email,
            "password": password,
            "token": body["access_token"],
            "refresh": body["refresh_token"],
            "user_id": body["user"]["id"],
            "org_id": body["memberships"][0]["organization_id"],
            "headers": {
                "Authorization": f"Bearer {body['access_token']}",
                "X-Organization-Id": body["memberships"][0]["organization_id"],
            },
        }

    return _register


def auth_headers(token: str, org_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}


@pytest.fixture
def second_member(client, register):
    def _add(owner: dict, role: str = "security_admin") -> dict:
        email = f"member-{os.urandom(3).hex()}@example.com"
        invite = client.post(
            "/api/v1/organizations/current/invitations",
            json={"email": email, "role": role},
            headers=owner["headers"],
        )
        assert invite.status_code == 201, invite.text
        token = invite.json()["accept_url"].split("token=")[1]
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "An0ther!StrongPass", "full_name": "Second Member"},
        )
        assert response.status_code == 201, response.text
        body = response.json()
        accept = client.post(
            "/api/v1/invitations/accept",
            json={"token": token},
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )
        assert accept.status_code == 200, accept.text
        return {
            "email": email,
            "password": "An0ther!StrongPass",
            "token": body["access_token"],
            "user_id": body["user"]["id"],
            "org_id": owner["org_id"],
            "headers": auth_headers(body["access_token"], owner["org_id"]),
            "role": role,
        }

    return _add


@pytest.fixture(scope="session")
def test_site():
    state = {"verification_body": "", "requests": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            state["requests"] += 1
            if self.path.startswith("/.well-known/vulnx-verification.txt"):
                body = state["verification_body"].encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"<html><head><title>Test</title></head><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Powered-By", "TestServer/1.4")
            self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):  # silence test server logs
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield {"url": f"http://127.0.0.1:{port}", "port": port, "state": state}
    server.shutdown()
    thread.join(timeout=3)


@pytest.fixture
def verified_asset(client, register, second_member, test_site):
    """Registers an asset with a second member, verifies ownership and approves a passive scope."""

    def _make(profile: str = "passive", engines: list[str] | None = None):
        owner = register()
        approver = second_member(owner, "security_admin")
        asset_resp = client.post(
            "/api/v1/assets",
            json={
                "name": "VulnX test site",
                "type": "website",
                "identifier": test_site["url"],
                "environment": "staging",
                "criticality": "high",
                "data_classification": "internal",
            },
            headers=owner["headers"],
        )
        assert asset_resp.status_code == 201, asset_resp.text
        asset = asset_resp.json()

        start = client.post(f"/api/v1/assets/{asset['id']}/verify/start", headers=owner["headers"])
        assert start.status_code == 200, start.text
        instructions = start.json()["instructions"]
        token = instructions.split("vulnx-verify=")[1].split()[0].strip()
        test_site["state"]["verification_body"] = f"vulnx-verify={token}"
        confirm = client.post(
            f"/api/v1/assets/{asset['id']}/verify/confirm",
            json={"method": "http_file"},
            headers=owner["headers"],
        )
        assert confirm.status_code == 200, confirm.text
        assert confirm.json()["status"] == "verified", confirm.text

        authorization = client.post(
            "/api/v1/authorizations",
            json={
                "asset_id": asset["id"],
                "profile": profile,
                "attestation": "I confirm I am authorised to test this asset owned by my organisation.",
                "expires_in_days": 7,
                "scopes": [
                    {"kind": "path_prefix", "value": "/"},
                    {"kind": "port", "value": str(test_site["port"])},
                    {"kind": "engine", "value": (engines or ["http_passive"])[0]},
                    {"kind": "method", "value": "GET"},
                    {"kind": "method", "value": "HEAD"},
                    {"kind": "method", "value": "OPTIONS"},
                ],
            },
            headers=owner["headers"],
        )
        assert authorization.status_code == 201, authorization.text
        authz = authorization.json()
        decision = client.post(
            f"/api/v1/authorizations/{authz['id']}/decision",
            json={"approve": True, "note": "Approved for staging test"},
            headers=approver["headers"],
        )
        assert decision.status_code == 200, decision.text
        return {"owner": owner, "approver": approver, "asset": asset, **{"authorization": decision.json()}}

    return _make


def last_email_token() -> str | None:
    import re

    messages = read_outbox(limit=5)
    for message in reversed(messages):
        match = re.search(r"token=([A-Za-z0-9_\-]+)", message.get("body", ""))
        if match:
            return match.group(1)
    return None


@pytest.fixture
def assessment_factory(client, verified_asset):
    import time

    def _run(engines: list[str] | None = None, profile: str = "passive", wait: bool = True):
        ctx = verified_asset(profile=profile, engines=engines or ["http_passive"])
        response = client.post(
            "/api/v1/assessments",
            json={
                "asset_id": ctx["asset"]["id"],
                "profile": profile,
                "engines": engines or ["http_passive"],
                "name": "Integration assessment",
            },
            headers=ctx["owner"]["headers"],
        )
        assert response.status_code == 201, response.text
        assessment = response.json()
        if wait:
            deadline = time.time() + 40
            while time.time() < deadline:
                current = client.get(f"/api/v1/assessments/{assessment['id']}", headers=ctx["owner"]["headers"])
                assert current.status_code == 200, current.text
                body = current.json()
                if body["state"] in {"completed", "failed", "cancelled"}:
                    return {**ctx, "assessment": body}
                time.sleep(0.25)
            raise AssertionError("Assessment did not finish in time")
        return {**ctx, "assessment": assessment}

    return _run

"""Authentication, MFA, session rotation, RBAC and tenant isolation."""
from __future__ import annotations

import pyotp

from tests.conftest import auth_headers, last_email_token


def test_registration_login_and_me(client, register):
    user = register()
    login = client.post("/api/v1/auth/login", json={"email": user["email"], "password": user["password"]})
    assert login.status_code == 200, login.text
    assert login.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers=user["headers"])
    assert me.status_code == 200
    assert me.json()["user"]["email"] == user["email"]
    assert "assets:write" in me.json()["permissions"]


def test_email_verification_and_password_reset(client, register):
    user = register()
    verification_token = client.post(
        "/api/v1/auth/login", json={"email": user["email"], "password": user["password"]}
    ).json().get("verification_token")
    if verification_token is None:
        # production-like behaviour: token is not returned; take it from the outbox
        verification_token = last_email_token()
    verified = client.post("/api/v1/auth/email/verify", json={"token": verification_token}, headers=user["headers"])
    assert verified.status_code == 200, verified.text
    assert verified.json()["is_email_verified"] is True

    forgot = client.post("/api/v1/auth/password/forgot", json={"email": user["email"]})
    assert forgot.status_code == 202
    reset_token = last_email_token()
    reset = client.post(
        "/api/v1/auth/password/reset",
        json={"token": reset_token, "new_password": "N3w!VeryStrongPass"},
    )
    assert reset.status_code == 200, reset.text
    assert client.post("/api/v1/auth/login", json={"email": user["email"], "password": "N3w!VeryStrongPass"}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"email": user["email"], "password": user["password"]}).status_code == 401


def test_refresh_rotation_detects_reuse(client, register):
    user = register()
    first = client.post("/api/v1/auth/refresh", json={"refresh_token": user["refresh"]})
    assert first.status_code == 200, first.text
    rotated = first.json()["refresh_token"]
    assert rotated != user["refresh"]

    reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": user["refresh"]})
    assert reuse.status_code == 401
    assert "reuse" in reuse.json()["error"]["message"].lower()

    family_revoked = client.post("/api/v1/auth/refresh", json={"refresh_token": rotated})
    assert family_revoked.status_code == 401


def test_logout_revokes_session(client, register):
    user = register()
    logout = client.post(
        "/api/v1/auth/logout", json={"refresh_token": user["refresh"], "all_sessions": True}, headers=user["headers"]
    )
    assert logout.status_code == 204
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": user["refresh"]}).status_code == 401


def test_mfa_enrollment_and_challenge(client, register):
    user = register()
    setup = client.post("/api/v1/auth/mfa/setup", headers=user["headers"])
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    assert len(setup.json()["recovery_codes"]) == 8
    enable = client.post("/api/v1/auth/mfa/enable", json={"code": pyotp.TOTP(secret).now()}, headers=user["headers"])
    assert enable.status_code == 204, enable.text

    challenge = client.post("/api/v1/auth/login", json={"email": user["email"], "password": user["password"]})
    assert challenge.status_code == 200
    assert challenge.json().get("mfa_required") is True
    assert challenge.json().get("access_token") is None
    wrong = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge.json()["challenge_token"], "code": "000000"},
    )
    assert wrong.status_code == 401
    valid = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge.json()["challenge_token"], "code": pyotp.TOTP(secret).now()},
    )
    assert valid.status_code == 200, valid.text


def test_account_lockout_after_failed_logins(client, register):
    user = register()
    for _ in range(5):
        assert client.post("/api/v1/auth/login", json={"email": user["email"], "password": "wrong-password"}).status_code == 401
    locked = client.post("/api/v1/auth/login", json={"email": user["email"], "password": user["password"]})
    assert locked.status_code == 423


def test_rbac_blocks_developer_writes(client, register, second_member):
    owner = register()
    developer = second_member(owner, "developer")

    denied_asset = client.post(
        "/api/v1/assets",
        json={"name": "x", "type": "website", "identifier": "https://example.com"},
        headers=developer["headers"],
    )
    assert denied_asset.status_code == 403
    assert client.get("/api/v1/audit", headers=developer["headers"]).status_code == 403
    assert client.get("/api/v1/findings", headers=developer["headers"]).status_code == 200
    assert client.get("/api/v1/analytics/dashboard", headers=developer["headers"]).status_code == 200

    auditor = second_member(owner, "auditor")
    assert client.post(
        "/api/v1/projects", json={"name": "Audit project", "key": "AUD1"}, headers=auditor["headers"]
    ).status_code == 403
    assert client.get("/api/v1/audit", headers=auditor["headers"]).status_code == 200


def test_tenant_isolation_for_assets(client, register):
    first = register()
    second = register()
    asset = client.post(
        "/api/v1/assets",
        json={"name": "Org one asset", "type": "domain", "identifier": "one.example.com"},
        headers=first["headers"],
    )
    assert asset.status_code == 201, asset.text
    asset_id = asset.json()["id"]

    assert client.get(f"/api/v1/assets/{asset_id}", headers=second["headers"]).status_code == 404
    # A user cannot select an organization they are not a member of.
    spoofed = auth_headers(second["token"], first["org_id"])
    assert client.get("/api/v1/assets", headers=spoofed).status_code == 404
    listing = client.get("/api/v1/assets", headers=second["headers"])
    assert listing.json()["total"] == 0


def test_cross_org_finding_access_denied(client, register):
    owner = register()
    other = register()
    asset = client.post(
        "/api/v1/assets",
        json={"name": "Site", "type": "domain", "identifier": "site.example.com"},
        headers=owner["headers"],
    ).json()
    # Findings can only be created by scanners; verify the org-scoped query rejects foreign ids.
    assert client.get(f"/api/v1/findings/{'0' * 8}-fake", headers=owner["headers"]).status_code == 404
    assert client.get("/api/v1/findings", headers=other["headers"]).json()["total"] == 0
    assert client.get(f"/api/v1/assets/{asset['id']}", headers=other["headers"]).status_code == 404


def test_security_headers_and_csrf_origin(client):
    response = client.get("/healthz")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in response.headers
    rejected = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "whatever-long-password"},
        headers={"Origin": "https://evil.example"},
    )
    assert rejected.status_code == 403
    assert rejected.json()["error"]["code"] == "origin_rejected"

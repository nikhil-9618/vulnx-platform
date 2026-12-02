#!/usr/bin/env python3
"""Create a real, end-to-end demo workspace through the public VulnX API.

Nothing here inserts rows directly or fabricates findings. The script:
  1. starts a small intentionally-misconfigured local website,
  2. registers two users (separation of duties for authorization approval),
  3. registers and HTTP-verifies the local asset,
  4. records a testing authorization, approved by the second user,
  5. runs the built-in passive HTTP scanner and generates a PDF report.

The backend must run with:
  VULNX_ALLOW_PRIVATE_TARGETS=true
  VULNX_SCANNER_ALLOWED_PORTS=80,443,8099
  VULNX_QUEUE_MODE=inline

Usage:
  ../.venv/bin/python scripts/seed_demo.py --api http://127.0.0.1:8000
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

STATE = {"token": ""}


class TargetHandler(BaseHTTPRequestHandler):
    server_version = "DemoTarget/1.0"
    sys_version = ""

    def _send(self, body: str, content_type: str = "text/html", extra: dict[str, str] | None = None) -> None:
        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        # Intentionally missing: HSTS, CSP, X-Content-Type-Options, frame protection,
        # Referrer-Policy, Permissions-Policy and a restrictive CORS policy.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Powered-By", "PHP/5.6.40")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.well-known/vulnx-verification.txt":
            self._send(f"vulnx-verify={STATE['token']}", "text/plain")
            return
        if self.path == "/api/session":
            self._send(json.dumps({"user": "demo", "role": "admin"}), "application/json")
            return
        self._send(
            """<!doctype html><html><head><title>Acme demo portal</title></head>
<body><h1>Acme customer portal</h1>
<form action="/login" method="get"><input name="email"><input name="password" type="password"></form>
<p>Demo target for VulnX passive checks.</p></body></html>"""
        )

    def log_message(self, *_args) -> None:  # silence request logging
        return


def api_call(client: httpx.Client, method: str, path: str, token: str | None = None, org: str | None = None, **kwargs):
    headers = kwargs.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if org:
        headers["X-Organization-Id"] = org
    response = client.request(method, path, headers=headers, **kwargs)
    if response.status_code >= 400:
        raise SystemExit(f"{method} {path} failed ({response.status_code}): {response.text[:1200]}")
    if response.status_code == 204 or not response.content:
        return {}
    return response.json()


def register(client: httpx.Client, label: str) -> dict:
    suffix = uuid.uuid4().hex[:8]
    email = f"demo-{label}-{suffix}@vulnx-demo.io"
    password = "Demo-Password-2026!"
    result = api_call(
        client,
        "POST",
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": f"Demo {label.title()}", "organization_name": f"Demo {label.title()} {suffix}"},
    )
    token = result["access_token"]
    if result.get("verification_token"):
        api_call(client, "POST", "/api/v1/auth/email/verify", token, json={"token": result["verification_token"]})
    memberships = result.get("memberships") or []
    org = memberships[0]["organization_id"] if memberships else None
    me = api_call(client, "GET", "/api/v1/auth/me", token, org)
    return {"email": email, "password": password, "token": token, "org": org, "user": me["user"]}


def login(client: httpx.Client, email: str, password: str) -> dict:
    result = api_call(client, "POST", "/api/v1/auth/login", json={"email": email, "password": password})
    token = result["access_token"]
    orgs = api_call(client, "GET", "/api/v1/organizations", token)
    return {"token": token, "orgs": orgs}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--keep-target", action="store_true", help="Leave the demo target running after seeding")
    args = parser.parse_args()

    target = ThreadingHTTPServer(("127.0.0.1", args.port), TargetHandler)
    thread = threading.Thread(target=target.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{args.port}"
    print(f"• demo target: {base_url}")

    client = httpx.Client(base_url=args.api, timeout=60)
    try:
        health = api_call(client, "GET", "/healthz")
        print(f"• API health: {health}")
    except Exception as exc:  # noqa: BLE001
        print(f"API is not reachable at {args.api}: {exc}", file=sys.stderr)
        return 1

    owner = register(client, "owner")
    approver = register(client, "approver")
    print(f"• owner: {owner['email']}")
    print(f"• approver: {approver['email']}")

    org_name = "Acme Demo Security"
    api_call(client, "PATCH", "/api/v1/organizations/current", owner["token"], owner["org"], json={"name": org_name})

    project = api_call(client, "POST", "/api/v1/projects", owner["token"], owner["org"], json={"name": "Customer Portal", "key": "PORTAL", "description": "Demo project created through the public API."})

    asset = api_call(
        client,
        "POST",
        "/api/v1/assets",
        owner["token"],
        owner["org"],
        json={
            "name": "Acme demo portal",
            "type": "website",
            "identifier": f"{base_url}/",
            "project_id": project["id"],
            "environment": "staging",
            "criticality": "high",
            "data_classification": "internal",
            "tags": ["demo", "externally-facing"],
        },
    )
    start = api_call(client, "POST", f"/api/v1/assets/{asset['id']}/verify/start", owner["token"], owner["org"])
    STATE["token"] = start["token"]
    verification = api_call(client, "POST", f"/api/v1/assets/{asset['id']}/verify/confirm", owner["token"], owner["org"], json={"method": "http_file"})
    if verification.get("status") != "verified":
        print(f"verification failed: {verification}", file=sys.stderr)
        return 1
    print("• asset ownership verified over HTTP well-known file")

    invitation = api_call(client, "POST", "/api/v1/organizations/current/invitations", owner["token"], owner["org"], json={"email": approver["email"], "role": "security_admin"})
    invite_token = None
    if invitation.get("accept_url"):
        from urllib.parse import parse_qs, urlsplit

        invite_token = (parse_qs(urlsplit(invitation["accept_url"]).query).get("token") or [None])[0]
    if not invite_token:
        print("invite token unavailable; the API must run in development so accept_url is returned", file=sys.stderr)
        return 1
    api_call(client, "POST", "/api/v1/invitations/accept", approver["token"], approver["org"], json={"token": invite_token})
    approver_orgs = api_call(client, "GET", "/api/v1/organizations", approver["token"])
    primary = next((row for row in approver_orgs if row["name"] == org_name), None)
    if primary is None:
        print("approver did not join the demo organization", file=sys.stderr)
        return 1
    approver_org = primary["id"]
    print("• second teammate joined as Security Admin")

    authorization = api_call(
        client,
        "POST",
        "/api/v1/authorizations",
        owner["token"],
        owner["org"],
        json={
            "asset_id": asset["id"],
            "profile": "passive",
            "attestation": "Acme Security confirms ownership of this staging demo target and authorizes passive, non-destructive checks.",
            "expires_in_days": 14,
            "scopes": [
                {"kind": "engine", "value": "http_passive"},
                {"kind": "path_prefix", "value": "/"},
                {"kind": "port", "value": str(args.port)},
            ],
        },
    )
    # Separation of duties: the requester (owner) cannot approve their own scope.
    api_call(client, "POST", f"/api/v1/authorizations/{authorization['id']}/decision", approver["token"], approver_org, json={"approve": True, "note": "Reviewed demo scope."})
    print("• testing authorization approved by the second teammate")

    assessment = api_call(
        client,
        "POST",
        "/api/v1/assessments",
        owner["token"],
        owner["org"],
        json={"asset_id": asset["id"], "name": "Demo passive baseline", "profile": "passive", "engines": ["http_passive"]},
    )
    print(f"• assessment {assessment['id']} state={assessment['state']}")

    deadline = time.time() + 120
    final = assessment
    while time.time() < deadline:
        final = api_call(client, "GET", f"/api/v1/assessments/{assessment['id']}", owner["token"], owner["org"])
        if final["state"] in {"completed", "failed", "cancelled", "authorization_required"}:
            break
        time.sleep(2)
    print(f"• assessment finished state={final['state']} progress={final['progress']}")
    if final.get("error_message"):
        print(f"  error: {final['error_message']}")

    findings = api_call(client, "GET", f"/api/v1/findings?assessment_id={assessment['id']}&size=100", owner["token"], owner["org"])
    print(f"• findings stored: {findings['total']}")
    for item in findings["items"][:8]:
        print(f"   - [{item['severity']}] {item['title']} ({item['cwe_id'] or 'no CWE'})")

    report = api_call(client, "POST", "/api/v1/reports", owner["token"], owner["org"], json={"assessment_id": assessment["id"], "format": "pdf"})
    print(f"• report: {report['filename']} ({report['size_bytes']} bytes, state={report['state']})")

    print("\nSign in to the web app with either demo account:")
    print(f"  owner:    {owner['email']} / {owner['password']}")
    print(f"  approver: {approver['email']} / {approver['password']}")
    print("These accounts exist only in your local database.")

    if not args.keep_target:
        target.shutdown()
    else:
        print(f"Demo target left running at {base_url}")
        thread.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

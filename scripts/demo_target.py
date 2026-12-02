#!/usr/bin/env python3
"""Long-running intentionally-misconfigured demo target for local VulnX testing.

Serves a small website that is deliberately missing several security headers so
the built-in passive HTTP scanner has real work to do, and hosts the asset
verification token at /.well-known/vulnx-verification.txt.

The token lives encrypted in the local database, so this process must be started
with the same VULNX_SECRET_KEY as the API.

Usage (from the repository root, with the API database already migrated):
  VULNX_SECRET_KEY=dev-only-change-me ../.venv/bin/python scripts/demo_target.py
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.core.crypto import decrypt_json  # noqa: E402
from app.core.db import SessionLocal  # noqa: E402
from app.models import Asset  # noqa: E402


def current_token() -> str:
    db = SessionLocal()
    try:
        asset = (
            db.query(Asset)
            .filter(Asset.verification_token_enc.isnot(None))
            .order_by(Asset.updated_at.desc())
            .first()
        )
        if asset is None or not asset.verification_token_enc:
            return ""
        return str(decrypt_json(asset.verification_token_enc).get("token", ""))
    finally:
        db.close()


class TargetHandler(BaseHTTPRequestHandler):
    server_version = "DemoTarget/1.0"
    sys_version = ""

    def _send(self, body: str, content_type: str = "text/html", extra: dict[str, str] | None = None) -> None:
        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        # Intentionally weak headers: no HSTS, CSP, X-Content-Type-Options,
        # frame protection, Referrer-Policy or Permissions-Policy.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Powered-By", "PHP/5.6.40")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.well-known/vulnx-verification.txt":
            self._send(f"vulnx-verify={current_token()}", "text/plain")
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

    def log_message(self, *_args) -> None:
        return


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    server = ThreadingHTTPServer(("0.0.0.0", port), TargetHandler)
    print(f"demo target listening on http://127.0.0.1:{port}", flush=True)
    server.serve_forever()

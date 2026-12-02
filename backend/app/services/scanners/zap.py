"""OWASP ZAP integration via the ZAP REST API.

Passive assessment (access URL + passive rules) or an explicitly authorized
active scan that never recurses beyond the approved path prefix.
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.core.constants import Severity
from app.services.net_guard import UnsafeTarget, validate_target_url

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable, ScanCancelled

RISK_MAP = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}
CWE_RE = None


def _severity(value: str) -> Severity:
    return RISK_MAP.get(str(value).lower(), Severity.INFO)


class ZapScanner(Scanner):
    engine = "zap"
    display_name = "OWASP ZAP"
    supported_types = {"website", "api"}

    def _client(self) -> httpx.Client:
        if not settings.zap_api_url:
            raise ScannerUnavailable(
                "OWASP ZAP is not configured for this deployment.",
                hint="Set VULNX_ZAP_API_URL and VULNX_ZAP_API_KEY to a running ZAP instance.",
            )
        return httpx.Client(base_url=settings.zap_api_url.rstrip("/"), timeout=30)

    def _call(self, client: httpx.Client, path: str, params: dict | None = None) -> dict:
        params = dict(params or {})
        if settings.zap_api_key:
            params["apikey"] = settings.zap_api_key
        response = client.get(path, params=params)
        response.raise_for_status()
        return response.json()

    def health(self) -> dict:
        if not settings.zap_api_url:
            return {"engine": self.engine, "available": False, "detail": "VULNX_ZAP_API_URL not configured"}
        try:
            with self._client() as client:
                data = self._call(client, "/JSON/core/view/version/")
            return {"engine": self.engine, "available": True, "detail": f"ZAP {data.get('version', 'unknown')}"}
        except Exception as exc:  # noqa: BLE001
            return {"engine": self.engine, "available": False, "detail": f"{type(exc).__name__}: {exc}"[:200]}

    def run(self, ctx: ScanContext) -> ScanResult:
        active = ctx.profile == "authorized_active" and ctx.settings.get("zap_active", False)
        findings: list[RawFinding] = []
        stats: dict = {"mode": "active" if active else "passive", "alerts": 0}
        with self._client() as client:
            target = ctx.identifier if "://" in ctx.identifier else f"https://{ctx.identifier}"
            try:
                validate_target_url(target, scope=ctx.scope, allow_private=settings.allow_private_targets)
            except UnsafeTarget as exc:
                raise ScannerUnavailable(f"ZAP target rejected by network policy: {exc}", code="unsafe_target") from exc
            stats["target"] = target
            self._call(client, "/JSON/core/view/version/")
            self._call(client, "/JSON/core/action/accessUrl/", {"url": target, "followRedirects": "false"})
            stats["spider"] = "access-url"
            if active:
                scan = self._call(
                    client,
                    "/JSON/ascan/action/scan/",
                    {"url": target, "recurse": "false", "inScopeOnly": "true", "scanPolicyName": ""},
                )
                scan_id = str(scan.get("scan", ""))
                self._await_active(client, scan_id, ctx, stats)
            else:
                self._await_passive(client, ctx, stats)
            alerts = self._call(client, "/JSON/core/view/alerts/", {"baseurl": target, "start": "0", "count": "500"})
            stats["alerts"] = len(alerts.get("alerts", []))
            for alert in alerts.get("alerts", []):
                location = alert.get("url") or target
                if not self._in_scope(location, ctx):
                    continue
                findings.append(self._to_finding(alert, location))
        return ScanResult(findings=findings, stats=stats)

    def _in_scope(self, url: str, ctx: ScanContext) -> bool:
        try:
            validate_target_url(url, scope=ctx.scope, allow_private=settings.allow_private_targets)
            return True
        except UnsafeTarget:
            return False

    def _await_passive(self, client: httpx.Client, ctx: ScanContext, stats: dict) -> None:
        deadline = time.monotonic() + min(120, ctx.settings.get("passive_wait_seconds", 45))
        while time.monotonic() < deadline:
            ctx.check_alive()
            remaining = self._call(client, "/JSON/pscan/view/recordsToScan/").get("recordsToScan", "0")
            stats["passive_records_remaining"] = remaining
            if str(remaining) == "0":
                return
            time.sleep(2)

    def _await_active(self, client: httpx.Client, scan_id: str, ctx: ScanContext, stats: dict) -> None:
        while True:
            ctx.check_alive()
            try:
                status = int(self._call(client, "/JSON/ascan/view/status/", {"scanId": scan_id}).get("status", "0"))
            except (httpx.HTTPError, ValueError):
                status = 0
            stats["active_progress"] = status
            if status >= 100:
                return
            time.sleep(3)

    def _to_finding(self, alert: dict, location: str) -> RawFinding:
        cwe_raw = alert.get("cweid")
        cwe = f"CWE-{cwe_raw}" if str(cwe_raw or "").isdigit() and str(cwe_raw) != "0" else None
        confidence_map = {"high": 0.9, "medium": 0.7, "low": 0.5, "false positive": 0.2}
        evidence = "\n".join(
            part for part in (
                f"Alert: {alert.get('alert', '')}",
                f"Plugin: {alert.get('pluginId', '')}",
                f"Confidence: {alert.get('confidence', '')}",
                f"Evidence: {str(alert.get('evidence', ''))[:1500]}",
                f"Other info: {str(alert.get('other', ''))[:800]}",
            ) if part
        )
        return RawFinding(
            title=str(alert.get("alert") or "ZAP alert")[:300],
            description=str(alert.get("description") or "")[:4000] or "ZAP reported this issue.",
            category=str(alert.get("alertRef") and "ZAP alert" or "Web Security"),
            severity=_severity(alert.get("risk", "informational")),
            confidence=confidence_map.get(str(alert.get("confidence", "")).lower(), 0.6),
            cwe_id=cwe,
            location=location,
            parameter=(alert.get("param") or None),
            evidence=evidence,
            remediation=str(alert.get("solution") or "")[:4000] or None,
            metadata={"zap_plugin_id": alert.get("pluginId"), "zap_alert_ref": alert.get("alertRef"), "source": "zap"},
        )

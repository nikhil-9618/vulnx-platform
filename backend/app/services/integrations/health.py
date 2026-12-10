"""Real health checks for every integration.

A provider is only reported as connected when a live call succeeds. Checks never
raise: a failure becomes ``ok=False`` with a short, secret-free detail string.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.config import settings
from app.services.integrations import http
from app.services.integrations.credentials import ResolvedConfig


@dataclass
class HealthResult:
    ok: bool
    detail: str
    latency_ms: int = 0


def _timed(fn, config: ResolvedConfig) -> HealthResult:  # noqa: ANN001
    started = time.perf_counter()
    try:
        result = fn(config)
    except Exception as exc:  # noqa: BLE001 - health must never break the page
        result = HealthResult(False, f"{type(exc).__name__}: {str(exc)[:160]}")
    result.latency_ms = int((time.perf_counter() - started) * 1000)
    return result


def _fail_status(label: str, result: http.HttpResult) -> HealthResult:
    if result.error:
        return HealthResult(False, f"{label}: {result.error}")
    if result.status_code == 429:
        return HealthResult(False, f"{label}: rate limited (HTTP 429)")
    if result.status_code == 401:
        return HealthResult(False, f"{label}: credential rejected (HTTP 401)")
    if result.status_code == 403:
        return HealthResult(False, f"{label}: permission denied (HTTP 403)")
    return HealthResult(False, f"{label}: HTTP {result.status_code}")


def check_gemini(config: ResolvedConfig) -> HealthResult:
    key = config.get("api_key")
    if not key:
        return HealthResult(False, "No API key configured")
    result = http.request(
        "GET", f"{settings.gemini_base_url.rstrip('/')}/models",
        headers={"x-goog-api-key": key}, params={"pageSize": 1}, timeout=8,
    )
    if not result.ok:
        return _fail_status("Gemini", result)
    models = result.body.get("models") if isinstance(result.body, dict) else None
    return HealthResult(True, f"API reachable, {len(models or [])} model(s) listed")


def check_groq(config: ResolvedConfig) -> HealthResult:
    key = config.get("api_key")
    if not key:
        return HealthResult(False, "No API key configured")
    result = http.request("GET", f"{settings.groq_base_url.rstrip('/')}/models", headers={"Authorization": f"Bearer {key}"})
    if not result.ok:
        return _fail_status("Groq", result)
    models = result.body.get("data") if isinstance(result.body, dict) else None
    return HealthResult(True, f"API reachable, {len(models or [])} model(s) listed")


def check_github(config: ResolvedConfig) -> HealthResult:
    token = config.get("access_token")
    if not token:
        return HealthResult(False, "No GitHub account connected")
    result = http.request(
        "GET", f"{settings.github_api_url.rstrip('/')}/user",
        headers={"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28"},
    )
    if not result.ok:
        return _fail_status("GitHub", result)
    login = result.body.get("login") if isinstance(result.body, dict) else None
    return HealthResult(True, f"Connected as {login or 'unknown user'}")


def check_osv(config: ResolvedConfig) -> HealthResult:
    base = config.get("base_url") or settings.osv_api_url
    result = http.request(
        "POST", f"{base.rstrip('/')}/query",
        json={"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"}, timeout=8,
    )
    if not result.ok:
        return _fail_status("OSV", result)
    count = len(result.body.get("vulns", [])) if isinstance(result.body, dict) else 0
    return HealthResult(True, f"Query OK ({count} advisory record(s) for a sample package)")


def check_nvd(config: ResolvedConfig) -> HealthResult:
    headers = {"apiKey": config.get("api_key")} if config.get("api_key") else {}
    result = http.request("GET", settings.nvd_api_url, params={"cveId": "CVE-2021-44228"}, headers=headers, timeout=12)
    if not result.ok:
        return _fail_status("NVD", result)
    total = result.body.get("totalResults") if isinstance(result.body, dict) else None
    mode = "with API key" if config.get("api_key") else "without API key (lower rate limit)"
    return HealthResult(True, f"API reachable {mode}, totalResults={total}")


def check_cisa_kev(config: ResolvedConfig) -> HealthResult:
    url = config.get("feed_url") or settings.kev_api_url
    result = http.request("GET", url, timeout=20)
    if not result.ok:
        return _fail_status("CISA KEV", result)
    items = result.body.get("vulnerabilities") if isinstance(result.body, dict) else None
    if not isinstance(items, list):
        return HealthResult(False, "CISA KEV: unexpected payload")
    return HealthResult(True, f"Catalog loaded ({len(items)} known exploited vulnerabilities)")


def check_epss(config: ResolvedConfig) -> HealthResult:
    base = config.get("base_url") or settings.epss_api_url
    result = http.request("GET", base, params={"cve": "CVE-2021-44228"}, timeout=10)
    if not result.ok:
        return _fail_status("EPSS", result)
    data = result.body.get("data") if isinstance(result.body, dict) else None
    return HealthResult(True, f"API reachable ({len(data or [])} score record(s))")


def check_github_advisories(config: ResolvedConfig) -> HealthResult:
    headers = {"X-GitHub-Api-Version": "2022-11-28"}
    if config.get("token"):
        headers["Authorization"] = f"Bearer {config.get('token')}"
    result = http.request("GET", f"{settings.github_api_url.rstrip('/')}/advisories", params={"per_page": 1}, headers=headers)
    if not result.ok:
        return _fail_status("GitHub Advisory Database", result)
    return HealthResult(True, "Advisory API reachable")


def check_circl(config: ResolvedConfig) -> HealthResult:
    base = config.get("base_url") or settings.circl_api_url
    result = http.request("GET", f"{base.rstrip('/')}/CVE-2021-44228", timeout=10)
    if not result.ok:
        return _fail_status("CIRCL", result)
    return HealthResult(True, "CVE lookup reachable")


def check_resend(config: ResolvedConfig) -> HealthResult:
    key = config.get("api_key")
    if not key:
        return HealthResult(False, "No API key configured")
    result = http.request(
        "GET", f"{settings.resend_api_url.rstrip('/')}/domains",
        headers={"Authorization": f"Bearer {key}"}, timeout=8,
    )
    if not result.ok:
        # Sending-only keys cannot list domains; treat them as valid because a
        # successful authenticated rejection proves the key is accepted.
        body = result.body if isinstance(result.body, dict) else {}
        detail = f"{body.get('name', '')} {body.get('message', '')}".lower()
        if result.status_code == 401 and "restrict" in detail:
            return HealthResult(True, "API reachable, sending-only key")
        return _fail_status("Resend", result)
    domains = result.body.get("data") if isinstance(result.body, dict) else None
    return HealthResult(True, f"API reachable, {len(domains or [])} sending domain(s)")


def check_supabase(config: ResolvedConfig) -> HealthResult:
    url = config.get("url")
    if not url:
        return HealthResult(False, "No project URL configured")
    if not url.startswith("https://"):
        return HealthResult(False, "Project URL must use https")
    headers = {}
    key = config.get("anon_key") or config.get("service_role_key")
    if key:
        headers["apikey"] = key
    result = http.request("GET", f"{url.rstrip('/')}/auth/v1/health", headers=headers, timeout=8)
    if not result.ok:
        return _fail_status("Supabase", result)
    return HealthResult(True, "Auth health endpoint reachable")


def check_sentry(config: ResolvedConfig) -> HealthResult:
    dsn = config.get("dsn")
    if not dsn:
        return HealthResult(False, "No DSN configured")
    parts = urlsplit(dsn)
    if not parts.scheme or not parts.hostname or "@" not in (parts.netloc or ""):
        return HealthResult(False, "DSN is malformed")
    result = http.request("GET", f"https://{parts.hostname}/api/0/", timeout=6)
    if result.error:
        return HealthResult(False, f"Sentry: {result.error}")
    return HealthResult(True, f"Ingest host {parts.hostname} reachable (HTTP {result.status_code})")


def check_cloudflare(config: ResolvedConfig) -> HealthResult:
    token = config.get("api_token")
    if not token:
        return HealthResult(False, "No API token configured")
    result = http.request(
        "GET", f"{settings.cloudflare_api_url.rstrip('/')}/user/tokens/verify",
        headers={"Authorization": f"Bearer {token}"}, timeout=8,
    )
    if not result.ok:
        return _fail_status("Cloudflare", result)
    body = result.body if isinstance(result.body, dict) else {}
    status = (body.get("result") or {}).get("status")
    if status and status != "active":
        return HealthResult(False, f"Token status is {status}")
    return HealthResult(True, "Token verified (read-only DNS insight)")


def check_zap(config: ResolvedConfig) -> HealthResult:
    url = config.get("api_url")
    if not url:
        return HealthResult(False, "ZAP API URL is not configured")
    params = {"apikey": config.get("api_key")} if config.get("api_key") else None
    result = http.request("GET", f"{url.rstrip('/')}/JSON/core/view/version/", params=params, timeout=6)
    if not result.ok:
        return _fail_status("ZAP", result)
    version = result.body.get("version") if isinstance(result.body, dict) else None
    return HealthResult(True, f"ZAP daemon {version or 'reachable'}")


def check_mobsf(config: ResolvedConfig) -> HealthResult:
    url = config.get("url")
    if not url:
        return HealthResult(False, "MobSF URL is not configured")
    headers = {"Authorization": config.get("api_key")} if config.get("api_key") else {}
    result = http.request("GET", f"{url.rstrip('/')}/api/v1/scans", headers=headers, timeout=8)
    if not result.ok:
        return _fail_status("MobSF", result)
    return HealthResult(True, "MobSF API reachable")


def _binary_check(binary: str, label: str, version_flag: str = "--version") -> HealthResult:
    path = shutil.which(binary)
    if not path:
        return HealthResult(False, f"{label} is not installed on the scanner worker")
    try:
        completed = subprocess.run([path, version_flag], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return HealthResult(False, f"{label}: {type(exc).__name__}")
    line = (completed.stdout or completed.stderr or "").strip().splitlines()
    version = line[0][:120] if line else "no version output"
    return HealthResult(completed.returncode == 0, f"{label} {version}".strip())


def check_binary_provider(config: ResolvedConfig) -> HealthResult:
    provider = config.provider
    configured = config.get("binary") or provider.id
    binary = "testssl.sh" if provider.id == "testssl" else configured
    flag = "-V" if provider.id == "nmap" else "--version"
    return _binary_check(binary, provider.name, flag)


CHECKS = {
    "gemini": check_gemini,
    "groq": check_groq,
    "github": check_github,
    "osv": check_osv,
    "nvd": check_nvd,
    "cisa_kev": check_cisa_kev,
    "epss": check_epss,
    "github_advisories": check_github_advisories,
    "circl": check_circl,
    "resend": check_resend,
    "supabase": check_supabase,
    "sentry": check_sentry,
    "cloudflare": check_cloudflare,
    "zap": check_zap,
    "mobsf": check_mobsf,
    "semgrep": check_binary_provider,
    "trivy": check_binary_provider,
    "nmap": check_binary_provider,
    "gitleaks": check_binary_provider,
    "testssl": check_binary_provider,
}


def run_check(config: ResolvedConfig) -> HealthResult:
    check = CHECKS.get(config.provider.id)
    if check is None:
        return HealthResult(False, "No health check implemented for this provider")
    return _timed(check, config)

"""Asset identifier validation and normalization."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from app.core.constants import AssetType
from app.core.errors import ApiError

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
GIT_SSH_RE = re.compile(r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+\.git$")
FILE_RE = re.compile(r"^[A-Za-z0-9._-]+\.(apk|aab|ipa)$", re.I)
CONTAINER_RE = re.compile(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[\w][\w.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$")


def invalid(message: str) -> ApiError:
    return ApiError(422, "invalid_asset_identifier", message)


def normalize_identifier(asset_type: str, raw: str) -> str:
    value = raw.strip()
    kind = AssetType(asset_type)
    if kind in {AssetType.WEBSITE, AssetType.API}:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"}:
            raise invalid("Website and API assets require an http(s) URL")
        if not parts.hostname:
            raise invalid("URL must include a hostname")
        if parts.username or parts.password:
            raise invalid("URLs with embedded credentials are not allowed")
        if parts.fragment:
            raise invalid("URL fragments are not allowed")
        host = parts.hostname.lower()
        if not (HOSTNAME_RE.match(host) or re.match(r"^[0-9.]+$", host)):
            raise invalid("URL hostname is malformed")
        return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))
    if kind == AssetType.DOMAIN:
        host = value.lower().rstrip(".")
        if not HOSTNAME_RE.match(host):
            raise invalid("Enter a registrable domain, for example app.example.com")
        return host
    if kind == AssetType.REPOSITORY:
        if GIT_SSH_RE.match(value):
            return value
        parts = urlsplit(value)
        if parts.scheme not in {"https", "http"} or not parts.hostname:
            raise invalid("Repository must be an https Git URL or an ssh git@host:path URL")
        if parts.hostname.lower() in {"localhost", "127.0.0.1", "::1"}:
            raise invalid("Local repository paths cannot be registered")
        return value
    if kind in {AssetType.ANDROID, AssetType.IOS}:
        if FILE_RE.match(value) or re.match(r"^[a-zA-Z][\w]*(\.[a-zA-Z][\w]*){2,}$", value):
            return value
        raise invalid("Enter an .apk/.aab/.ipa filename or a reverse-DNS package identifier")
    if kind == AssetType.CONTAINER:
        if CONTAINER_RE.match(value):
            return value
        raise invalid("Enter an OCI image reference, for example registry.example.com/team/api:1.4.2")
    raise invalid("Unsupported asset type")


def scan_engine_supported(asset_type: str, engine: str) -> bool:
    mapping = {
        AssetType.WEBSITE.value: {"http_passive", "zap", "openapi", "testssl", "nmap"},
        AssetType.API.value: {"http_passive", "zap", "openapi", "testssl"},
        AssetType.DOMAIN.value: {"http_passive", "testssl", "nmap"},
        AssetType.REPOSITORY.value: {"semgrep", "osv", "gitleaks"},
        AssetType.ANDROID.value: {"mobsf"},
        AssetType.IOS.value: {"mobsf"},
        AssetType.CONTAINER.value: {"trivy", "osv"},
    }
    return engine in mapping.get(asset_type, set())


def default_engines(asset_type: str, profile: str) -> list[str]:
    maps = {
        "passive": {
            AssetType.WEBSITE.value: ["http_passive"],
            AssetType.DOMAIN.value: ["http_passive"],
            AssetType.API.value: ["http_passive", "openapi"],
            AssetType.REPOSITORY.value: ["semgrep", "osv"],
            AssetType.ANDROID.value: ["mobsf"],
            AssetType.IOS.value: ["mobsf"],
            AssetType.CONTAINER.value: ["trivy"],
        },
        "baseline": {
            AssetType.WEBSITE.value: ["http_passive", "zap"],
            AssetType.API.value: ["http_passive", "openapi", "zap"],
        },
        "authorized_active": {
            AssetType.WEBSITE.value: ["http_passive", "zap"],
            AssetType.API.value: ["http_passive", "openapi", "zap"],
        },
        "api_security": {AssetType.API.value: ["http_passive", "openapi"]},
        "sast": {AssetType.REPOSITORY.value: ["semgrep"]},
        "sca": {AssetType.REPOSITORY.value: ["osv"], AssetType.CONTAINER.value: ["trivy"]},
        "mobile_static": {AssetType.ANDROID.value: ["mobsf"], AssetType.IOS.value: ["mobsf"]},
        "container": {AssetType.CONTAINER.value: ["trivy"]},
    }
    return maps.get(profile, {}).get(asset_type, [])

"""OpenAPI/Swagger import and API surface analysis.

Parses the customer's own specification (never guesses endpoints outside the
approved scope) and reports inventory plus authorization/transport/validation
weaknesses. Endpoint inventory is included in job stats.
"""
from __future__ import annotations

import json
from urllib.parse import urljoin, urlsplit

import httpx
import yaml

from app.core.config import settings
from app.core.constants import AssetType, Severity
from app.services.net_guard import ScopeRules, UnsafeTarget, safe_get, validate_target_url

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable

HTTP_METHODS = ["get", "post", "put", "patch", "delete", "options", "head", "trace"]
WRITE_METHODS = {"post", "put", "patch", "delete"}
SENSITIVE_PARAM_NAMES = {"password", "passwd", "secret", "token", "api_key", "apikey", "access_token", "refresh_token"}
SPEC_CANDIDATES = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs"]


class OpenApiScanner(Scanner):
    engine = "openapi"
    display_name = "OpenAPI inventory & API security analysis"
    supported_types = {AssetType.API.value, AssetType.WEBSITE.value}

    def _load_spec(self, ctx: ScanContext) -> tuple[dict, str]:
        inline = ctx.metadata.get("openapi_spec")
        if inline:
            try:
                spec = yaml.safe_load(inline) if isinstance(inline, str) else inline
                return spec, "asset metadata (inline specification)"
            except yaml.YAMLError as exc:
                raise ScannerUnavailable("Inline OpenAPI specification could not be parsed", code="invalid_spec") from exc

        spec_url = ctx.metadata.get("openapi_url")
        base = ctx.identifier if "://" in ctx.identifier else f"https://{ctx.identifier}"
        candidates = [spec_url] if spec_url else [urljoin(base, path) for path in SPEC_CANDIDATES]
        last_error = ""
        with httpx.Client(timeout=12, headers={"User-Agent": settings.user_agent, "Accept": "application/json"}) as client:
            for candidate in candidates:
                try:
                    validate_target_url(candidate, scope=ctx.scope, allow_private=settings.allow_private_targets)
                    response = safe_get(client, candidate, scope=ctx.scope)
                    if response.status_code != 200:
                        last_error = f"HTTP {response.status_code} at {candidate}"
                        continue
                    text = response.text[:5_000_000]
                    spec = json.loads(text) if text.lstrip().startswith("{") else yaml.safe_load(text)
                    if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec):
                        return spec, candidate
                    last_error = f"Response at {candidate} is not an OpenAPI document"
                except (UnsafeTarget, httpx.HTTPError, json.JSONDecodeError, yaml.YAMLError) as exc:
                    last_error = f"{type(exc).__name__} at {candidate}"
        raise ScannerUnavailable(
            "No OpenAPI/Swagger document could be retrieved. Add an openapi_url to the asset metadata.",
            hint=last_error or "Provide the specification URL in asset metadata.",
        )

    def run(self, ctx: ScanContext) -> ScanResult:
        spec, source = self._load_spec(ctx)
        findings: list[RawFinding] = []
        endpoints: list[dict] = []
        servers = spec.get("servers") or []
        base_url = servers[0].get("url") if servers and isinstance(servers[0], dict) else None
        if not base_url and isinstance(spec.get("host"), str):
            scheme = (spec.get("schemes") or ["https"])[0]
            base_url = f"{scheme}://{spec['host']}{spec.get('basePath', '')}"

        global_security = spec.get("security") or []
        security_schemes = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}
        findings += self._security_scheme_findings(spec, security_schemes, source, ctx, base_url)

        for path, path_item in (spec.get("paths") or {}).items():
            if not isinstance(path_item, dict):
                continue
            for method in HTTP_METHODS:
                operation = path_item.get(method)
                if not isinstance(operation, dict):
                    continue
                ctx.check_alive()
                security = operation.get("security", global_security)
                endpoints.append(
                    {
                        "path": path,
                        "method": method.upper(),
                        "secured": bool(security),
                        "deprecated": bool(operation.get("deprecated")),
                        "operation_id": operation.get("operationId"),
                    }
                )
                location = urljoin(base_url or "", path) if base_url else path
                findings += self._operation_findings(operation, path, method, security, location, source)

        total = len(endpoints)
        unsecured = [e for e in endpoints if not e["secured"]]
        if total and len(unsecured) == total:
            findings.append(
                RawFinding(
                    title="No authentication declared for any API operation",
                    description=(
                        f"All {total} operations in the specification are declared without a security requirement. "
                        "If this is intentional for a public API, document it; otherwise enforce authentication."
                    ),
                    category="Broken Access Control",
                    severity=Severity.MEDIUM,
                    confidence=0.6,
                    cwe_id="CWE-306",
                    owasp_category="API2:2023 Broken Authentication",
                    location=source,
                    evidence=f"Operations: {total}\nDeclared security schemes: {', '.join(security_schemes) or 'none'}",
                    remediation="Declare security schemes and apply them per operation or globally.",
                )
            )

        rate_limit_note = self._rate_limit_probe(ctx, base_url)
        if rate_limit_note:
            findings.append(rate_limit_note)

        stats = {
            "spec_source": source,
            "base_url": base_url,
            "endpoint_count": total,
            "unsecured_endpoints": len(unsecured),
            "deprecated_endpoints": len([e for e in endpoints if e["deprecated"]]),
            "security_schemes": {
                name: (definition or {}).get("type") for name, definition in security_schemes.items() if isinstance(definition, dict)
            },
            "endpoints": endpoints[:500],
        }
        return ScanResult(findings=findings, stats=stats, notes=[f"Parsed {source}; {total} operations inventoried."])

    def _security_scheme_findings(self, spec, schemes, source, ctx, base_url) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for name, definition in schemes.items():
            if not isinstance(definition, dict):
                continue
            scheme_type = definition.get("type")
            if scheme_type == "apiKey" and definition.get("in") == "query":
                findings.append(
                    RawFinding(
                        title=f"API key '{name}' is passed in the query string",
                        description="Query-string credentials leak into logs, proxies and browser history.",
                        category="Sensitive Data Exposure",
                        severity=Severity.MEDIUM,
                        confidence=0.9,
                        cwe_id="CWE-598",
                        owasp_category="API2:2023 Broken Authentication",
                        location=source,
                        parameter=definition.get("name"),
                        evidence=json.dumps({"scheme": name, "definition": definition})[:2000],
                        remediation="Move API keys to the Authorization header.",
                    )
                )
            if scheme_type == "http" and str(definition.get("scheme", "")).lower() == "basic":
                findings.append(
                    RawFinding(
                        title=f"HTTP Basic authentication used for '{name}'",
                        description="Basic credentials are replayable and only protected by TLS; prefer scoped tokens or OAuth2.",
                        category="Broken Authentication",
                        severity=Severity.LOW,
                        confidence=0.7,
                        cwe_id="CWE-522",
                        location=source,
                        evidence=json.dumps({"scheme": name, "type": "http", "scheme_name": "basic"})[:1000],
                        remediation="Use short-lived OAuth2/OIDC tokens with MFA for interactive users.",
                    )
                )
        for server in spec.get("servers", []) or []:
            url = (server or {}).get("url", "")
            if isinstance(url, str) and url.startswith("http://"):
                findings.append(
                    RawFinding(
                        title="API server declared over plain HTTP",
                        description="The specification advertises an unencrypted base URL, exposing credentials and payloads.",
                        category="Transport Security",
                        severity=Severity.HIGH,
                        confidence=0.85,
                        cwe_id="CWE-319",
                        owasp_category="API8:2023 Security Misconfiguration",
                        location=url,
                        evidence=f"servers[0].url = {url}",
                        remediation="Serve the API exclusively over HTTPS with HSTS.",
                    )
                )
        if not schemes:
            findings.append(
                RawFinding(
                    title="No authentication schemes declared",
                    description="The OpenAPI document defines no securitySchemes block, so consumers cannot tell how to authenticate.",
                    category="Security Misconfiguration",
                    severity=Severity.LOW,
                    confidence=0.8,
                    cwe_id="CWE-306",
                    location=source,
                    evidence="components.securitySchemes is empty",
                    remediation="Document supported authentication schemes.",
                )
            )
        return findings

    def _operation_findings(self, operation, path, method, security, location, source) -> list[RawFinding]:
        findings: list[RawFinding] = []
        label = f"{method.upper()} {path}"
        if not security:
            severity = Severity.HIGH if method in WRITE_METHODS else Severity.MEDIUM
            findings.append(
                RawFinding(
                    title=f"Unauthenticated {label} operation",
                    description=f"The specification declares no security requirement for {label}.",
                    category="Broken Access Control",
                    severity=severity,
                    confidence=0.65,
                    cwe_id="CWE-306",
                    owasp_category="API5:2023 Broken Function Level Authorization",
                    location=location,
                    parameter=None,
                    evidence=f"path={path} method={method} security=[] (source: {source})",
                    remediation="Require authentication and per-object authorization, then verify it with an authorized test.",
                )
            )
        if operation.get("deprecated"):
            findings.append(
                RawFinding(
                    title=f"Deprecated endpoint still published: {label}",
                    description="Deprecated operations often miss newer security controls and should be removed from the surface.",
                    category="API Misconfiguration",
                    severity=Severity.INFO,
                    confidence=0.9,
                    cwe_id="CWE-1059",
                    location=location,
                    evidence=f"deprecated: true for {label}",
                    remediation="Remove deprecated operations or document a retirement date.",
                )
            )
        for parameter in operation.get("parameters", []) or []:
            if not isinstance(parameter, dict):
                continue
            name = str(parameter.get("name", ""))
            schema = parameter.get("schema") or {}
            if parameter.get("in") == "query" and name.lower() in SENSITIVE_PARAM_NAMES:
                findings.append(
                    RawFinding(
                        title=f"Sensitive parameter '{name}' sent in query string",
                        description="Credentials or secrets in URLs are recorded by proxies, logs and analytics.",
                        category="Sensitive Data Exposure",
                        severity=Severity.MEDIUM,
                        confidence=0.8,
                        cwe_id="CWE-598",
                        location=location,
                        parameter=name,
                        evidence=json.dumps(parameter)[:1500],
                        remediation="Accept secrets in headers or the request body only.",
                    )
                )
            if parameter.get("in") in {"query", "path"} and not any(k in schema for k in ("type", "pattern", "enum", "maxLength", "format")):
                findings.append(
                    RawFinding(
                        title=f"Unconstrained input '{name}' on {label}",
                        description="The parameter has no type or length constraints, weakening server-side input validation contracts.",
                        category="Input Validation",
                        severity=Severity.LOW,
                        confidence=0.5,
                        cwe_id="CWE-20",
                        location=location,
                        parameter=name,
                        evidence=json.dumps(parameter)[:1500],
                        remediation="Declare types, formats and maximum lengths; enforce them server-side.",
                    )
                )
        return findings

    def _rate_limit_probe(self, ctx: ScanContext, base_url: str | None) -> RawFinding | None:
        if not base_url or "GET" not in ctx.scope.methods or ctx.profile not in {"api_security", "baseline", "authorized_active"}:
            return None
        try:
            validate_target_url(base_url, scope=ctx.scope, allow_private=settings.allow_private_targets)
        except UnsafeTarget:
            return None
        statuses = []
        try:
            with httpx.Client(timeout=5, headers={"User-Agent": settings.user_agent}) as client:
                for _ in range(6):
                    ctx.check_alive()
                    response = client.get(base_url)
                    statuses.append(response.status_code)
                    if response.status_code == 429:
                        return None
        except httpx.HTTPError:
            return None
        if 429 in statuses:
            return None
        return RawFinding(
            title="Rate limiting not observed during a short probe",
            description=(
                "Six sequential requests were sent without a 429 response. This is inconclusive: rate limits may be "
                "applied at the edge, per account, or above the sampled rate. Treat it as a verification task, not proof."
            ),
            category="API Misconfiguration",
            severity=Severity.INFO,
            confidence=0.3,
            cwe_id="CWE-770",
            owasp_category="API4:2023 Unrestricted Resource Consumption",
            location=base_url,
            evidence=f"status codes: {statuses}",
            remediation="Confirm rate limits per identity and per IP; return 429 with Retry-After.",
            metadata={"inconclusive": True},
        )

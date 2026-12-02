"""Built-in passive HTTP security assessment.

Real requests against the authorized target only: security headers, cookie
attributes, CORS behaviour, transport security, TLS configuration and
information disclosure. No exploitation, no high-volume requests.
"""
from __future__ import annotations

import json
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.core.config import settings
from app.core.constants import AssetType, Severity
from app.services.net_guard import ScopeRules, UnsafeTarget, safe_get, validate_target_url
from app.services.sanitize import clean_scanner_output, redact_headers

from .base import RawFinding, ScanContext, ScanResult, Scanner, ScannerUnavailable

PROBE_MARKER = "vulnx_probe_7f3a"
WEAK_CIPHERS = ("RC4", "3DES", "DES", "NULL", "MD5")


def _url_for_asset(identifier: str) -> str:
    if "://" in identifier:
        return identifier
    return f"https://{identifier}"


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _header_block(headers: dict[str, str]) -> str:
    return "\n".join(f"{k}: {v}" for k, v in redact_headers(headers).items())


def _finding(
    *,
    title: str,
    severity: Severity,
    category: str,
    cwe: str,
    description: str,
    remediation: str,
    url: str,
    evidence: str,
    confidence: float = 0.9,
    parameter: str | None = None,
) -> RawFinding:
    return RawFinding(
        title=title,
        description=description,
        category=category,
        severity=severity,
        confidence=confidence,
        cwe_id=cwe,
        location=url,
        parameter=parameter,
        evidence=clean_scanner_output(evidence, 8000),
        remediation=remediation,
    )


class HttpPassiveScanner(Scanner):
    engine = "http_passive"
    display_name = "VulnX passive web assessment"
    supported_types = {AssetType.WEBSITE.value, AssetType.DOMAIN.value, AssetType.API.value}

    def run(self, ctx: ScanContext) -> ScanResult:
        if ctx.asset_type not in self.supported_types:
            raise ScannerUnavailable(f"{ctx.asset_type} assets cannot be assessed over HTTP", code="engine_not_supported")

        target = _url_for_asset(ctx.identifier)
        validate_target_url(target, scope=ctx.scope, allow_private=settings.allow_private_targets)
        findings: list[RawFinding] = []
        notes: list[str] = []
        stats: dict = {"requests": 0, "checks": [], "tls": {}}
        ctx.check_alive()

        headers = {"User-Agent": settings.user_agent, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}
        client = httpx.Client(timeout=12, verify=True, headers=headers, follow_redirects=False)
        try:
            response = safe_get(client, target, scope=ctx.scope)
            stats["requests"] += 1
            final_url = str(response.url)
            scheme = urlsplit(final_url).scheme
            header_map = {k.lower(): v for k, v in response.headers.items()}

            findings += self._transport_findings(target, scheme, ctx)
            findings += self._header_findings(final_url, header_map, ctx)
            findings += self._cookie_findings(final_url, response.headers.get_list("set-cookie"), ctx)
            findings += self._cors_findings(client, final_url, header_map, ctx, stats)
            findings += self._disclosure_findings(final_url, response, ctx)
            tls_info, tls_findings = self._tls_findings(final_url, ctx)
            stats["tls"] = tls_info
            findings += tls_findings
            if ctx.profile in {"baseline", "authorized_active"} and "GET" in ctx.scope.methods:
                findings += self._reflection_probe(client, final_url, ctx, stats)

            stats["checks"] = [
                "transport", "security_headers", "cookies", "cors", "tls", "information_disclosure",
                "reflected_input" if ctx.profile in {"baseline", "authorized_active"} else "passive_only",
            ]
            stats["status_code"] = response.status_code
            stats["content_type"] = header_map.get("content-type", "")
            stats["evidence_headers"] = redact_headers(
                {k: v for k, v in response.headers.items() if k.lower() in {
                    "server", "content-type", "strict-transport-security", "content-security-policy",
                    "x-frame-options", "access-control-allow-origin", "via", "x-powered-by",
                }}
            )
            if header_map.get("content-security-policy", "").count("'unsafe-inline'"):
                notes.append("CSP allows inline scripts; treat as defence-in-depth weakness, not a direct vulnerability.")
        except UnsafeTarget as exc:
            raise ScannerUnavailable(
                f"Target rejected by the scanner network policy: {exc}", code="unsafe_target"
            ) from exc
        except httpx.HTTPError as exc:
            raise ScannerUnavailable(
                f"Target did not respond to the passive assessment: {type(exc).__name__}", code="target_unreachable"
            ) from exc
        finally:
            client.close()

        return ScanResult(findings=findings, stats=stats, notes=notes)

    # ---------------------------------------------------------------- checks
    def _transport_findings(self, target: str, scheme: str, ctx: ScanContext) -> list[RawFinding]:
        if scheme == "https":
            return []
        return [
            _finding(
                title="Unencrypted HTTP transport",
                severity=Severity.MEDIUM,
                category="Transport Security",
                cwe="CWE-319",
                description=(
                    "The site is served over plain HTTP. Traffic can be read or modified by anyone on the network path, "
                    "including credentials and session cookies."
                ),
                remediation="Serve all traffic over HTTPS, redirect HTTP to HTTPS, and enable HSTS.",
                url=target,
                evidence=f"Response scheme: {scheme}\nRequested URL: {target}",
            )
        ]

    def _header_findings(self, url: str, headers: dict[str, str], ctx: ScanContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        scheme = urlsplit(url).scheme
        evidence = _header_block({k: v for k, v in headers.items() if k in {
            "strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
            "referrer-policy", "permissions-policy", "server", "x-powered-by",
        }})

        if scheme == "https" and "strict-transport-security" not in headers:
            findings.append(_finding(
                title="HSTS header missing",
                severity=Severity.LOW,
                category="Transport Security",
                cwe="CWE-319",
                description="Without Strict-Transport-Security, browsers may downgrade to HTTP on subsequent visits.",
                remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload once HTTPS is fully deployed.",
                url=url,
                evidence=evidence or "(no security headers present)",
            ))

        csp = headers.get("content-security-policy")
        if not csp:
            findings.append(_finding(
                title="Content-Security-Policy missing",
                severity=Severity.LOW,
                category="Security Misconfiguration",
                cwe="CWE-693",
                description="No CSP is configured, so the browser has no defence-in-depth against injected scripts and framing.",
                remediation="Adopt a restrictive CSP with nonce/hash-based script-src and frame-ancestors 'none' or 'self'.",
                url=url,
                evidence=evidence or "(no security headers present)",
            ))
        elif "frame-ancestors" not in csp.lower() and "x-frame-options" not in headers:
            findings.append(_finding(
                title="Clickjacking protection missing",
                severity=Severity.LOW,
                category="Security Misconfiguration",
                cwe="CWE-1021",
                description="Neither CSP frame-ancestors nor X-Frame-Options restricts framing of this page.",
                remediation="Add frame-ancestors 'none' to CSP or X-Frame-Options: DENY.",
                url=url,
                evidence=f"Content-Security-Policy: {csp}",
            ))

        if "x-content-type-options" not in headers:
            findings.append(_finding(
                title="X-Content-Type-Options missing",
                severity=Severity.LOW,
                category="Security Misconfiguration",
                cwe="CWE-693",
                description="Browsers may MIME-sniff responses, enabling content-type confusion attacks.",
                remediation="Send X-Content-Type-Options: nosniff on every response.",
                url=url,
                evidence=evidence or "(no security headers present)",
            ))

        if "referrer-policy" not in headers:
            findings.append(_finding(
                title="Referrer-Policy missing",
                severity=Severity.LOW,
                category="Information Disclosure",
                cwe="CWE-200",
                description="URLs (which may contain tokens) can leak to third parties through the Referer header.",
                remediation="Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
                url=url,
                evidence=evidence or "(no security headers present)",
            ))

        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        if server or powered:
            findings.append(_finding(
                title="Technology version disclosure",
                severity=Severity.LOW,
                category="Information Disclosure",
                cwe="CWE-200",
                description="Server banners reveal the technology stack, helping attackers target known issues.",
                remediation="Remove or genericise Server and X-Powered-By headers at the edge.",
                url=url,
                evidence=evidence,
                confidence=0.7,
            ))
        return findings

    def _cookie_findings(self, url: str, cookies: list[str], ctx: ScanContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        secure_transport = urlsplit(url).scheme == "https"
        for raw in cookies:
            parts = [p.strip() for p in raw.split(";")]
            name = parts[0].split("=", 1)[0]
            lower = raw.lower()
            evidence = clean_scanner_output(f"Set-Cookie: {name}=[REDACTED]; attributes: {'; '.join(parts[1:])}", 1000)
            if secure_transport and "secure" not in lower:
                findings.append(_finding(
                    title=f"Cookie '{name}' missing Secure attribute",
                    severity=Severity.MEDIUM,
                    category="Sensitive Data Exposure",
                    cwe="CWE-614",
                    description="Session cookies without Secure can be sent over plaintext connections.",
                    remediation="Mark session cookies Secure, HttpOnly and SameSite=Lax or Strict.",
                    url=url, evidence=evidence, parameter=name, confidence=0.95,
                ))
            if "httponly" not in lower:
                findings.append(_finding(
                    title=f"Cookie '{name}' missing HttpOnly attribute",
                    severity=Severity.MEDIUM,
                    category="Sensitive Data Exposure",
                    cwe="CWE-1004",
                    description="Client-side scripts can read this cookie, widening the impact of XSS.",
                    remediation="Add HttpOnly to session and authentication cookies.",
                    url=url, evidence=evidence, parameter=name, confidence=0.9,
                ))
            if "samesite" not in lower and any(token in name.lower() for token in ("sess", "auth", "token", "sid")):
                findings.append(_finding(
                    title=f"Cookie '{name}' missing SameSite attribute",
                    severity=Severity.LOW,
                    category="Security Misconfiguration",
                    cwe="CWE-1275",
                    description="Cookies without SameSite may be attached to cross-site requests.",
                    remediation="Set SameSite=Lax (or Strict) on session cookies.",
                    url=url, evidence=evidence, parameter=name, confidence=0.8,
                ))
            if "samesite=none" in lower and "secure" not in lower:
                findings.append(_finding(
                    title=f"Cookie '{name}' uses SameSite=None without Secure",
                    severity=Severity.MEDIUM,
                    category="Security Misconfiguration",
                    cwe="CWE-614",
                    description="Modern browsers reject SameSite=None cookies that are not Secure.",
                    remediation="Use SameSite=Lax, or add Secure if cross-site cookie access is genuinely required.",
                    url=url, evidence=evidence, parameter=name,
                ))
        return findings

    def _cors_findings(
        self, client: httpx.Client, url: str, headers: dict[str, str], ctx: ScanContext, stats: dict
    ) -> list[RawFinding]:
        allow_origin = headers.get("access-control-allow-origin")
        allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
        if not allow_origin:
            return []
        findings: list[RawFinding] = []
        evidence = f"Access-Control-Allow-Origin: {allow_origin}\nAccess-Control-Allow-Credentials: {allow_credentials}"
        if allow_origin.strip() == "*" and allow_credentials:
            findings.append(_finding(
                title="CORS allows any origin with credentials",
                severity=Severity.HIGH,
                category="CORS Misconfiguration",
                cwe="CWE-942",
                description="Wildcard CORS together with credentials lets any website make authenticated cross-origin reads.",
                remediation="Allowlist explicit trusted origins; never combine '*' with credentials.",
                url=url, evidence=evidence, confidence=0.95,
            ))
        elif allow_origin.strip() == "*":
            findings.append(_finding(
                title="CORS allows any origin",
                severity=Severity.LOW,
                category="CORS Misconfiguration",
                cwe="CWE-942",
                description="Any origin can read unauthenticated responses from this endpoint.",
                remediation="Allowlist trusted origins where cross-origin access is unnecessary.",
                url=url, evidence=evidence, confidence=0.8,
            ))
        origin = _origin(url)
        probe_origin = "https://vulnx-probe.invalid"
        try:
            stats["requests"] += 1
            probe = client.get(url, headers={"Origin": probe_origin})
            reflected = probe.headers.get("access-control-allow-origin", "")
            if probe_origin in reflected:
                findings.append(_finding(
                    title="CORS reflects arbitrary origins",
                    severity=Severity.HIGH if allow_credentials else Severity.MEDIUM,
                    category="CORS Misconfiguration",
                    cwe="CWE-942",
                    description="The server reflects any supplied Origin value, so attacker-controlled sites can read responses.",
                    remediation="Compare Origin against an explicit allowlist and return a static trusted value.",
                    url=url, evidence=f"Request Origin: {probe_origin}\nResponse Access-Control-Allow-Origin: {reflected}",
                    confidence=0.85,
                ))
        except httpx.HTTPError:
            pass
        return findings

    def _disclosure_findings(self, url: str, response: httpx.Response, ctx: ScanContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        body = response.text[:200_000] if "text" in response.headers.get("content-type", "text") else ""
        lower = body.lower()
        if response.status_code == 200 and "<title>index of /" in lower:
            findings.append(_finding(
                title="Directory listing enabled",
                severity=Severity.LOW,
                category="Information Disclosure",
                cwe="CWE-548",
                description="The web server lists directory contents, exposing files that were not meant to be browsable.",
                remediation="Disable autoindex/directory listing and serve only required static files.",
                url=url, evidence=f"HTTP {response.status_code}: <title>Index of / detected",
            ))
        for marker, description in (
            ("traceback (most recent call last)", "Python traceback"),
            ("sqlstate", "database error (SQLSTATE)"),
            ("stack trace", "stack trace"),
            ("exception in thread", "runtime exception"),
        ):
            if marker in lower:
                findings.append(_finding(
                    title="Verbose error/debug information exposed",
                    severity=Severity.MEDIUM,
                    category="Information Disclosure",
                    cwe="CWE-209",
                    description=f"The response contains a {description}, which can reveal internals and aid exploitation.",
                    remediation="Return generic error pages in production and log details server-side only.",
                    url=url, evidence=f"Marker observed in response body: {marker!r}",
                    confidence=0.75,
                ))
                break
        return findings

    def _tls_findings(self, url: str, ctx: ScanContext) -> tuple[dict, list[RawFinding]]:
        parts = urlsplit(url)
        if parts.scheme != "https":
            return {}, []
        host = parts.hostname or ""
        port = parts.port or 443
        if port not in ctx.scope.ports:
            return {"skipped": "port outside approved scope"}, []
        info: dict = {"port": port}
        findings: list[RawFinding] = []
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    info["protocol"] = tls.version()
                    cipher = tls.cipher()
                    info["cipher"] = cipher[0] if cipher else None
                    cert = tls.getpeercert() or {}
                    not_after = cert.get("notAfter")
                    if not_after:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        info["certificate_expires"] = expiry.isoformat()
                        days_left = (expiry - datetime.now(timezone.utc)).days
                        info["certificate_days_left"] = days_left
                        if days_left < 0:
                            findings.append(_finding(
                                title="TLS certificate expired",
                                severity=Severity.HIGH,
                                category="Transport Security",
                                cwe="CWE-295",
                                description="Browsers reject the certificate, training users to ignore warnings.",
                                remediation="Renew and automate certificate rotation.",
                                url=url, evidence=f"Certificate expired on {not_after}", confidence=0.99,
                            ))
                        elif days_left <= 14:
                            findings.append(_finding(
                                title="TLS certificate expires soon",
                                severity=Severity.LOW,
                                category="Transport Security",
                                cwe="CWE-298",
                                description="The certificate expires within two weeks; automated renewal may be broken.",
                                remediation="Enable automated renewal and monitor expiry.",
                                url=url, evidence=f"Certificate expires in {days_left} days ({not_after})", confidence=0.95,
                            ))
                    if info.get("protocol") in {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}:
                        findings.append(_finding(
                            title="Obsolete TLS protocol negotiated",
                            severity=Severity.HIGH,
                            category="Transport Security",
                            cwe="CWE-327",
                            description=f"The server negotiated {info['protocol']}, which is deprecated and vulnerable.",
                            remediation="Require TLS 1.2+ and disable legacy protocol versions.",
                            url=url, evidence=f"Negotiated protocol: {info['protocol']}", confidence=0.99,
                        ))
                    if cipher and any(weak in cipher[0].upper() for weak in WEAK_CIPHERS):
                        findings.append(_finding(
                            title="Weak TLS cipher suite",
                            severity=Severity.MEDIUM,
                            category="Transport Security",
                            cwe="CWE-327",
                            description=f"The negotiated cipher suite {cipher[0]} is considered weak.",
                            remediation="Restrict cipher suites to modern AEAD algorithms.",
                            url=url, evidence=f"Negotiated cipher: {cipher[0]}", confidence=0.9,
                        ))
        except ssl.SSLCertVerificationError as exc:
            info["verification_error"] = clean_scanner_output(str(exc), 300)
            findings.append(_finding(
                title="TLS certificate validation failed",
                severity=Severity.HIGH,
                category="Transport Security",
                cwe="CWE-295",
                description="The certificate chain is not trusted or does not match the requested hostname.",
                remediation="Install a valid certificate chain for the correct hostname.",
                url=url, evidence=info["verification_error"], confidence=0.95,
            ))
        except (socket.error, ssl.SSLError) as exc:
            info["error"] = type(exc).__name__
        return info, findings

    def _reflection_probe(self, client: httpx.Client, url: str, ctx: ScanContext, stats: dict) -> list[RawFinding]:
        """Single harmless marker request; never performs script execution."""
        parts = urlsplit(url)
        query = (parts.query + "&" if parts.query else "") + f"vulnx_probe={PROBE_MARKER}"
        probe_url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
        try:
            validate_target_url(probe_url, scope=ctx.scope, allow_private=settings.allow_private_targets)
            stats["requests"] += 1
            resp = client.get(probe_url)
        except (UnsafeTarget, httpx.HTTPError):
            return []
        body = resp.text[:200_000]
        content_type = resp.headers.get("content-type", "")
        if PROBE_MARKER in body and any(t in content_type for t in ("text/html", "application/javascript", "text/plain")):
            index = body.find(PROBE_MARKER)
            snippet = body[max(0, index - 40): index + 60]
            escaped = "&lt;vulnx" in snippet or "%3Cvulnx" in snippet
            if not escaped:
                return [
                    _finding(
                        title="User input reflected without encoding",
                        severity=Severity.MEDIUM,
                        category="Injection",
                        cwe="CWE-79",
                        description=(
                            "A harmless probe value was reflected verbatim in the response body. This is a strong indicator "
                            "of an unencoded reflection; it does not by itself confirm script execution."
                        ),
                        remediation="Encode output contextually and adopt a strict CSP; validate with an authorized active test.",
                        url=probe_url,
                        evidence=f"Response snippet: ...{clean_scanner_output(snippet, 300)}...",
                        parameter="vulnx_probe",
                        confidence=0.4,
                    )
                ]
        return []

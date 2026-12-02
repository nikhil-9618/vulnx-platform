"""Deterministic vulnerability classification with confidence and human-review flags."""
from __future__ import annotations

import re
from dataclasses import dataclass

RULES: list[tuple[str, str, list[str]]] = [
    ("CWE-89", "SQL Injection", ["sql injection", "sqli", "sqlstate", "union select", "string interpolation into query"]),
    ("CWE-79", "Cross-site Scripting", ["xss", "cross-site scripting", "reflected input", "innerhtml", "unescaped output", "<script"]),
    ("CWE-78", "OS Command Injection", ["command injection", "shell=true", "os.system(", "child_process.exec"]),
    ("CWE-22", "Path Traversal", ["path traversal", "directory traversal", "../", "zip slip"]),
    ("CWE-918", "Server-Side Request Forgery", ["ssrf", "server-side request forgery"]),
    ("CWE-502", "Unsafe Deserialization", ["deserialization", "pickle.loads", "objectinputstream"]),
    ("CWE-611", "XML External Entity", ["xxe", "external entity"]),
    ("CWE-601", "Open Redirect", ["open redirect", "unvalidated redirect"]),
    ("CWE-798", "Hardcoded Credential", ["hardcoded", "api key", "secret", "aws_access_key", "aws access key", "akia", "private key", "password in code"]),
    ("CWE-306", "Missing Authentication", ["unauthenticated", "missing authentication", "no authentication", "without authentication", "without login"]),
    ("CWE-862", "Missing Authorization", ["missing authorization", "broken access control", "idor", "insecure direct object"]),
    ("CWE-319", "Plaintext Transmission", ["http://", "plaintext", "unencrypted", "hsts", "transport security", "cleartext"]),
    ("CWE-295", "Certificate Validation", ["certificate validation", "self-signed", "expired certificate"]),
    ("CWE-942", "Permissive CORS", ["cors", "access-control-allow-origin"]),
    ("CWE-614", "Insecure Cookie", ["cookie", "samesite", "httponly", "secure flag"]),
    ("CWE-1021", "Clickjacking", ["clickjacking", "frame-ancestors", "x-frame-options"]),
    ("CWE-693", "Missing Security Header", ["content-security-policy", "x-content-type-options", "security header", "csp"]),
    ("CWE-598", "Sensitive Data in URL", ["query string", "in url", "access_token=", "api_key="]),
    ("CWE-209", "Verbose Error", ["stack trace", "traceback", "debug information", "sqlstate"]),
    ("CWE-548", "Directory Listing", ["directory listing", "index of /"]),
    ("CWE-770", "Missing Rate Limit", ["rate limit", "rate-limit", "429", "brute force"]),
    ("CWE-1104", "Vulnerable Dependency", ["vulnerable dependency", "cve-", "ghsa-", "outdated package"]),
    ("CWE-312", "Cleartext Storage", ["insecure storage", "cleartext storage", "shared preferences", "user defaults"]),
    ("CWE-926", "Exported Component", ["exported component", "exported activity", "exported service", "exported receiver"]),
    ("CWE-327", "Broken Cryptography", ["weak cipher", "md5", "rc4", "des", "tls 1.0"]),
]

TITLE_HINTS = [
    ("CWE-79", ["cross site scripting", "xss"]),
    ("CWE-89", ["sql injection"]),
    ("CWE-306", ["unauthenticated"]),
    ("CWE-942", ["cors"]),
    ("CWE-614", ["cookie"]),
    ("CWE-1021", ["clickjacking", "frame"]),
    ("CWE-693", ["content-security-policy", "x-content-type-options", "security header"]),
    ("CWE-319", ["hsts", "unencrypted http", "plaintext"]),
    ("CWE-295", ["certificate"]),
    ("CWE-598", ["query string"]),
    ("CWE-209", ["verbose error", "debug information"]),
    ("CWE-548", ["directory listing"]),
    ("CWE-770", ["rate limit"]),
    ("CWE-327", ["tls protocol", "cipher"]),
    ("CWE-312", ["insecure storage", "hardcoded"]),
    ("CWE-926", ["exported"]),
]


@dataclass
class Classification:
    cwe_id: str | None
    category: str | None
    confidence: float
    rationale: str
    needs_human_review: bool


def classify_text(text: str, *, hint_cwe: str | None = None) -> Classification:
    lowered = (text or "").lower()
    best: tuple[str, str, int] | None = None
    for cwe, label, terms in RULES:
        hits = sum(1 for term in terms if term in lowered)
        if hits and (best is None or hits > best[2]):
            best = (cwe, label, hits)
    if hint_cwe and hint_cwe.startswith("CWE-"):
        return Classification(hint_cwe, _label(hint_cwe), 0.95, "Scanner supplied a CWE mapping.", False)
    if best is None:
        return Classification(None, None, 0.2, "No deterministic rule matched; human triage required.", True)
    confidence = min(0.9, 0.55 + 0.12 * best[2])
    return Classification(best[0], best[1], round(confidence, 2), f"Matched {best[2]} indicator term(s) for {best[1]}.", confidence < 0.6)


def _label(cwe: str) -> str | None:
    for rule_cwe, label, _terms in RULES:
        if rule_cwe == cwe:
            return label
    return None


def infer_cwe(title: str, description: str = "") -> tuple[str | None, float]:
    """Used when a scanner provides no CWE. Conservative: low confidence is flagged."""
    result = classify_text(f"{title} {description}")
    return result.cwe_id, result.confidence

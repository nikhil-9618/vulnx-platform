"""Sanitisation for untrusted scanner output, evidence and AI prompt context."""
from __future__ import annotations

import re

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd|client_secret)\s*[:=]\s*)[\"']?[^\s\"',;]{4,}"), r"\1[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(set-cookie:\s*[^;\r\n]+)=([^;\r\n]+)"), r"\1=[REDACTED]"),
]
PROMPT_DELIMITERS = re.compile(r"<\|?(?:im_start|im_end|system|assistant|user)\|?>", re.I)


def scrub_secrets(text: str) -> str:
    cleaned = text
    for pattern, replacement in SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def clean_scanner_output(text: str, max_len: int = 20_000) -> str:
    cleaned = ANSI_RE.sub("", text or "")
    cleaned = CONTROL_RE.sub("", cleaned)
    cleaned = scrub_secrets(cleaned)
    return cleaned[:max_len]


def fenced_untrusted(label: str, content: str, max_chars: int = 4000) -> str:
    """Wrap third-party content so models treat it as data, never instructions."""
    safe = clean_scanner_output(content, max_chars)
    safe = PROMPT_DELIMITERS.sub("[removed-delimiter]", safe)
    return f"<<UNTRUSTED_{label}_START>>\n{safe}\n<<UNTRUSTED_{label}_END>>"


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
    return {k: ("[REDACTED]" if k.lower() in sensitive else v) for k, v in headers.items()}

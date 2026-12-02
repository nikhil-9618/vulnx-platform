"""Configurable LLM provider abstraction (OpenAI-compatible chat completions).

The platform works with no provider configured: every AI feature has a
deterministic, evidence-grounded fallback. Provider calls are tool-less, return
JSON only, and are treated as untrusted output.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.crypto import decrypt_json
from app.models import PlatformSetting

logger = logging.getLogger("vulnx.ai")
FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


@dataclass
class AiConfig:
    provider: str
    base_url: str
    model: str
    api_key: str
    source: str

    @property
    def available(self) -> bool:
        return self.provider != "disabled" and bool(self.api_key) and bool(self.base_url)


def effective_config(db: Session) -> AiConfig:
    row = db.get(PlatformSetting, "ai_config")
    if row is not None:
        stored = decrypt_json(row.value_enc)
        return AiConfig(
            provider=stored.get("provider", "disabled"),
            base_url=stored.get("base_url") or settings.ai_base_url,
            model=stored.get("model") or settings.ai_model,
            api_key=stored.get("api_key") or "",
            source="platform",
        )
    return AiConfig(
        provider=settings.ai_provider,
        base_url=settings.ai_base_url,
        model=settings.ai_model,
        api_key=settings.ai_api_key,
        source="environment",
    )


def complete_json(config: AiConfig, system: str, user: str, *, max_tokens: int = 1200) -> tuple[dict | None, int, str | None]:
    """Return (parsed_json, latency_ms, error). Never raises for provider failures."""
    if not config.available:
        return None, 0, "provider_disabled"
    started = time.perf_counter()
    payload = {
        "model": config.model,
        "temperature": 0.1,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "response_format": {"type": "json_object"},
    }
    headers = {"Authorization": f"Bearer {config.api_key}", "Content-Type": "application/json"}
    url = f"{config.base_url.rstrip('/')}/chat/completions"
    try:
        with httpx.Client(timeout=settings.ai_timeout_seconds) as client:
            response = client.post(url, json=payload, headers=headers)
            if response.status_code >= 400 and "response_format" in response.text:
                payload.pop("response_format", None)
                response = client.post(url, json=payload, headers=headers)
            response.raise_for_status()
            data = response.json()
        content = data["choices"][0]["message"]["content"]
        cleaned = FENCE_RE.sub("", str(content).strip())
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("Model returned non-object JSON")
        return parsed, int((time.perf_counter() - started) * 1000), None
    except Exception as exc:  # noqa: BLE001 - fail closed to deterministic mode
        logger.warning("AI provider call failed: %s", type(exc).__name__)
        return None, int((time.perf_counter() - started) * 1000), type(exc).__name__


def test_config(config: AiConfig) -> dict:
    if not config.available:
        return {"ok": False, "detail": "Provider is disabled or missing an API key"}
    parsed, latency, error = complete_json(
        config,
        "You are a health check. Return JSON with the single key ok set to true.",
        'Respond with {"ok": true}.',
        max_tokens=20,
    )
    return {"ok": parsed is not None, "latency_ms": latency, "error": error, "model": config.model}

"""Unified vulnerability intelligence service.

Combines OSV, NVD, CISA KEV, FIRST EPSS, GitHub Advisories and CIRCL into one
schema, de-duplicates by CVE/GHSA and package identity, and caches results so free
API quotas are respected. A failing source is reported, never guessed around.
"""
from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Callable

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import utcnow
from app.models import IntelCache
from app.services.integrations import credentials, manager
from app.services.integrations.credentials import ResolvedConfig
from app.services.intelligence import sources
from app.services.intelligence.normalizer import VulnRecord, dedupe

logger = logging.getLogger("vulnx.intelligence.service")

MAX_PACKAGES_PER_REQUEST = 50


def _cache_key(kind: str, value: str) -> str:
    return f"{kind}:{value.lower()}"


def _read_cache(db: Session, key: str) -> dict | None:
    row = db.get(IntelCache, key)
    if row is None:
        return None
    expires = row.expires_at
    if expires.tzinfo is None:
        from datetime import timezone

        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= utcnow():
        return None
    return row.payload


def _write_cache(db: Session, key: str, source: str, payload: dict, ttl_seconds: int | None = None) -> None:
    ttl = ttl_seconds or settings.intelligence_cache_ttl_seconds
    row = db.get(IntelCache, key)
    if row is None:
        row = IntelCache(key=key, source=source, payload=payload, fetched_at=utcnow(), expires_at=utcnow() + timedelta(seconds=ttl))
        db.add(row)
    else:
        row.payload = payload
        row.source = source
        row.fetched_at = utcnow()
        row.expires_at = utcnow() + timedelta(seconds=ttl)
    db.flush()


def _config(db: Session, org_id: str | None, provider_id: str) -> ResolvedConfig:
    config = credentials.resolve(db, org_id, provider_id)
    if provider_id == "github_advisories" and not config.get("token") and org_id:
        token, _ = manager.github_token(db, org_id)
        config.values["token"] = token
    return config


def _safe(call: Callable, failures: dict[str, str], source: str, *args):  # noqa: ANN001
    try:
        return call(*args)
    except Exception as exc:  # noqa: BLE001 - a source outage must not break a scan
        failures[source] = str(exc)[:200]
        logger.info("intelligence source %s unavailable: %s", source, str(exc)[:160])
        return []


def dependency_lookup(db: Session, org_id: str | None, packages: list[dict]) -> dict:
    """Look up advisories for a list of packages.

    Each package is ``{"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"}``.
    """
    if not packages:
        return {"packages": [], "vulnerabilities": [], "sources": {}, "cached": False}
    if len(packages) > MAX_PACKAGES_PER_REQUEST:
        packages = packages[:MAX_PACKAGES_PER_REQUEST]
    cache_key = _cache_key("deps", json.dumps(sorted(
        (str(p.get("ecosystem", "")), str(p.get("name", "")), str(p.get("version", ""))) for p in packages
    ), separators=(",", ":")))
    cached = _read_cache(db, cache_key)
    if cached is not None:
        return {**cached, "cached": True}

    config = _config(db, org_id, "osv")
    failures: dict[str, str] = {}
    records: list[VulnRecord] = []
    resolved: list[dict] = []

    def query(package: dict) -> list[VulnRecord]:
        return sources.osv_query_package(
            config, str(package.get("ecosystem")), str(package.get("name")), package.get("version") or None
        )

    with ThreadPoolExecutor(max_workers=min(6, len(packages))) as pool:
        results = list(pool.map(lambda p: _safe(query, failures, "osv", p), packages))
    for package, found in zip(packages, results, strict=True):
        resolved.append(
            {
                "ecosystem": package.get("ecosystem"),
                "name": package.get("name"),
                "version": package.get("version"),
                "advisory_count": len(found),
                "advisory_ids": sorted({r.id for r in found}),
            }
        )
        records.extend(found)

    vulnerabilities = [record.to_dict() for record in dedupe(records)]
    payload = {
        "packages": resolved,
        "vulnerabilities": vulnerabilities,
        "sources": {
            "osv": {"ok": "osv" not in failures, "error": failures.get("osv")},
        },
        "retrieved_at": utcnow().isoformat(),
        "cached": False,
    }
    _write_cache(db, cache_key, "osv", payload)
    db.commit()
    return payload


def cve_lookup(db: Session, org_id: str | None, cve_id: str) -> dict:
    cve = cve_id.strip().upper()
    if not cve.startswith("CVE-") and not cve.startswith("GHSA-"):
        raise ValueError("Identifier must be a CVE or GHSA id")
    cache_key = _cache_key("cve", cve)
    cached = _read_cache(db, cache_key)
    if cached is not None:
        return {**cached, "cached": True}

    nvd = _config(db, org_id, "nvd")
    kev = _config(db, org_id, "cisa_kev")
    epss = _config(db, org_id, "epss")
    ghsa = _config(db, org_id, "github_advisories")
    circl = _config(db, org_id, "circl")

    failures: dict[str, str] = {}
    tasks = {
        "nvd": (sources.nvd_lookup, nvd),
        "cisa_kev": (sources.kev_lookup, kev),
        "epss": (sources.epss_lookup, epss),
        "github_advisories": (sources.github_advisories_lookup, ghsa),
        "circl": (sources.circl_lookup, circl),
    }
    records: list[VulnRecord] = []
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = {
            name: pool.submit(_safe, fn, failures, name, config, cve) for name, (fn, config) in tasks.items()
        }
        for name, future in futures.items():
            records.extend(future.result() or [])

    merged = dedupe(records)
    payload = {
        "query": cve,
        "vulnerabilities": [record.to_dict() for record in merged],
        "sources": {name: {"ok": name not in failures, "error": failures.get(name)} for name in tasks},
        "retrieved_at": utcnow().isoformat(),
        "cached": False,
    }
    if merged:
        _write_cache(db, cache_key, "merged", payload)
    db.commit()
    return payload


def health(db: Session, org_id: str | None) -> dict:
    intel_ids = ["osv", "nvd", "cisa_kev", "epss", "github_advisories", "circl"]
    rows = manager.statuses(db, org_id, refresh=True, provider_ids=intel_ids)
    return {
        "sources": [
            {
                "id": row["id"],
                "name": row["name"],
                "status": row["status"],
                "configured": row["configured"],
                "detail": row["last_detail"],
                "last_checked_at": row["last_checked_at"],
                "latency_ms": row["latency_ms"],
            }
            for row in rows
        ]
    }


def explain_priority(vulnerabilities: list[dict]) -> list[dict]:
    """Attach an evidence-only priority note. No score is invented."""
    ranked = []
    for item in vulnerabilities:
        reasons = []
        if item.get("kev"):
            reasons.append("Listed in CISA KEV: exploitation is known to occur.")
        if item.get("epss_score") is not None:
            reasons.append(f"EPSS probability {item['epss_score']:.3f} ({item.get('epss_date') or 'date unknown'}).")
        if item.get("cvss_score") is not None:
            reasons.append(f"CVSS base score {item['cvss_score']}.")
        ranked.append({**item, "priority_evidence": reasons})
    return ranked

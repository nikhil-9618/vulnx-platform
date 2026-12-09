"""Vulnerability intelligence source clients.

Every function returns normalized records and never raises: an unavailable API is
reported to the caller instead of crashing a scan.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from app.core.config import settings
from app.core.db import utcnow
from app.services.integrations import http
from app.services.integrations.credentials import ResolvedConfig
from app.services.intelligence.normalizer import VulnRecord

logger = logging.getLogger("vulnx.intelligence")


def _now_iso() -> str:
    return utcnow().isoformat()


def _as_iso(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
    except ValueError:
        return value


def _severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


# --------------------------------------------------------------------------- OSV
def osv_query_package(config: ResolvedConfig, ecosystem: str, name: str, version: str | None) -> list[VulnRecord]:
    base = config.get("base_url") or settings.osv_api_url
    payload: dict = {"package": {"ecosystem": ecosystem, "name": name}}
    if version:
        payload["version"] = version
    result = http.request("POST", f"{base.rstrip('/')}/query", json=payload, timeout=settings.intelligence_timeout_seconds)
    if not result.ok or not isinstance(result.body, dict):
        raise RuntimeError(f"OSV query failed: {result.error or result.status_code}")
    records: list[VulnRecord] = []
    for item in result.body.get("vulns", []) or []:
        records.append(_osv_record(item, ecosystem, name))
    return records


def _osv_record(item: dict, ecosystem: str | None, name: str | None) -> VulnRecord:
    affected_ranges: list[str] = []
    fixed: list[str] = []
    versions: list[str] = []
    for affected in item.get("affected", []) or []:
        package = affected.get("package") or {}
        ecosystem = ecosystem or package.get("ecosystem")
        name = name or package.get("name")
        for rng in affected.get("ranges", []) or []:
            events = rng.get("events", []) or []
            for event in events:
                if "introduced" in event:
                    affected_ranges.append(f"introduced {event['introduced']}")
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
        versions.extend(affected.get("versions", []) or [])
    severity = None
    score = None
    vector = None
    for entry in item.get("severity", []) or []:
        if entry.get("type") == "CVSS_V3":
            vector = entry.get("score")
    database_specific = item.get("database_specific")
    if isinstance(database_specific, dict) and database_specific.get("severity"):
        severity = str(database_specific["severity"]).lower()
    return VulnRecord(
        id=item.get("id", "unknown"),
        source="osv",
        aliases=list(item.get("aliases", []) or []),
        ecosystem=ecosystem,
        package=name,
        affected_ranges=affected_ranges,
        affected_versions=sorted(set(versions))[:50],
        fixed_versions=sorted(set(fixed)),
        summary=item.get("summary"),
        details=item.get("details"),
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        references=[r.get("url") for r in (item.get("references", []) or []) if r.get("url")],
        published=_as_iso(item.get("published")),
        modified=_as_iso(item.get("modified")),
        retrieved_at=_now_iso(),
        sources=["osv"],
    )


# --------------------------------------------------------------------------- NVD
def nvd_lookup(config: ResolvedConfig, cve_id: str) -> list[VulnRecord]:
    headers = {"apiKey": config.get("api_key")} if config.get("api_key") else {}
    result = http.request(
        "GET", settings.nvd_api_url, params={"cveId": cve_id}, headers=headers,
        timeout=settings.intelligence_timeout_seconds + 4,
    )
    if not result.ok or not isinstance(result.body, dict):
        raise RuntimeError(f"NVD lookup failed: {result.error or result.status_code}")
    records = []
    for wrapper in result.body.get("vulnerabilities", []) or []:
        cve = wrapper.get("cve") or {}
        score = vector = None
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                cvss = entries[0].get("cvssData") or {}
                score = cvss.get("baseScore")
                vector = cvss.get("vectorString")
                break
        cwes: list[str] = []
        for weakness in cve.get("weaknesses", []) or []:
            for desc in weakness.get("description", []) or []:
                if desc.get("value", "").startswith("CWE-"):
                    cwes.append(desc["value"])
        description = next((d.get("value") for d in (cve.get("descriptions") or []) if d.get("lang") == "en"), None)
        records.append(
            VulnRecord(
                id=cve.get("id", cve_id),
                source="nvd",
                aliases=[],
                severity=_severity_from_score(score),
                cvss_score=score,
                cvss_vector=vector,
                cwe_ids=sorted(set(cwes)),
                summary=(description or "")[:300] or None,
                details=description,
                references=[r.get("url") for r in (cve.get("references") or []) if r.get("url")],
                published=_as_iso(cve.get("published")),
                modified=_as_iso(cve.get("lastModified")),
                retrieved_at=_now_iso(),
                sources=["nvd"],
            )
        )
    return records


# --------------------------------------------------------------------------- CISA KEV
def kev_lookup(config: ResolvedConfig, cve_id: str) -> list[VulnRecord]:
    url = config.get("feed_url") or settings.kev_api_url
    result = http.request("GET", url, timeout=20)
    if not result.ok or not isinstance(result.body, dict):
        raise RuntimeError(f"KEV catalog failed: {result.error or result.status_code}")
    for item in result.body.get("vulnerabilities", []) or []:
        if str(item.get("cveID", "")).upper() != cve_id.upper():
            continue
        return [
            VulnRecord(
                id=cve_id.upper(),
                source="cisa_kev",
                aliases=[],
                summary=item.get("vulnerabilityName"),
                details=item.get("shortDescription"),
                kev=True,
                kev_due_date=item.get("dueDate"),
                kev_ransomware=item.get("knownRansomwareCampaignUse"),
                published=_as_iso(item.get("dateAdded")),
                retrieved_at=_now_iso(),
                sources=["cisa_kev"],
            )
        ]
    return []


# --------------------------------------------------------------------------- EPSS
def epss_lookup(config: ResolvedConfig, cve_id: str) -> list[VulnRecord]:
    base = config.get("base_url") or settings.epss_api_url
    result = http.request("GET", base, params={"cve": cve_id}, timeout=settings.intelligence_timeout_seconds)
    if not result.ok or not isinstance(result.body, dict):
        raise RuntimeError(f"EPSS lookup failed: {result.error or result.status_code}")
    records = []
    for item in result.body.get("data", []) or []:
        if str(item.get("cve", "")).upper() != cve_id.upper():
            continue
        try:
            score = float(item.get("epss"))
            percentile = float(item.get("percentile"))
        except (TypeError, ValueError):
            continue
        records.append(
            VulnRecord(
                id=cve_id.upper(),
                source="epss",
                aliases=[],
                epss_score=score,
                epss_percentile=percentile,
                epss_date=item.get("date"),
                retrieved_at=_now_iso(),
                sources=["epss"],
            )
        )
    return records


# --------------------------------------------------------------------------- GitHub advisories
def github_advisories_lookup(config: ResolvedConfig, cve_or_ghsa: str) -> list[VulnRecord]:
    headers = {"X-GitHub-Api-Version": "2022-11-28"}
    if config.get("token"):
        headers["Authorization"] = f"Bearer {config.get('token')}"
    result = http.request(
        "GET", f"{settings.github_api_url.rstrip('/')}/advisories",
        params={"cve_id": cve_or_ghsa} if cve_or_ghsa.upper().startswith("CVE-") else {"ghsa_id": cve_or_ghsa},
        headers=headers, timeout=settings.intelligence_timeout_seconds,
    )
    if not result.ok or not isinstance(result.body, list):
        raise RuntimeError(f"GitHub advisory lookup failed: {result.error or result.status_code}")
    records = []
    for item in result.body:
        fixed = []
        ranges = []
        for vuln in item.get("vulnerabilities", []) or []:
            package = vuln.get("package") or {}
            if vuln.get("vulnerable_version_range"):
                ranges.append(vuln["vulnerable_version_range"])
            patched = (vuln.get("first_patched_version") or {}).get("identifier")
            if patched:
                fixed.append(patched)
        records.append(
            VulnRecord(
                id=item.get("ghsa_id", cve_or_ghsa),
                source="github_advisories",
                aliases=[i.get("value") for i in (item.get("identifiers") or []) if i.get("value")],
                severity=(item.get("severity") or "").lower() or None,
                cvss_score=(item.get("cvss") or {}).get("score"),
                cvss_vector=(item.get("cvss") or {}).get("vector_string"),
                cwe_ids=[c.get("cwe_id") for c in (item.get("cwes") or []) if c.get("cwe_id")],
                summary=item.get("summary"),
                details=item.get("description"),
                affected_ranges=ranges,
                fixed_versions=sorted(set(fixed)),
                references=[r.get("url") for r in (item.get("references") or []) if r.get("url")],
                published=_as_iso(item.get("published_at")),
                modified=_as_iso(item.get("updated_at")),
                retrieved_at=_now_iso(),
                sources=["github_advisories"],
            )
        )
    return records


# --------------------------------------------------------------------------- CIRCL
def circl_lookup(config: ResolvedConfig, cve_id: str) -> list[VulnRecord]:
    base = config.get("base_url") or settings.circl_api_url
    result = http.request("GET", f"{base.rstrip('/')}/{cve_id}", timeout=settings.intelligence_timeout_seconds)
    if not result.ok or not isinstance(result.body, dict):
        raise RuntimeError(f"CIRCL lookup failed: {result.error or result.status_code}")
    body = result.body
    if not body.get("id"):
        return []
    score = body.get("cvss")
    if isinstance(score, str):
        try:
            score = float(score)
        except ValueError:
            score = None
    return [
        VulnRecord(
            id=str(body.get("id")).upper(),
            source="circl",
            aliases=[],
            summary=body.get("summary"),
            details=body.get("summary"),
            cvss_score=score if isinstance(score, float) else None,
            cwe_ids=[body["cwe"]] if body.get("cwe") else [],
            references=list(body.get("references", []) or []),
            published=_as_iso(body.get("Published")),
            modified=_as_iso(body.get("Modified")),
            retrieved_at=_now_iso(),
            sources=["circl"],
        )
    ]

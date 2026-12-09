"""Normalized vulnerability schema shared by every intelligence source.

Nothing here is invented: every field is copied from a provider response. A field
that the source did not return stays ``None``.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

SOURCE_LABELS = {
    "osv": "OSV",
    "nvd": "NVD",
    "cisa_kev": "CISA KEV",
    "epss": "FIRST EPSS",
    "github_advisories": "GitHub Advisory Database",
    "circl": "CIRCL CVE Search",
}


@dataclass
class VulnRecord:
    id: str
    source: str
    aliases: list[str] = field(default_factory=list)
    ecosystem: str | None = None
    package: str | None = None
    affected_ranges: list[str] = field(default_factory=list)
    affected_versions: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str | None = None
    modified: str | None = None
    kev: bool | None = None
    kev_due_date: str | None = None
    kev_ransomware: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    retrieved_at: str | None = None
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["source_labels"] = [SOURCE_LABELS.get(s, s) for s in (self.sources or [self.source])]
        return data


def _ids(record: VulnRecord) -> set[str]:
    ids = {record.id.upper()}
    ids.update(alias.upper() for alias in record.aliases)
    return ids


def identity(record: VulnRecord) -> str:
    """Stable identity used for de-duplication.

    CVE wins because several sources report the same CVE. GHSA is used when no CVE
    is known, and a package advisory without either falls back to source-plus-package.
    """
    ids = _ids(record)
    cve = sorted(i for i in ids if i.startswith("CVE-"))
    if cve:
        return cve[0]
    ghsa = sorted(i for i in ids if i.startswith("GHSA-"))
    if ghsa:
        return ghsa[0]
    return f"{record.source}:{record.ecosystem or ''}:{record.package or record.id}"


def _merge(target: VulnRecord, extra: VulnRecord) -> VulnRecord:
    alias_pool = {target.id, *target.aliases, extra.id, *extra.aliases}
    target.aliases = sorted(a for a in alias_pool if a.upper() != target.id.upper())
    for name in ("summary", "details", "severity", "cvss_vector", "published", "modified", "package", "ecosystem"):
        if getattr(target, name) in (None, "") and getattr(extra, name) not in (None, ""):
            setattr(target, name, getattr(extra, name))
    if target.cvss_score is None and extra.cvss_score is not None:
        target.cvss_score = extra.cvss_score
    if target.epss_score is None and extra.epss_score is not None:
        target.epss_score = extra.epss_score
    if target.epss_percentile is None and extra.epss_percentile is not None:
        target.epss_percentile = extra.epss_percentile
    if target.epss_date is None and extra.epss_date is not None:
        target.epss_date = extra.epss_date
    if target.kev is None and extra.kev is not None:
        target.kev = extra.kev
    if target.kev_due_date is None and extra.kev_due_date:
        target.kev_due_date = extra.kev_due_date
    if target.kev_ransomware is None and extra.kev_ransomware:
        target.kev_ransomware = extra.kev_ransomware
    for list_name in ("affected_ranges", "affected_versions", "fixed_versions", "cwe_ids", "references"):
        current = getattr(target, list_name)
        for value in getattr(extra, list_name):
            if value and value not in current:
                current.append(value)
    for source in (extra.sources or [extra.source]):
        if source not in target.sources:
            target.sources.append(source)
    return target


def dedupe(records: list[VulnRecord]) -> list[VulnRecord]:
    merged: dict[str, VulnRecord] = {}
    for record in records:
        if not record.sources:
            record.sources = [record.source]
        key = identity(record)
        if key in merged:
            merged[key] = _merge(merged[key], record)
        else:
            merged[key] = record
    # A second pass merges records that only became comparable after aliases merged.
    final: dict[str, VulnRecord] = {}
    for record in merged.values():
        key = identity(record)
        if key in final:
            final[key] = _merge(final[key], record)
        else:
            final[key] = record
    result = list(final.values())
    for record in result:
        record.sources = sorted(set(record.sources or [record.source]))
    result.sort(key=lambda r: (-(r.cvss_score or 0.0), r.id))
    return result

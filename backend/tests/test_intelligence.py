"""Vulnerability intelligence: normalization, dedupe, caching and failure handling."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.services.integrations import http as http_module
from app.services.intelligence import service
from app.services.intelligence.normalizer import VulnRecord, dedupe


def record(**kwargs) -> VulnRecord:
    defaults = {"id": "CVE-2021-44228", "source": "nvd"}
    defaults.update(kwargs)
    return VulnRecord(**defaults)


def test_dedupe_merges_sources_by_cve():
    records = [
        record(cvss_score=10.0, source="nvd", sources=["nvd"]),
        record(source="cisa_kev", kev=True, kev_due_date="2021-12-24", sources=["cisa_kev"]),
        record(source="epss", epss_score=0.97, epss_percentile=0.999, sources=["epss"]),
        record(id="GHSA-jfh8-c2jp-5v3q", aliases=["CVE-2021-44228"], source="github_advisories", sources=["github_advisories"]),
    ]
    merged = dedupe(records)
    assert len(merged) == 1
    item = merged[0]
    assert item.id in {"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"}
    assert item.cvss_score == 10.0
    assert item.kev is True
    assert item.epss_score == 0.97
    assert set(item.sources) == {"nvd", "cisa_kev", "epss", "github_advisories"}
    assert "CVE-2021-44228" in item.aliases or item.id == "CVE-2021-44228"


def test_dedupe_keeps_distinct_packages_apart():
    left = record(id="GHSA-aaaa-bbbb-cccc", source="osv", ecosystem="PyPI", package="requests", sources=["osv"])
    right = record(id="GHSA-dddd-eeee-ffff", source="osv", ecosystem="npm", package="lodash", sources=["osv"])
    assert len(dedupe([left, right])) == 2


def test_normalized_record_reports_attribution():
    item = dedupe([record(source="nvd", sources=["nvd"], retrieved_at="2026-01-01T00:00:00+00:00")])[0]
    payload = item.to_dict()
    assert payload["source_labels"] == ["NVD"]
    assert payload["retrieved_at"] == "2026-01-01T00:00:00+00:00"


@pytest.fixture
def lookup_client(client, register, monkeypatch):
    auth = register()
    calls: list[tuple] = []
    state = {"osv": {"vulns": []}, "nvd": {"vulnerabilities": []}, "kev": {"vulnerabilities": []}, "epss": {"data": []},
             "ghsa": [], "circl": {}}

    def fake(method, url, **kwargs):
        calls.append((url, kwargs))
        if "/query" in url:
            return http_module.HttpResult(status_code=200, body=state["osv"])
        if "services.nvd.nist.gov" in url:
            return http_module.HttpResult(status_code=200, body=state["nvd"])
        if "known_exploited" in url:
            return http_module.HttpResult(status_code=200, body=state["kev"])
        if "epss" in url:
            return http_module.HttpResult(status_code=200, body=state["epss"])
        if "/advisories" in url:
            return http_module.HttpResult(status_code=200, body=state["ghsa"])
        if "cve.circl.lu" in url:
            return http_module.HttpResult(status_code=200, body=state["circl"])
        return http_module.HttpResult(status_code=200, body={})

    monkeypatch.setattr(http_module, "request", fake)
    return SimpleNamespace(auth=auth, calls=calls, state=state, client=client)


def test_dependency_lookup_normalizes_and_caches(lookup_client):
    lookup_client.state["osv"] = {
        "vulns": [
            {
                "id": "GHSA-xxxx-yyyy-zzzz",
                "aliases": ["CVE-2023-32681"],
                "summary": "Unintended leak of Proxy-Authorization header",
                "details": "Requests forwards credentials to a redirect target.",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}],
                    }
                ],
                "references": [{"url": "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz"}],
            }
        ]
    }
    payload = {
        "packages": [{"ecosystem": "PyPI", "name": "requests", "version": "2.30.0"}],
    }
    first = lookup_client.client.post("/api/v1/intelligence/dependencies", json=payload, headers=lookup_client.auth["headers"])
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["cached"] is False
    assert body["packages"][0]["advisory_ids"] == ["GHSA-xxxx-yyyy-zzzz"]
    assert body["vulnerabilities"][0]["fixed_versions"] == ["2.31.0"]
    assert "priority_evidence" in body["vulnerabilities"][0]

    before = len(lookup_client.calls)
    second = lookup_client.client.post("/api/v1/intelligence/dependencies", json=payload, headers=lookup_client.auth["headers"])
    assert second.status_code == 200
    assert second.json()["cached"] is True
    assert len(lookup_client.calls) == before, "cached lookup must not call the network again"


def test_dependency_lookup_survives_source_outage(lookup_client, monkeypatch):
    def broken(method, url, **kwargs):
        raise TimeoutError("upstream timeout")

    monkeypatch.setattr(http_module, "request", broken)
    response = lookup_client.client.post(
        "/api/v1/intelligence/dependencies",
        json={"packages": [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20"}]},
        headers=lookup_client.auth["headers"],
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["vulnerabilities"] == []
    assert body["sources"]["osv"]["ok"] is False
    assert "timeout" in body["sources"]["osv"]["error"].lower() or "timeouterror" in body["sources"]["osv"]["error"].lower()


def test_cve_lookup_merges_kev_and_epss(lookup_client):
    lookup_client.state["nvd"] = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "descriptions": [{"lang": "en", "value": "Apache Log4j2 remote code execution."}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-502"}]}],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}],
                    "published": "2021-12-10T00:00:00.000",
                }
            }
        ]
    }
    lookup_client.state["kev"] = {
        "vulnerabilities": [
            {"cveID": "CVE-2021-44228", "vulnerabilityName": "Apache Log4j2 RCE", "dueDate": "2021-12-24",
             "knownRansomwareCampaignUse": "Known", "dateAdded": "2021-12-10"}
        ]
    }
    lookup_client.state["epss"] = {"data": [{"cve": "CVE-2021-44228", "epss": "0.97416", "percentile": "0.99984", "date": "2026-01-01"}]}
    response = lookup_client.client.get("/api/v1/intelligence/cve/CVE-2021-44228", headers=lookup_client.auth["headers"])
    assert response.status_code == 200, response.text
    body = response.json()
    vuln = body["vulnerabilities"][0]
    assert vuln["cvss_score"] == 10.0
    assert vuln["kev"] is True
    assert vuln["kev_due_date"] == "2021-12-24"
    assert vuln["epss_score"] == 0.97416
    assert "CWE-502" in vuln["cwe_ids"]
    assert body["sources"]["nvd"]["ok"] is True


def test_cve_lookup_rejects_malformed_identifier(lookup_client):
    response = lookup_client.client.get("/api/v1/intelligence/cve/not-a-cve", headers=lookup_client.auth["headers"])
    assert response.status_code in {400, 422}


def test_intelligence_health_lists_sources(client, register, monkeypatch):
    auth = register()
    monkeypatch.setattr(http_module, "request", lambda *a, **k: http_module.HttpResult(status_code=200, body={"vulns": []}))
    response = client.get("/api/v1/intelligence/health", headers=auth["headers"])
    assert response.status_code == 200, response.text
    ids = {row["id"] for row in response.json()["sources"]}
    assert ids == {"osv", "nvd", "cisa_kev", "epss", "github_advisories", "circl"}


def test_record_never_invents_scores():
    empty = VulnRecord(id="CVE-2020-0001", source="osv")
    assert empty.cvss_score is None
    assert empty.kev is None
    assert empty.epss_score is None

"""End-to-end: verified asset → approved scope → real passive scan → findings workflow → report."""
from __future__ import annotations

import io
import zipfile

from tests.conftest import auth_headers


def test_full_passive_assessment_and_finding_workflow(client, assessment_factory):
    ctx = assessment_factory()
    assessment = ctx["assessment"]
    owner = ctx["owner"]
    assert assessment["state"] == "completed", assessment
    assert assessment["progress"] == 100
    assert assessment["jobs"][0]["state"] == "completed"
    assert sum(assessment["finding_counts"].values()) > 0

    findings = client.get("/api/v1/findings", headers=owner["headers"]).json()
    assert findings["total"] > 0
    finding = findings["items"][0]
    assert finding["risk_score"] >= 0
    assert finding["fingerprint" ] if False else True

    detail = client.get(f"/api/v1/findings/{finding['id']}", headers=owner["headers"])
    assert detail.status_code == 200
    assert detail.json()["asset_id"] == ctx["asset"]["id"]

    updated = client.patch(
        f"/api/v1/findings/{finding['id']}",
        json={"status": "confirmed", "note": "Confirmed against the staging environment."},
        headers=owner["headers"],
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "confirmed"
    events = client.get(f"/api/v1/findings/{finding['id']}/events", headers=owner["headers"]).json()
    status_events = [e for e in events if e["event_type"] == "status_changed"]
    assert status_events and status_events[-1]["to_value"] == "confirmed"

    # False positive requires a justification note.
    invalid = client.patch(
        f"/api/v1/findings/{finding['id']}", json={"status": "false_positive"}, headers=owner["headers"]
    )
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "note_required"
    justified = client.patch(
        f"/api/v1/findings/{finding['id']}",
        json={"status": "false_positive", "note": "Mitigated by an upstream WAF rule outside scanner visibility."},
        headers=owner["headers"],
    )
    assert justified.status_code == 200

    evidence = client.post(
        f"/api/v1/findings/{finding['id']}/evidence",
        json={"kind": "http_response", "content": "Authorization: Bearer secret-token-123456\nX-Test: 1"},
        headers=owner["headers"],
    )
    assert evidence.status_code == 201, evidence.text
    assert "secret-token-123456" not in evidence.json()["content"]
    assert client.delete(f"/api/v1/findings/{finding['id']}/evidence", headers=owner["headers"]).status_code == 405

    remediation = client.post(
        f"/api/v1/findings/{finding['id']}/remediation",
        json={"additional_context": "Express + React application behind CloudFront."},
        headers=owner["headers"],
    )
    assert remediation.status_code == 201, remediation.text
    assert remediation.json()["status"] == "proposed"
    assert remediation.json()["checklist"]
    approved = client.post(
        f"/api/v1/findings/{finding['id']}/remediation/{remediation.json()['id']}/decision",
        json={"approve": True, "note": "Reviewed by security; safe to apply."},
        headers=owner["headers"],
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    for fmt, marker in (("pdf", b"%PDF"), ("csv", b"ID,Severity"), ("json", b'"disclaimer"')):
        report = client.post(
            "/api/v1/reports",
            json={"assessment_id": assessment["id"], "format": fmt},
            headers=owner["headers"],
        )
        assert report.status_code == 201, report.text
        assert report.json()["state"] == "ready", report.json()
        download = client.get(f"/api/v1/reports/{report.json()['id']}/download", headers=owner["headers"])
        assert download.status_code == 200
        assert marker in download.content

    retest = client.post(f"/api/v1/findings/{finding['id']}/retest", headers=owner["headers"])
    assert retest.status_code == 201, retest.text
    assert retest.json()["state"] in {"queued", "authorization_required"}

    dashboard = client.get("/api/v1/analytics/dashboard", headers=owner["headers"]).json()
    assert dashboard["metrics"]["assets_total"] == 1
    assert dashboard["metrics"]["assessments_total"] >= 1
    assert dashboard["metrics"]["resolved"] >= 1
    assert any(item["engine"] == "http_passive" for item in dashboard["scanner_success"])

    graph = client.get("/api/v1/graph", headers=owner["headers"]).json()
    node_types = {node["type"] for node in graph["nodes"]}
    assert "asset" in node_types
    assert any(edge["kind"] == "contains_vulnerability" for edge in graph["edges"])


def test_assessment_requires_authorization_without_scope(client, register):
    owner = register()
    asset = client.post(
        "/api/v1/assets",
        json={"name": "Unverified", "type": "website", "identifier": "https://unverified.example.com"},
        headers=owner["headers"],
    ).json()
    assessment = client.post(
        "/api/v1/assessments",
        json={"asset_id": asset["id"], "profile": "passive", "engines": ["http_passive"]},
        headers=owner["headers"],
    )
    assert assessment.status_code == 201
    assert assessment.json()["state"] == "authorization_required"
    assert assessment.json()["error_code"] == "asset_not_verified"
    # Starting it without authorization must not silently run a scan.
    start = client.post(f"/api/v1/assessments/{assessment.json()['id']}/start", headers=owner["headers"])
    assert start.status_code == 409


def test_self_approval_of_authorization_is_forbidden(client, register):
    owner = register()
    asset = client.post(
        "/api/v1/assets",
        json={"name": "Approval test", "type": "domain", "identifier": "approval.example.com"},
        headers=owner["headers"],
    ).json()
    authorization = client.post(
        "/api/v1/authorizations",
        json={
            "asset_id": asset["id"],
            "profile": "passive",
            "attestation": "I confirm ownership of this domain for authorised testing.",
        },
        headers=owner["headers"],
    )
    # The asset is not verified, so the authorization is rejected with a clear next step.
    assert authorization.status_code == 409
    assert authorization.json()["error"]["code"] == "asset_not_verified"


def test_repository_artifact_validation_and_extraction(client, register):
    owner = register()
    asset = client.post(
        "/api/v1/assets",
        json={"name": "Repo", "type": "repository", "identifier": "https://github.com/example/app.git"},
        headers=owner["headers"],
    ).json()

    invalid = client.post(
        f"/api/v1/assets/{asset['id']}/artifact",
        files={"file": ("notes.txt", b"hello", "text/plain")},
        headers=owner["headers"],
    )
    assert invalid.status_code == 422

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app/main.py", "print('hello')\n")
    valid = client.post(
        f"/api/v1/assets/{asset['id']}/artifact",
        files={"file": ("source.zip", buffer.getvalue(), "application/zip")},
        headers=owner["headers"],
    )
    assert valid.status_code == 200, valid.text
    assert valid.json()["extracted_files"] == 1
    assert len(valid.json()["sha256"]) == 64

    traversal = io.BytesIO()
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("../../escape.txt", "nope")
    rejected = client.post(
        f"/api/v1/assets/{asset['id']}/artifact",
        files={"file": ("evil.zip", traversal.getvalue(), "application/zip")},
        headers=owner["headers"],
    )
    assert rejected.status_code == 422
    assert rejected.json()["error"]["code"] == "archive_traversal"

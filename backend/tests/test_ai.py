"""AI assistant grounding, fallback behaviour and evaluation metrics."""
from __future__ import annotations


def test_assistant_without_findings_does_not_fabricate(client, register):
    owner = register()
    response = client.post(
        "/api/v1/ai/assistant",
        json={"question": "Summarize my project's security posture."},
        headers=owner["headers"],
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["fallback"] is True
    assert body["provider"] == "deterministic"
    assert "No findings are recorded" in body["answer"]
    assert body["confidence"] <= 0.6
    lower = body["answer"].lower()
    assert "critical 0" in lower or "critical: 0" in lower


def test_assistant_grounds_answers_in_findings(client, assessment_factory):
    ctx = assessment_factory()
    response = client.post(
        "/api/v1/ai/assistant",
        json={"question": "Which issues should be fixed first?"},
        headers=ctx["owner"]["headers"],
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["grounded"] is True
    assert body["evidence_refs"], body
    assert body["evidence_refs"][0].startswith("F-")
    assert "not an official CVSS" in body["answer"]

    finding_id = client.get("/api/v1/findings", headers=ctx["owner"]["headers"]).json()["items"][0]["id"]
    explain = client.post(
        "/api/v1/ai/assistant",
        json={"question": "Explain this vulnerability and why it matters.", "finding_id": finding_id},
        headers=ctx["owner"]["headers"],
    )
    assert explain.status_code == 200
    explained = explain.json()
    assert "What was observed" in explained["answer"]
    assert explained["evidence_refs"] == [f"F-{finding_id[:8]}"]


def test_assistant_rejects_foreign_finding(client, register):
    first = register()
    second = register()
    response = client.post(
        "/api/v1/ai/assistant",
        json={"question": "Explain this finding", "finding_id": "00000000-0000-0000-0000-000000000000"},
        headers=second["headers"],
    )
    assert response.status_code == 404


def test_ai_evaluation_metrics_are_measured(client, register):
    owner = register()
    response = client.get("/api/v1/ai/evaluation", headers=owner["headers"])
    assert response.status_code == 200, response.text
    metrics = response.json()
    assert metrics["dataset_size"] >= 20
    assert metrics["classification"]["accuracy"] >= 0.9
    assert metrics["deduplication"]["f1"] >= 0.9
    assert metrics["classification"]["samples"] >= 20
    assert any("curated labelled dataset" in note for note in metrics["notes"])

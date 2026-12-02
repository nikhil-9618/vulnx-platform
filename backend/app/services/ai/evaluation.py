"""Offline evaluation of AI modules against a curated labelled dataset."""
from __future__ import annotations

import json
from collections import defaultdict
from itertools import combinations
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Remediation
from app.schemas import AiEvalOut
from app.services.ai.classification import classify_text
from app.services.findings import finding_identity, fingerprint

DATASET_PATH = Path(__file__).resolve().parents[4] / "ai-engine" / "evaluation" / "dataset.jsonl"


def load_dataset() -> list[dict]:
    if not DATASET_PATH.exists():
        return []
    rows = []
    for line in DATASET_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            rows.append(json.loads(line))
    return rows


def _prf(true_positive: int, false_positive: int, false_negative: int) -> dict[str, float]:
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def evaluate(db: Session) -> AiEvalOut:
    rows = load_dataset()
    classification_rows = [r for r in rows if r.get("kind") == "classification"]
    duplicate_rows = [r for r in rows if r.get("kind") == "duplicate"]

    correct = 0
    per_class_tp: dict[str, int] = defaultdict(int)
    per_class_fp: dict[str, int] = defaultdict(int)
    per_class_fn: dict[str, int] = defaultdict(int)
    uncertain = 0
    false_positive_claims = 0
    for row in classification_rows:
        expected = row.get("expected_cwe")
        result = classify_text(row.get("text", ""))
        if result.needs_human_review:
            uncertain += 1
        if result.cwe_id == expected:
            correct += 1
            if expected:
                per_class_tp[expected] += 1
        else:
            if result.cwe_id:
                per_class_fp[result.cwe_id] += 1
                if expected is None:
                    false_positive_claims += 1
            if expected:
                per_class_fn[expected] += 1
    accuracy = correct / len(classification_rows) if classification_rows else 0.0
    macro = {"precision": 0.0, "recall": 0.0, "f1": 0.0}
    labels = set(per_class_tp) | set(per_class_fp) | set(per_class_fn)
    if labels:
        metrics = [_prf(per_class_tp[label], per_class_fp[label], per_class_fn[label]) for label in labels]
        for key in macro:
            macro[key] = round(sum(metric[key] for metric in metrics) / len(metrics), 3)
    negatives = [row for row in classification_rows if row.get("expected_cwe") is None]
    fpr = false_positive_claims / len(negatives) if negatives else 0.0
    classification_metrics = {
        "accuracy": round(accuracy, 3),
        **macro,
        "false_positive_rate": round(fpr, 3),
        "human_review_flagged_rate": round(uncertain / len(classification_rows), 3) if classification_rows else 0.0,
        "samples": float(len(classification_rows)),
    }

    predicted_pairs: set[tuple[int, int]] = set()
    actual_pairs: set[tuple[int, int]] = set()
    groups: dict[str, list[int]] = defaultdict(list)
    fingerprints: list[str] = []
    for index, row in enumerate(duplicate_rows):
        components = row.get("components", {})
        identity = finding_identity(
            asset_id=str(components.get("asset_id", "")),
            category=str(components.get("category", "")),
            cwe_id=components.get("cwe"),
            location=components.get("location"),
            parameter=components.get("parameter"),
            issue_key=str(components.get("issue", "")),
        )
        fingerprints.append(fingerprint(identity))
        groups[str(row.get("group"))].append(index)
    for i, j in combinations(range(len(duplicate_rows)), 2):
        if fingerprints[i] == fingerprints[j]:
            predicted_pairs.add((i, j))
        if duplicate_rows[i].get("group") == duplicate_rows[j].get("group"):
            actual_pairs.add((i, j))
    tp = len(predicted_pairs & actual_pairs)
    dedup_metrics = {
        **_prf(tp, len(predicted_pairs - actual_pairs), len(actual_pairs - predicted_pairs)),
        "labelled_pairs": float(len(actual_pairs)),
        "predicted_pairs": float(len(predicted_pairs)),
    }

    approved = db.execute(select(func.count(Remediation.id)).where(Remediation.status == "approved")).scalar_one()
    rejected = db.execute(select(func.count(Remediation.id)).where(Remediation.status == "rejected")).scalar_one()
    total = int(approved) + int(rejected)
    acceptance = {
        "approved": float(approved),
        "rejected": float(rejected),
        "human_acceptance_rate": round(int(approved) / total, 3) if total else 0.0,
        "sample_sufficient": 1.0 if total >= 20 else 0.0,
    }

    notes = [
        "Classification and deduplication metrics are computed on a curated labelled dataset bundled with the repository.",
        "They measure the deterministic baseline modules used when no external model is configured.",
        "Remediation acceptance is measured from persisted reviewer decisions; treat small samples as directional only.",
        f"Dataset: {DATASET_PATH.name if DATASET_PATH.exists() else 'missing'} ({len(classification_rows)} classification, {len(duplicate_rows)} duplication rows).",
    ]
    return AiEvalOut(
        dataset_size=len(rows),
        classification=classification_metrics,
        deduplication=dedup_metrics,
        remediation_acceptance=acceptance,
        notes=notes,
    )

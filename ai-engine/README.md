# VulnX AI engine

The production AI modules live in `backend/app/services/ai/` so they share the
authorization, evidence and audit boundary with the findings they describe:

| Module | Path | Purpose |
| --- | --- | --- |
| Classification | `backend/app/services/ai/classification.py` | Deterministic CWE/category normalization with confidence and human-review flags |
| Deduplication | `backend/app/services/findings.py` | Structural fingerprints; titles alone never merge findings |
| Prioritization | `backend/app/services/risk.py` | Contextual, explainable priority — explicitly not CVSS |
| Assistant | `backend/app/services/ai/assistant.py` | Evidence-grounded answers, tool-less JSON LLM calls, prompt-injection fencing |
| Remediation | `backend/app/services/ai/remediation.py` | Root cause, guidance, code example, tests, checklist; requires approval |
| Evaluation | `backend/app/services/ai/evaluation.py` | Labelled-dataset metrics served at `GET /api/v1/ai/evaluation` |

This directory keeps the evaluation corpus and an offline runner so model or rule
changes can be measured before deployment.

## Run the offline evaluation

```sh
cd backend
VULNX_AI_PROVIDER=disabled ../.venv/bin/python ../ai-engine/evaluation/run.py
```

The runner uses the deterministic classifier, so it is reproducible without an LLM
provider. Its metrics describe the labelled dataset only; they are not a claim of
production accuracy.

## Labelled dataset

`evaluation/dataset.jsonl` contains classification and duplicate-detection rows:

```json
{"kind": "classification", "text": "...", "expected_cwe": "CWE-79"}
{"kind": "duplicate", "a": {...}, "b": {...}, "expected_duplicate": true}
```

Add rows for new engines or vulnerability classes and re-run both the harness and
the backend test suite.

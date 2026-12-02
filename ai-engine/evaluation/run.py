#!/usr/bin/env python3
"""Offline AI evaluation harness.

Run from the backend directory so the application package is importable:
    cd backend && ../.venv/bin/python ../ai-engine/evaluation/run.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.core.db import SessionLocal  # noqa: E402
from app.services.ai.evaluation import evaluate, load_dataset  # noqa: E402


def main() -> int:
    rows = load_dataset()
    print(f"dataset rows: {len(rows)}")
    with SessionLocal() as db:
        metrics = evaluate(db)
    print(json.dumps(metrics.model_dump(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

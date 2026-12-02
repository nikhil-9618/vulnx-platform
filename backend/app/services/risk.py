"""Contextual risk prioritization.

This is VulnX's own prioritization score, NOT an official CVSS score. The original
CVSS value and scanner severity are always preserved and shown separately.
"""
from __future__ import annotations

from app.core.constants import CRITICALITY_WEIGHT, ENV_EXPOSURE, SEVERITY_WEIGHT, Criticality, Environment, Severity

DATA_WEIGHT = {"restricted": 1.0, "confidential": 0.9, "internal": 0.7, "public": 0.45}
EXPLOIT_BONUS = {"known_exploited": 12.0, "public_exploit": 8.0, "proof_of_concept": 4.0}


def _severity(value: str) -> Severity:
    try:
        return Severity(value)
    except ValueError:
        return Severity.MEDIUM


def _criticality(value: str) -> Criticality:
    try:
        return Criticality(value)
    except ValueError:
        return Criticality.MEDIUM


def _environment(value: str) -> Environment:
    try:
        return Environment(value)
    except ValueError:
        return Environment.PRODUCTION


def prioritize(
    *,
    severity: str,
    confidence: float,
    cvss_score: float | None,
    asset_criticality: str,
    asset_environment: str,
    data_classification: str,
    exploit_evidence: str | None = None,
) -> tuple[float, str, dict, str]:
    sev = _severity(severity)
    crit = _criticality(asset_criticality)
    env = _environment(asset_environment)
    sev_weight = SEVERITY_WEIGHT[sev]
    base_10 = (cvss_score if isinstance(cvss_score, (int, float)) else min(10.0, sev_weight)) or 1.0
    base = 0.45 * sev_weight + 0.55 * float(base_10)
    confidence_factor = max(0.5, min(1.0, 0.55 + 0.45 * float(confidence)))
    exposure = (
        ENV_EXPOSURE[env]
        * CRITICALITY_WEIGHT[crit]
        * DATA_WEIGHT.get(data_classification, 0.7)
    )
    bonus = EXPLOIT_BONUS.get(exploit_evidence or "", 0.0)
    score = min(100.0, round((base * 10.0 * (0.55 + 0.45 * exposure) + bonus) * confidence_factor, 1))
    if score >= 75:
        priority = "immediate"
    elif score >= 55:
        priority = "high"
    elif score >= 35:
        priority = "medium"
    else:
        priority = "low"

    factors = {
        "scanner_severity": sev.value,
        "cvss_score": cvss_score,
        "confidence": round(float(confidence), 2),
        "asset_criticality": crit.value,
        "asset_environment": env.value,
        "data_classification": data_classification,
        "exposure_multiplier": round(exposure, 2),
        "exploit_evidence": exploit_evidence or "none",
        "exploit_bonus": bonus,
        "score_is_cvss": False,
        "algorithm": "vulnx-contextual-v1",
    }
    explanation = (
        f"VulnX contextual score {score}/100 ({priority}). "
        f"Scanner severity {sev.value}"
        + (f", CVSS {cvss_score}" if isinstance(cvss_score, (int, float)) else ", no CVSS published")
        + f", confidence {float(confidence):.0%}. "
        f"Asset is {env.value} with {crit.value} business criticality and {data_classification} data. "
        f"Exposure multiplier {exposure:.2f}"
        + (f", exploit evidence: {exploit_evidence}" if exploit_evidence and exploit_evidence != "none" else "")
        + ". This is a VulnX prioritization score, not an official CVSS score."
    )
    return score, priority, factors, explanation

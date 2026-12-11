"""Deterministic severity / risk assessment.

The AI never selects the severity value.  Severity is scored from explicit,
telemetry-derived factors (confirmed vs suspected status, privilege, critical
assets, malware execution, persistence, C2-confidence, lateral movement, data
exposure, business impact) moderated by overall confidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_CONF_RANK = {"LOW": 0.6, "MEDIUM": 0.85, "HIGH": 1.0}

_FACTOR_DEFS: list[tuple[str, str, float]] = [
    ("confirmed_compromise", "compromise confirmed by evidence", 25.0),
    ("suspected_compromise", "strong suspicion of compromise (analyst review pending)", 12.0),
    ("privileged_account", "privileged / administrative account involved", 10.0),
    ("critical_asset", "critical asset involved", 10.0),
    ("malware_execution", "malware or credential-dumping execution confirmed", 15.0),
    ("persistence", "persistence mechanism evidence present", 10.0),
    ("c2_high_conf", "command-and-control with HIGH confidence", 12.0),
    ("c2_candidate", "possible command-and-control (candidate)", 4.0),
    ("lateral_movement", "lateral-movement behavior evidence present", 15.0),
    ("confirmed_data_exposure", "data exposure confirmed by evidence", 20.0),
    ("large_transfer", "large outbound transfer observed (exfiltration not confirmed)", 6.0),
    ("business_medium", "medium business impact", 5.0),
    ("business_high", "high business impact", 10.0),
]

_BUCKETS = [
    (60.0, "CRITICAL"),
    (40.0, "HIGH"),
    (20.0, "MEDIUM"),
    (0.0, "LOW"),
]


@dataclass
class SeverityAssessment:
    severity: str = "LOW"
    score: float = 0.0
    factors: list[dict[str, Any]] = field(default_factory=list)
    confidence_applied: str = "LOW"

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "score": round(self.score, 2),
            "confidence_applied": self.confidence_applied,
            "factors": list(self.factors),
        }


def assess_severity(factors: dict[str, Any], confidence: str = "MEDIUM") -> SeverityAssessment:
    """Score severity from the supplied boolean/string factor set.

    Recognized factor keys (booleans unless noted):
      confirmed_compromise, suspected_compromise, privileged_account,
      critical_asset, malware_execution, persistence, c2_high_conf,
      c2_candidate, lateral_movement, confirmed_data_exposure,
      large_transfer, business_medium, business_high
    """
    raw = 0.0
    used: list[dict[str, Any]] = []
    for key, label, weight in _FACTOR_DEFS:
        flag = bool(factors.get(key))
        if flag:
            raw += weight
            used.append({"factor": key, "label": label, "weight": weight, "counted": True})
        else:
            used.append({"factor": key, "label": label, "weight": weight, "counted": False})

    multiplier = _CONF_RANK.get(confidence, 0.85)
    score = raw * multiplier

    severity = "LOW"
    for threshold, label in _BUCKETS:
        if score >= threshold:
            severity = label
            break

    return SeverityAssessment(
        severity=severity,
        score=score,
        factors=used,
        confidence_applied=confidence,
    )


SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

__all__ = ["SeverityAssessment", "assess_severity", "SEVERITY_LEVELS"]
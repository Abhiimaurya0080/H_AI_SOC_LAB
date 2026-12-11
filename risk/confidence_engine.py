"""Confidence engine: evidence-based confidence for conclusions.

The AI does not choose confidence values.  Confidence is derived from:

- evidence strength (how many / how structured the supporting evidence is)
- correlation strength (is the conclusion backed by a correlation structure)
- threat-intelligence support (malicious TI + internal evidence present)
- detection reliability (confidence of the deterministic detections involved)
- uncertainty (explicit unknowns must lower confidence, never raise it)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

LEVELS = ("LOW", "MEDIUM", "HIGH")
_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
_LABEL = {1: "LOW", 2: "MEDIUM", 3: "HIGH"}


@dataclass
class ConfidenceAssessment:
    level: str = "LOW"
    score: float = 0.0
    evidence_strength: str = "LOW"
    correlation_strength: str = "LOW"
    ti_support: str = "none"
    detection_reliability: str = "LOW"
    uncertainty: int = 0
    reasons: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidence": self.level,
            "score": round(self.score, 2),
            "evidence_strength": self.evidence_strength,
            "correlation_strength": self.correlation_strength,
            "threat_intel_support": self.ti_support,
            "detection_reliability": self.detection_reliability,
            "uncertainty_count": self.uncertainty,
            "reasons": list(self.reasons),
            "unknowns": list(self.unknowns),
        }


def assess_confidence(
    detection_confidences: list[str] | None = None,
    correlation_supported: bool = False,
    correlation_confidences: list[str] | None = None,
    ti_support: str = "none",
    corroborating_evidence: int = 0,
    unknowns: list[str] | None = None,
    evidence_count: int = 0,
) -> ConfidenceAssessment:
    """Compute a LOW/MEDIUM/HIGH confidence with a written justification.

    ``ti_support`` accepts one of:
      - "none"                    - no threat intel available
      - "clean"                   - TI present but not malicious
      - "positive"                - TI malicious, no internal evidence tie
      - "positive_internal"       - TI malicious AND internal evidence ties in

    Any uncertainty listed in ``unknowns`` reduces the score.
    """
    detection_confidences = [c for c in (detection_confidences or []) if c]
    correlation_confidences = [c for c in (correlation_confidences or []) if c]
    unknowns = list(unknowns or [])

    det_rank = max([_RANK.get(c, 1) for c in detection_confidences] or [1])
    base = det_rank
    if correlation_supported and correlation_confidences:
        base = max(base, max(_RANK.get(c, 1) for c in correlation_confidences))

    # evidence strength
    ev_strength = "LOW"
    if evidence_count >= 4:
        ev_strength = "HIGH"
    elif evidence_count >= 2:
        ev_strength = "MEDIUM"

    # correlation strength
    corr_strength = "LOW"
    if correlation_supported:
        corr_strength = _LABEL[max(_RANK.get(c, 1) for c in correlation_confidences)] \
            if correlation_confidences else "LOW"

    # detection reliability
    rel = _LABEL[det_rank]

    score = float(base)
    reasons: list[str] = []

    if det_rank == 3:
        reasons.append("deterministic detection(s) report HIGH confidence")
    elif det_rank == 2:
        reasons.append("deterministic detection(s) report MEDIUM confidence")
    elif detection_confidences:
        reasons.append("deterministic detection(s) report LOW confidence")
    else:
        reasons.append("no independent deterministic detection backs this finding directly")

    if correlation_supported:
        if correlation_confidences:
            cs = _LABEL[max(_RANK.get(c, 1) for c in correlation_confidences)]
            reasons.append(f"finding is backed by a correlation rated {cs}")
        else:
            reasons.append("finding is backed by a correlation of detections")

    if evidence_count >= 4:
        score += 0.5
        reasons.append(f"{evidence_count} evidence items support the finding")
    elif evidence_count >= 2:
        score += 0.25
        reasons.append(f"{evidence_count} evidence items support the finding")
    else:
        reasons.append("very little evidence directly supports the finding")

    if correlation_supported:
        score += 0.5
    else:
        reasons.append("finding is not backed by a correlation")

    if corroborating_evidence:
        score += min(0.5, 0.25 * corroborating_evidence)
        reasons.append(f"{corroborating_evidence} independent corroborating indicator(s)")

    if ti_support == "positive_internal":
        score += 0.75
        reasons.append("threat intelligence flags an IOC and internal evidence ties it in")
    elif ti_support == "positive":
        score += 0.25
        reasons.append("threat intelligence flags an IOC, but no internal evidence tie")
    elif ti_support == "clean":
        reasons.append("threat intelligence is available but reports no maliciousness")
    else:
        reasons.append("no threat-intelligence support (or intelligence unavailable)")

    for unknown in unknowns:
        score -= 0.25
    if unknowns:
        reasons.append(f"{len(unknowns)} unknown factor(s) capped confidence")

    score = max(1.0, min(3.0, score))
    if score >= 2.5:
        level = "HIGH"
    elif score >= 1.5:
        level = "MEDIUM"
    else:
        level = "LOW"

    return ConfidenceAssessment(
        level=level,
        score=score,
        evidence_strength=ev_strength,
        correlation_strength=corr_strength,
        ti_support=ti_support,
        detection_reliability=rel,
        uncertainty=len(unknowns),
        reasons=reasons,
        unknowns=unknowns,
    )


def assess_correlation_confidence(correlation, store, ioc_analyses: list[Any],
                                  detections: list[Any] | None = None) -> ConfidenceAssessment:
    """Assess confidence for one correlation (a major conclusion)."""
    eids = list(dict.fromkeys(correlation.evidence_ids or []))
    items = store.get_many(eids)
    unknowns = list(correlation.metadata.get("unknowns") or [])

    # deterministic detection reliability backing this correlation
    det_conf = []
    if detections:
        wanted = set(correlation.related_detections)
        for d in detections:
            if d.detection_id in wanted:
                det_conf.append(d.confidence)

    # threat-intelligence support tied ONLY to this correlation's evidence
    ioc_support = "none"
    for ioc in ioc_analyses:
        if not ioc.ti_malicious:
            continue
        if set(ioc.internal_evidence) & set(eids):
            ioc_support = "positive_internal"
            break

    # missing telemetry quality penalties
    all_timestamps = [i.timestamp for i in items]
    if not any(all_timestamps):
        unknowns.append("timestamps unavailable in telemetry")
    elif len(all_timestamps) != sum(1 for t in all_timestamps if t):
        unknowns.append("some timestamps unavailable in telemetry")

    return assess_confidence(
        detection_confidences=det_conf,
        correlation_confidences=[correlation.confidence],
        correlation_supported=True,
        ti_support=ioc_support,
        unknowns=unknowns,
        evidence_count=len(items),
    )


def evidence_quality_unknowns(items: list[Any]) -> list[str]:
    """Enumerate honest 'we do not know' statements from an evidence set."""
    unknowns: list[str] = []
    if not any(i.timestamp for i in items):
        unknowns.append("precise timestamps are not present in the telemetry")
    if not any(i.process for i in items):
        unknowns.append("the originating process is unknown")
    if not any(i.command_line for i in items):
        unknowns.append("command-line arguments are not available")
    return unknowns


__all__ = ["ConfidenceAssessment", "assess_confidence", "assess_correlation_confidence",
           "evidence_quality_unknowns"]
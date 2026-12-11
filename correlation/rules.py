"""Correlation rules.

Correlations are produced ONLY from evidence and already-detected findings.
The AI never invents these relationships.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from detection import DetectionResult
from detection.rules import assess_c2, is_public_ip
from evidence import EvidenceItem


@dataclass
class CorrelationResult:
    correlation_id: str
    correlation_name: str
    evidence_ids: list[str]
    related_detections: list[str]
    conclusion: str
    confidence: str
    reasoning: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "correlation_name": self.correlation_name,
            "evidence_ids": list(self.evidence_ids),
            "related_detections": list(self.related_detections),
            "conclusion": self.conclusion,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "metadata": dict(self.metadata),
        }


CorrelationInput = dict[str, Any]

# ---------------------------------------------------------------------------
# 1. Brute force -> account compromise
# ---------------------------------------------------------------------------
def correlate_brute_force_compromise(evidences, detections) -> Optional[CorrelationResult]:
    brute = _by_rule(detections, "BRUTE_FORCE_AUTH")
    success = _by_rule(detections, "SUCCESS_AFTER_FAILURES")
    if not brute or not success:
        return None
    eids = _join_evidence(brute, success)
    reasoning = (
        f"Detection {brute.detection_id} found repeated authentication failures "
        f"while detection {success.detection_id} found a successful login after those failures. "
        "The combination is consistent with a brute-force attempt that succeeded; "
        "account compromise is possible, not confirmed."
    )
    return CorrelationResult(
        correlation_id="",
        correlation_name="Possible brute-force followed by account compromise",
        evidence_ids=eids,
        related_detections=[brute.detection_id, success.detection_id],
        conclusion="Repeated authentication failures followed by a successful login indicate a "
                   "possible brute-force account compromise. Requires analyst review to confirm.",
        confidence=_max_conf(brute.confidence, success.confidence),
        reasoning=reasoning,
        metadata={"accounts": sorted({e.username for e in _evidence_by(evidences, eids) if e.username})},
    )


# ---------------------------------------------------------------------------
# 2. Post-compromise activity
# ---------------------------------------------------------------------------
def correlate_post_compromise(evidences, detections) -> Optional[CorrelationResult]:
    encoded = _by_rule(detections, "ENCODED_POWERSHELL")
    proc = _by_rule(detections, "SUSPICIOUS_PROCESS")
    cred = _by_rule(detections, "CREDENTIAL_DUMP")
    if not encoded:
        return None
    if not (proc or cred):
        return None
    has_outbound = any(
        is_public_ip(e.destination_ip) or e.event_type == "outbound_beacon"
        for e in evidences
    )
    if not has_outbound:
        return None
    related = [encoded.detection_id]
    if proc:
        related.append(proc.detection_id)
    if cred:
        related.append(cred.detection_id)
    all_dets = [d for d in (encoded, proc, cred) if d]
    eids = _join_evidence(*all_dets)
    reasoning = (
        "Encoded/suspicious scripting combined with another suspicious process or credential tool "
        "reference, followed by outbound network activity, is consistent with post-compromise "
        "activity. Each step remains a candidate until execution is independently confirmed."
    )
    return CorrelationResult(
        correlation_id="",
        correlation_name="Possible post-compromise activity",
        evidence_ids=eids,
        related_detections=sorted(set(related)),
        conclusion="Sequence of encoded scripting / credential-tool reference plus outbound "
                   "communication is consistent with post-compromise activity; not confirmed.",
        confidence=_max_conf(*(d.confidence for d in all_dets)),
        reasoning=reasoning,
        metadata={"encrypted_outbound": True},
    )


# ---------------------------------------------------------------------------
# 3. Possible C2 beaconing
# ---------------------------------------------------------------------------
def correlate_c2(evidences, detections) -> Optional[CorrelationResult]:
    c2 = _by_rule(detections, "POSSIBLE_C2")
    ext = _by_rule(detections, "SUSPICIOUS_EXTERNAL_DEST")
    proc = _by_rule(detections, "SUSPICIOUS_PROCESS")
    if not c2:
        return None
    related = [c2.detection_id]
    if ext:
        related.append(ext.detection_id)
    if proc:
        related.append(proc.detection_id)

    beacon_evidence = [e for e in evidences
                       if e.event_type == "outbound_beacon" or e.metadata.get("beacon_interval_seconds")]
    base_assess = assess_c2(beacon_evidence, ti_by_ioc=None)
    proc_explanation = (getattr(proc, "explanation", "") or proc.metadata.get("explanation", "")) if proc else ""
    reasoning = (
        "Periodic outbound connections were observed"
        + (f" from a suspicious process ({proc_explanation})" if proc else "")
        + (f" to external destinations ({ext.detection_name if ext else 'external network'})."
           if ext else ".")
        + " C2 is a candidate conclusion; packet-level or destination-reputation evidence is "
        "required for confirmation."
    )
    conf = "MEDIUM" if base_assess.confidence == "HIGH" else base_assess.confidence
    return CorrelationResult(
        correlation_id="",
        correlation_name="Possible C2 beaconing",
        evidence_ids=list(dict.fromkeys(c2.evidence_ids + (ext.evidence_ids if ext else []))),
        related_detections=sorted(set(related)),
        conclusion="Periodic outbound traffic from a suspicious process to an external destination "
                   "is a C2 candidate. Confidence is provisional until additional telemetry is reviewed.",
        confidence=conf,
        reasoning="; ".join(base_assess.reasons) + " " + reasoning,
        metadata={"c2_factors": base_assess.reasons, "unknowns": base_assess.unknowns},
    )


# ---------------------------------------------------------------------------
# 4. Suspected data exfiltration (candidate only)
# ---------------------------------------------------------------------------
def correlate_exfiltration(evidences, detections) -> Optional[CorrelationResult]:
    large = _by_rule(detections, "LARGE_OUTBOUND")
    ext = _by_rule(detections, "SUSPICIOUS_EXTERNAL_DEST")
    c2 = _by_rule(detections, "POSSIBLE_C2")
    proc = _by_rule(detections, "SUSPICIOUS_PROCESS")
    if not large:
        return None
    related = [large.detection_id]
    if ext:
        related.append(ext.detection_id)
    if c2:
        related.append(c2.detection_id)
    if proc:
        related.append(proc.detection_id)
    eids = _join_evidence(large, ext) if ext else list(large.evidence_ids)
    reasoning = (
        "A large outbound data transfer was observed to an external destination. "
        "Without source-process/user attribution, data classification, matching files, or a "
        "baseline deviation the transfer is classified as a large transfer, NOT confirmed "
        "exfiltration."
    )
    return CorrelationResult(
        correlation_id="",
        correlation_name="Possible data exfiltration activity",
        evidence_ids=eids,
        related_detections=sorted(set(related)),
        conclusion="Large outbound transfer to an external destination observed; data exfiltration "
                   "is not confirmed on available evidence.",
        confidence=_max_conf(large.confidence, ext.confidence if ext else large.confidence),
        reasoning=reasoning,
        metadata={"destinations": sorted({e.destination_ip for e in _evidence_by(evidences, eids) if e.destination_ip})},
    )


ALL_CORRELATIONS: list[Callable] = [
    correlate_brute_force_compromise,
    correlate_post_compromise,
    correlate_c2,
    correlate_exfiltration,
]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _by_rule(detections, rule_id: str) -> Optional[DetectionResult]:
    for d in detections:
        if d.rule_id == rule_id:
            return d
    return None


def _join_evidence(*detections) -> list[str]:
    eids: list[str] = []
    seen: set[str] = set()
    for d in detections:
        for e in d.evidence_ids:
            if e not in seen:
                seen.add(e)
                eids.append(e)
    return eids


def _evidence_by(evidences, eids):
    by_id = {e.evidence_id: e for e in evidences}
    return [by_id[e] for e in eids if e in by_id]


def _max_conf(*confs) -> str:
    rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    ranked = [rank.get(c, 0) for c in confs]
    if not ranked:
        return "LOW"
    best = max(ranked)
    return {0: "LOW", 1: "MEDIUM", 2: "HIGH"}[best]


__all__ = [
    "CorrelationResult",
    "correlate_brute_force_compromise",
    "correlate_post_compromise",
    "correlate_c2",
    "correlate_exfiltration",
    "ALL_CORRELATIONS",
]
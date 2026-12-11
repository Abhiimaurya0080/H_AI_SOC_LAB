"""Correlation engine: combine detections/evidence into incident hypotheses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

from detection import DetectionResult
from evidence import EvidenceItem, EvidenceStore

from .rules import (
    ALL_CORRELATIONS,
    CorrelationResult,
)


@dataclass
class CorrelationEngine:
    rules: list[Callable] = field(default_factory=lambda: list(ALL_CORRELATIONS))
    _next_id: int = field(default=0, init=False)

    def _assign_id(self) -> str:
        self._next_id += 1
        return f"C{self._next_id:03d}"

    def run(self, store: EvidenceStore, detections: list[DetectionResult]) -> list[CorrelationResult]:
        evidences = store.items()
        results: list[CorrelationResult] = []
        valid_ids = {e.evidence_id for e in evidences}
        valid_dets = {d.detection_id for d in detections}
        for rule in self.rules:
            corr = rule(evidences, detections)
            if corr is None:
                continue
            corr.evidence_ids = list(dict.fromkeys(
                eid for eid in corr.evidence_ids if eid in valid_ids))
            corr.related_detections = list(dict.fromkeys(
                d for d in corr.related_detections if d in valid_dets))
            corr.correlation_id = self._assign_id()
            results.append(corr)
        return results


def to_dicts(results: Iterable[CorrelationResult]) -> list[dict[str, Any]]:
    return [r.to_dict() for r in results]


__all__ = ["CorrelationEngine", "CorrelationResult", "to_dicts"]
"""Detection engine: run rules over evidence and produce detections."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from evidence import EvidenceStore
from .rules import ALL_RULES, DetectionMatch, DetectionResult, Rule


@dataclass
class DetectionEngine:
    rules: list[Rule] = field(default_factory=lambda: list(ALL_RULES))
    _next_id: int = field(default=0, init=False)

    def _assign_id(self) -> str:
        self._next_id += 1
        return f"D{self._next_id:03d}"

    def run(self, store: EvidenceStore) -> list[DetectionResult]:
        """Run every rule against the evidence store.

        A rule yields at most one detection per invocation.  Evidence IDs are
        always checked against the store so a detection can never reference
        evidence that does not exist.
        """
        evidences = store.items()
        results: list[DetectionResult] = []
        for rule in self.rules:
            match = rule(evidences)
            if match is None:
                continue
            eids = [eid for eid in match.evidence_ids if store.get(eid) is not None]
            if not eids:
                continue
            results.append(DetectionResult(
                detection_id=self._assign_id(),
                detection_name=match.detection_name,
                evidence_ids=eids,
                severity_candidate=match.severity_candidate,
                confidence=match.confidence,
                explanation=match.explanation,
                status=match.status,
                rule_id=match.rule_id,
                metadata=match.metadata,
            ))
        return results


def to_dicts(results: Iterable[DetectionResult]) -> list[dict[str, Any]]:
    return [r.to_dict() for r in results]


__all__ = ["DetectionEngine", "DetectionResult", "to_dicts"]
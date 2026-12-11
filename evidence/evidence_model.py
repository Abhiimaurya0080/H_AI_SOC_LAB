"""Structured evidence model for the AI SOC Lab pipeline.

An :class:`EvidenceItem` is the atomic unit of security telemetry that the
detection and correlation engines operate on.  Evidence is derived ONLY from
input telemetry; the pipeline never fabricates evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

NOT_AVAILABLE = "Not available in telemetry"


@dataclass
class EvidenceItem:
    """A single piece of security-relevant telemetry.

    All attributes default to None / empty so that any missing field is
    reported as "Not available in telemetry" instead of being invented.
    The original log line is always preserved under ``raw_event``.
    """

    evidence_id: str = ""
    timestamp: Optional[str] = None
    event_type: str = ""
    log_source: str = ""
    source_ip: str = ""
    destination_ip: str = ""
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    username: str = ""
    hostname: str = ""
    process: str = ""
    command_line: str = ""
    event_id: Optional[int] = None
    raw_event: Any = None
    related_iocs: list[str] = field(default_factory=list)
    detection_rule: str = ""
    confidence: str = ""  # per-evidence confidence (LOW / MEDIUM / HIGH), from rules or analyst
    metadata: dict[str, Any] = field(default_factory=dict)  # normalized extras, telemetry-derived only

    # --- convenience helpers -------------------------------------------------

    def as_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "timestamp": self.timestamp if self.timestamp else NOT_AVAILABLE,
            "event_type": self.event_type or NOT_AVAILABLE,
            "log_source": self.log_source or NOT_AVAILABLE,
            "source_ip": self.source_ip or NOT_AVAILABLE,
            "destination_ip": self.destination_ip or NOT_AVAILABLE,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "username": self.username or NOT_AVAILABLE,
            "hostname": self.hostname or NOT_AVAILABLE,
            "process": self.process or NOT_AVAILABLE,
            "command_line": self.command_line or NOT_AVAILABLE,
            "event_id": self.event_id,
            "related_iocs": list(self.related_iocs),
            "detection_rule": self.detection_rule or NOT_AVAILABLE,
            "confidence": self.confidence or NOT_AVAILABLE,
            "metadata": dict(self.metadata),
            "raw_event": self.raw_event,
        }

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return (
            f"EvidenceItem({self.evidence_id!r}, {self.event_type!r}, "
            f"src={self.source_ip!r}, dst={self.destination_ip!r}, ts={self.timestamp!r})"
        )

    def matches(self, **criteria: Any) -> bool:
        """Return True when the item satisfies every supplied criterion.

        Criteria are matched case-insensitively on string fields.  A criterion
        of None / empty string never matches (not "available in telemetry").
        """
        for key, want in criteria.items():
            if want is None or (isinstance(want, str) and not want.strip()):
                continue
            got = getattr(self, key, None)
            if got is None:
                return False
            if isinstance(want, (list, tuple, set)):
                if not any(str(got).lower() == str(w).lower() for w in want):
                    return False
            elif isinstance(want, bool):
                if bool(got) is not want:
                    return False
            elif isinstance(want, (int, float)):
                try:
                    if float(got) != float(want):
                        return False
                except (TypeError, ValueError):
                    return False
            elif str(got).lower() != str(want).lower():
                return False
        return True

    def first_seen(self) -> str:
        return self.timestamp or ""


@dataclass
class EvidenceCollection:
    """A group of evidence items plus lightweight summary helpers."""

    items: list[EvidenceItem] = field(default_factory=list)

    def __iter__(self):
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, idx):
        return self.items[idx]

    def evidence_ids(self) -> list[str]:
        return [e.evidence_id for e in self.items]

    def count(self) -> int:
        return len(self.items)

    def sources(self) -> list[str]:
        return list({e.log_source for e in self.items if e.log_source})

    def event_types(self) -> list[str]:
        return list({e.event_type for e in self.items if e.event_type})

    def timeline(self):
        """Return items sorted by timestamp; untimed items sort last."""
        def key(item):
            return (item.timestamp or "", item.evidence_id)
        return sorted(self.items, key=key)


__all__ = ["EvidenceItem", "EvidenceCollection", "NOT_AVAILABLE"]
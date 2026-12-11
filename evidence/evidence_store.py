"""Evidence store: unique-ID assignment, indexing, and JSON persistence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .evidence_model import EvidenceCollection, EvidenceItem


class EvidenceStore:
    """Assigns sequential, unique evidence IDs (E001, E002, ...) and keeps
    lookup indexes over the collected evidence."""

    ID_FMT = "E{:03d}"

    def __init__(self) -> None:
        self._items: list[EvidenceItem] = []
        self._by_id: dict[str, EvidenceItem] = {}
        self._counter = 0
        self._id_set: set[str] = set()

    # -- construction ---------------------------------------------------------

    def add(self, item: EvidenceItem) -> EvidenceItem:
        """Insert an item, assigning E### if it does not already have an ID."""
        if not item.evidence_id:
            self._counter += 1
            item.evidence_id = self.ID_FMT.format(self._counter)
        if item.evidence_id in self._id_set:
            raise ValueError(f"Duplicate evidence id: {item.evidence_id}")
        self._id_set.add(item.evidence_id)
        self._items.append(item)
        self._by_id[item.evidence_id] = item
        return item

    def add_from_dict(self, data: dict[str, Any]) -> EvidenceItem:
        """Build an EvidenceItem from a dict made by :meth:`EvidenceItem.as_dict`."""
        raw = data.get("raw_event")
        item = EvidenceItem(
            evidence_id=data.get("evidence_id", ""),
            timestamp=data.get("timestamp"),
            event_type=data.get("event_type", ""),
            log_source=data.get("log_source", ""),
            source_ip=data.get("source_ip", ""),
            destination_ip=data.get("destination_ip", ""),
            source_port=_clean_int(data.get("source_port")),
            destination_port=_clean_int(data.get("destination_port")),
            username=data.get("username", ""),
            hostname=data.get("hostname", ""),
            process=data.get("process", ""),
            command_line=data.get("command_line", ""),
            event_id=_clean_int(data.get("event_id")),
            raw_event=raw,
            related_iocs=list(data.get("related_iocs") or []),
            detection_rule=data.get("detection_rule", ""),
            confidence=data.get("confidence", ""),
            metadata=dict(data.get("metadata") or {}),
        )
        return self.add(item)

    # -- access ---------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[EvidenceItem]:
        return iter(self._items)

    def __getitem__(self, idx) -> EvidenceItem:
        return self._items[idx]

    def items(self) -> list[EvidenceItem]:
        return list(self._items)

    def get(self, evidence_id: str) -> Optional[EvidenceItem]:
        return self._by_id.get(evidence_id)

    def get_many(self, evidence_ids: Iterable[str]) -> list[EvidenceItem]:
        out: list[EvidenceItem] = []
        for eid in evidence_ids:
            item = self._by_id.get(eid)
            if item is not None:
                out.append(item)
        return out

    def get_range(self, first: str, last: str) -> list[EvidenceItem]:
        """Return items whose ids fall within [first, last] inclusive.

        Supports the 'E001-E047' style references used in reports/tests.
        """
        lo, hi = _parse_range(first, last, self.ID_FMT)
        return [i for i in self._items if lo <= _id_number(i.evidence_id) <= hi]

    def filter(self, **criteria: Any) -> list[EvidenceItem]:
        return [e for e in self._items if e.matches(**criteria)]

    def collection(self) -> EvidenceCollection:
        return EvidenceCollection(items=self.items())

    # -- persistence ----------------------------------------------------------

    def to_dicts(self) -> list[dict[str, Any]]:
        return [e.as_dict() for e in self._items]

    def save(self, path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            for e in self._items:
                fh.write(json.dumps(e.as_dict(), default=str) + "\n")

    @classmethod
    def load(cls, path) -> "EvidenceStore":
        store = cls()
        with open(path, "r", encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                store.add_from_dict(json.loads(line))
        return store

    def next_id(self) -> int:
        return self._counter


def _parse_range(first: str, last: str, fmt: str) -> tuple[int, int]:
    lo = _id_number(first)
    hi = _id_number(last)
    if lo > hi:
        lo, hi = hi, lo
    return lo, hi


def _id_number(evidence_id: str) -> int:
    digits = "".join(ch for ch in str(evidence_id) if ch.isdigit())
    try:
        return int(digits or "0")
    except ValueError:
        return 0


def _clean_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


__all__ = ["EvidenceStore"]
"""Wazuh ingestion adapter: fetch alerts and preserve them as raw evidence.

The adapter is deliberately thin: it retrieves Wazuh documents and writes them
to ``data/raw/wazuh/wazuh_alerts_<YYYY-MM-DD>.jsonl`` with **one complete Wazuh
alert per line**, byte-for-byte as the indexer returned it (JSON only; the
document structure is never rewritten).

Raw evidence is append-only by default.  A second run on the same day adds new
lines to the same dated file instead of destroying the previous capture; passing
``overwrite=True`` is an explicit, opt-in decision.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

from .loader import write_jsonl
from .wazuh_client import (
    DEFAULT_AGENT_ID,
    DEFAULT_INDEX_PATTERN,
    DEFAULT_MINUTES,
    DEFAULT_SIZE,
    WazuhConfig,
    WazuhIndexClient,
    build_time_range,
    format_timestamp,
    parse_timestamp,
)

logger = logging.getLogger("wazuh_ingestor")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR_RELATIVE = Path("data") / "raw" / "wazuh"
FILE_PREFIX = "wazuh_alerts_"
FILE_SUFFIX = ".jsonl"

#: Evidence IDs for Wazuh-sourced evidence: WZ-E001, WZ-E002, ...
WAZUH_EVIDENCE_ID_FMT = "WZ-E{:03d}"


def wazuh_evidence_id(index: int) -> str:
    """Deterministic evidence ID: ``WZ-E001``, ``WZ-E002``, ..."""
    return WAZUH_EVIDENCE_ID_FMT.format(index)


def raw_filename(when: datetime) -> str:
    """Deterministic raw-capture filename for a capture date."""
    return f"{FILE_PREFIX}{when.strftime('%Y-%m-%d')}{FILE_SUFFIX}"


@dataclass
class WazuhIngestResult:
    """Outcome of one Wazuh ingestion run."""

    alerts: list[dict[str, Any]] = field(default_factory=list)
    raw_path: Optional[Path] = None
    fetched: int = 0
    written: int = 0
    appended: bool = False
    created: bool = False
    invalid: int = 0
    validation_warnings: list[str] = field(default_factory=list)
    agent_id: str = ""
    agent: dict[str, Any] = field(default_factory=dict)
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    size: int = DEFAULT_SIZE
    index_pattern: str = DEFAULT_INDEX_PATTERN
    query: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        name = self.agent.get("name") or "name not available in telemetry"
        return f"{self.agent_id} / {name}"

    @property
    def validated(self) -> int:
        """Documents that survived structural validation (see :func:`validate_alerts`)."""
        return len(self.alerts)

    @property
    def usable(self) -> int:
        """Validated documents that resolve a Windows event ID and can be typed."""
        return count_usable(self.alerts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "fetched": self.fetched,
            "written": self.written,
            "appended": self.appended,
            "created": self.created,
            "invalid": self.invalid,
            "validation_warnings": list(self.validation_warnings),
            "agent_id": self.agent_id,
            "agent": dict(self.agent),
            "window_start": self.window_start,
            "window_end": self.window_end,
            "size": self.size,
            "index_pattern": self.index_pattern,
            "raw_path": str(self.raw_path) if self.raw_path else None,
        }


def validate_alerts(alerts: Sequence[Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Split raw hits into usable documents and human-readable warnings.

    Validation never repairs or rewrites a document; unusable documents are
    reported so the analyst knows the count is lower than the hit count.
    """
    # Imported here, not at module scope: the Wazuh document helpers live in
    # normalization.wazuh_adapter, which already imports this package, so a
    # top-level import would be a circular import whenever `normalization` is
    # the first package loaded.
    from normalization.wazuh_adapter import is_wazuh_alert, windows_event_id

    valid: list[dict[str, Any]] = []
    warnings: list[str] = []
    for position, alert in enumerate(alerts):
        if not isinstance(alert, dict):
            warnings.append(f"hit {position}: not a JSON object ({type(alert).__name__})")
            continue
        if "timestamp" not in alert:
            warnings.append(f"hit {position}: no timestamp field")
        if "rule" in alert and not isinstance(alert.get("rule"), dict):
            warnings.append(f"hit {position}: 'rule' is not an object")
        # A Windows event whose ID cannot be located still normalizes, but it
        # degrades to a generic type and fires no detection. Saying so keeps a
        # parser mismatch from looking like a genuinely quiet period.
        if is_wazuh_alert(alert) and not windows_event_id(alert):
            warnings.append(f"hit {position}: no Windows event ID found "
                            f"(checked data.win.event_id, data.win.system.eventID and "
                            f"data.winlog.event_data.event_id) - the event will not be typed")
        valid.append(alert)
    if warnings:
        logger.warning("Wazuh alert validation flagged %d issue(s)", len(warnings))
    return valid, warnings


def count_usable(alerts: Sequence[dict[str, Any]]) -> int:
    """How many validated documents resolve a Windows event ID.

    Validation only *warns*; a document with an unrecognized decoder layout is
    still preserved and still becomes evidence, it simply cannot be typed and
    so cannot fire a rule. Reporting this count separately from the validated
    count is what keeps a parser mismatch from looking like a quiet period.
    """
    from normalization.wazuh_adapter import windows_event_id

    return sum(1 for alert in alerts if windows_event_id(alert))


class WazuhIngestor:
    """Retrieve Wazuh alerts and preserve them as raw JSONL evidence."""

    def __init__(self, client: Optional[WazuhIndexClient] = None,
                 config: Optional[WazuhConfig] = None,
                 raw_dir: Optional[Path] = None,
                 overwrite: bool = False,
                 session: Any = None) -> None:
        self.client = client or WazuhIndexClient(config=config, session=session)
        self.config = self.client.config
        self.raw_dir = Path(raw_dir) if raw_dir else (PROJECT_ROOT / RAW_DIR_RELATIVE)
        self.overwrite = bool(overwrite)

    # -- raw storage -----------------------------------------------------
    def raw_path_for(self, when: Optional[datetime] = None) -> Path:
        return self.raw_dir / raw_filename(when or datetime.now())

    def store_raw(self, alerts: Iterable[dict[str, Any]],
                  when: Optional[datetime] = None) -> tuple[Path, int, bool, bool]:
        """Write alerts as JSONL, one document per line.

        Returns ``(path, written, appended, created)``.  Previous evidence is
        never destroyed unless ``overwrite=True`` was passed to the constructor.
        """
        documents = list(alerts)
        path = self.raw_path_for(when)
        if not documents:
            logger.info("No Wazuh alerts to persist under %s", path)
            return path, 0, False, False

        if self.overwrite or not path.exists():
            write_jsonl(documents, path)
            return path, len(documents), False, True

        with open(path, "a", encoding="utf-8") as handle:
            for document in documents:
                handle.write(json.dumps(document, default=str) + "\n")
        return path, len(documents), True, False

    # -- ingestion -------------------------------------------------------
    def ingest(self, agent_id: Optional[str] = None,
               minutes: int = DEFAULT_MINUTES,
               size: int = DEFAULT_SIZE,
               level: Optional[int] = None,
               event_id: Optional[Any] = None,
               start: Optional[Any] = None,
               end: Optional[Any] = None,
               index: Optional[str] = None,
               resolve_agent: bool = True,
               when: Optional[datetime] = None) -> WazuhIngestResult:
        """Connect, fetch, validate and persist recent Wazuh alerts.

        ``agent_id=None`` (the default) adds no ``agent.id`` filter, so alerts
        from every agent in the window are ingested.
        """
        start_dt, end_dt = build_time_range(minutes=minutes, start=start, end=end)
        alerts = self.client.fetch_recent_alerts(
            agent_id=agent_id, minutes=minutes, size=size, level=level,
            event_id=event_id, start=start_dt, end=end_dt, index=index,
        )
        valid, warnings = validate_alerts(alerts)

        scope = "" if agent_id in (None, "") else str(agent_id)
        agent: dict[str, Any] = {"agent_id": agent_id}
        if resolve_agent and agent_id not in (None, ""):
            try:
                agent = self.client.resolve_agent(agent_id, window_minutes=minutes)
            except Exception as exc:  # noqa: BLE001 - identity is optional context
                logger.warning("Could not resolve Wazuh agent %s: %s", agent_id, type(exc).__name__)

        capture_time = when or _newest_timestamp(valid) or datetime.now()
        path, written, appended, created = self.store_raw(valid, when=capture_time)

        logger.info("Fetched %d Wazuh alert(s) for %s -> %s", len(valid),
                    f"agent {scope}" if scope else "all agents",
                    path if created else f"{path} (appended)")
        return WazuhIngestResult(
            alerts=valid,
            raw_path=path,
            # Hits returned by the Indexer, *before* validation dropped anything,
            # so that ``fetched``/``invalid``/``len(alerts)`` stay reconcilable.
            fetched=len(alerts),
            written=written,
            appended=appended,
            created=created,
            invalid=len(alerts) - len(valid),
            validation_warnings=warnings,
            agent_id=scope,
            agent=agent,
            window_start=format_timestamp(start_dt),
            window_end=format_timestamp(end_dt),
            size=int(size) if size is not None else DEFAULT_SIZE,
            index_pattern=index or self.config.index_pattern,
        )

    def fetch(self, **kwargs: Any) -> list[dict[str, Any]]:
        """Fetch only, without touching the filesystem."""
        return self.client.fetch_recent_alerts(**kwargs)

    def check_connection(self) -> dict[str, Any]:
        """Prove connectivity and credentials (used by ``--dry-run``)."""
        return self.client.check_connection()


def _newest_timestamp(alerts: Sequence[dict[str, Any]]) -> Optional[datetime]:
    """Newest parseable alert timestamp, so the capture file is data-driven."""
    best: Optional[datetime] = None
    for alert in alerts:
        parsed = parse_timestamp(alert.get("timestamp"))
        if parsed and (best is None or parsed > best):
            best = parsed
    return best


__all__ = [
    "WazuhIngestor",
    "WazuhIngestResult",
    "WAZUH_EVIDENCE_ID_FMT",
    "wazuh_evidence_id",
    "raw_filename",
    "validate_alerts",
    "FILE_PREFIX",
    "FILE_SUFFIX",
    "RAW_DIR_RELATIVE",
]

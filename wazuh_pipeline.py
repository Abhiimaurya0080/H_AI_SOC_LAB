"""Wazuh run orchestration: Indexer -> raw -> normalize -> evidence -> detect -> correlate.

This module performs the stages that are specific to a live Wazuh run and stops
before reporting.  ``main.py`` reuses the same reporting path it already has for
offline input, so a Wazuh run and an offline run produce the same report shape.

It deliberately does not import :mod:`main`, so ``main`` can import this module.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

from correlation import (
    ALL_CORRELATIONS,
    CorrelationEngine,
    WAZUH_ALL_CORRELATIONS,
    wazuh_correlations,
)

from detection import DetectionEngine, WAZUH_ALL_RULES
from evidence import EvidenceItem, EvidenceStore
from normalization.wazuh_adapter import (
    normalize_wazuh_event,
    wazuh_ioc_fields,
)
from ingestion.wazuh_client import (
    WazuhConfig,
    WazuhIndexClient,
    format_timestamp,
    parse_timestamp,
    redact_url,
)
from ingestion.wazuh_ingestor import WazuhIngestor

logger = logging.getLogger("wazuh_pipeline")

#: Evidence IDs are ``WZ-E001``, ``WZ-E002``, ... assigned in fetch order.
EVIDENCE_ID_PREFIX = "WZ-E"
EVIDENCE_ID_WIDTH = 3


def evidence_id_for(index: int) -> str:
    """Deterministic evidence ID: ``WZ-E001`` for index 1, ``WZ-E002`` for 2 ..."""
    return f"{EVIDENCE_ID_PREFIX}{int(index):0{EVIDENCE_ID_WIDTH}d}"


@dataclass
class WazuhRunConfig:
    """Everything a Wazuh run needs, resolved from CLI flags and the environment."""

    minutes: int = 60
    agent_id: Optional[str] = None
    event_id: Optional[int] = None
    level: Optional[int] = None
    size: int = 1000
    correlation_window_minutes: int = 30
    min_failures: int = 3
    dry_run: bool = False
    raw_dir: Optional[str] = None
    overwrite_raw: bool = False

    def __post_init__(self) -> None:
        self.minutes = min(10080, max(1, int(self.minutes)))

    def start_end(self, now: Optional[datetime] = None) -> tuple[datetime, datetime]:
        end = now or datetime.now(timezone.utc)
        minutes = max(1, int(self.minutes))
        return end - timedelta(minutes=minutes), end


@dataclass
class WazuhRunResult:
    """Artifacts of the Wazuh-specific stages."""

    run_id: str
    config: WazuhRunConfig
    documents: list[dict[str, Any]] = field(default_factory=list)
    normalized: list[Any] = field(default_factory=list)
    store: Optional[EvidenceStore] = None
    detections: list[Any] = field(default_factory=list)
    correlations: list[Any] = field(default_factory=list)
    raw_path: Optional[str] = None
    agent: dict[str, Any] = field(default_factory=dict)
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    indexer_url: str = ""
    # ``None`` means "this result was not built by the fetch stage"; a real 0
    # (no usable alerts) is a finding, not a missing value, so it is preserved.
    fetched: Optional[int] = None
    invalid: Optional[int] = None
    usable: Optional[int] = None
    warnings: list[str] = field(default_factory=list)
    # Set only when a dry run legitimately found nothing; carries the
    # indexer-backed explanation shown in the summary.
    empty_reason: Optional[str] = None

    @property
    def evidence_count(self) -> int:
        return len(self.store) if self.store is not None else 0


# ---------------------------------------------------------------------------
# Evidence construction
# ---------------------------------------------------------------------------
def build_wazuh_evidence(documents: Sequence[dict[str, Any]]) -> tuple[list[Any], EvidenceStore]:
    """Normalize each Wazuh alert 1:1 and give it a deterministic ``WZ-E###`` ID.

    No alert is merged, split or dropped: one Wazuh document becomes exactly one
    evidence item, so a finding can always be traced back to the original event.
    """
    normalized: list[Any] = []
    store = EvidenceStore()
    for index, document in enumerate(documents, start=1):
        event = normalize_wazuh_event(document)
        normalized.append(event)
        store.add(EvidenceItem(
            evidence_id=evidence_id_for(index),
            timestamp=event.timestamp,
            event_type=event.event_type,
            log_source=event.log_source,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            source_port=event.source_port,
            destination_port=event.destination_port,
            username=event.username,
            hostname=event.hostname,
            process=event.process,
            command_line=event.command_line,
            event_id=event.event_id,
            raw_event=event.raw_event,
            metadata=event.extra,
        ))
    return normalized, store


def build_ioc_only_view(documents: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """A view of the alerts containing **only** indicators a TI provider may look up.

    Private infrastructure (the monitored host's own address, hostnames, Windows
    account names, process names, file paths, raw payloads) is excluded, so
    internal context is never sent to an internet reputation service.  The view
    keeps the same length and order as ``documents`` so results stay aligned.
    """
    view: list[dict[str, Any]] = []
    for document in documents:
        iocs = wazuh_ioc_fields(document)
        view.append({
            "_wazuh_ioc_view": True,
            "ipv4": iocs["ipv4"],
            "domain": iocs["domain"],
            "url": iocs["url"],
            "hash": iocs["hash"],
        })
    return view


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
def _correlations_for(config: WazuhRunConfig) -> list:
    """The correlation catalogue for this run, honouring the run configuration.

    The original correlations are kept unchanged and the Wazuh authentication
    correlator is rebuilt from ``correlation_window_minutes`` and
    ``min_failures``, so those two settings actually take effect instead of
    sitting unused on the config. With the default config this is identical to
    :data:`WAZUH_ALL_CORRELATIONS`.
    """
    return [*ALL_CORRELATIONS,
            *wazuh_correlations(config.correlation_window_minutes, config.min_failures)]


def analyze_wazuh_documents(documents: Sequence[dict[str, Any]],
                            run_id: str = "wazuh",
                            config: Optional[WazuhRunConfig] = None,
                            agent: Optional[dict[str, Any]] = None,
                            window_start: Optional[str] = None,
                            window_end: Optional[str] = None,
                            raw_path: Optional[str] = None) -> WazuhRunResult:
    """Analyze Wazuh documents already in hand: normalize, evidence, detect, correlate.

    No connection is made and no credential is read, so this is the entry point
    used both by a live run and by replaying a captured Wazuh export from a file.
    """
    result = WazuhRunResult(
        run_id=run_id,
        config=config or WazuhRunConfig(),
        documents=list(documents),
        agent=dict(agent or {}),
        window_start=window_start,
        window_end=window_end,
        raw_path=raw_path,
    )
    if not result.documents:
        raise RuntimeError("No Wazuh documents to analyze.")

    result.normalized, result.store = build_wazuh_evidence(result.documents)
    result.detections = DetectionEngine(list(WAZUH_ALL_RULES)).run(result.store)
    result.correlations = CorrelationEngine(_correlations_for(result.config)).run(
        result.store, result.detections)
    logger.info("Wazuh analysis complete: %d evidence, %d detection(s), %d correlation(s)",
                result.evidence_count, len(result.detections), len(result.correlations))
    return result


def run_wazuh_stages(config: WazuhRunConfig,
                     client: Optional[WazuhIndexClient] = None,
                     config_from_env: bool = True) -> WazuhRunResult:
    """Connect, fetch, validate, preserve raw alerts, normalize, detect, correlate.

    Raises a clear error when the Indexer is unreachable or no alerts match, so
    the caller never reports on an empty run.
    """
    if client is None:
        wazuh_config = WazuhConfig.from_env() if config_from_env else None
        if wazuh_config is None or not wazuh_config.has_credentials:
            raise RuntimeError(
                "Wazuh credentials are not configured. Set WAZUH_INDEXER_URL, "
                "WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD in the environment "
                "or in a project-root .env file (see .env.example) - credentials are "
                "never accepted as a command-line flag and are never hard-coded."
            )
        client = WazuhIndexClient(wazuh_config)

    start, end = config.start_end()
    result = WazuhRunResult(
        run_id=f"wazuh-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        config=config,
        window_start=format_timestamp(start),
        window_end=format_timestamp(end),
    )

    logger.info("Checking Wazuh Indexer connectivity ...")
    client.check_connection()

    raw_dir = Path(config.raw_dir) if config.raw_dir is not None else None
    ingestor = WazuhIngestor(client, raw_dir=raw_dir, overwrite=config.overwrite_raw)
    # ``config.agent_id`` is passed through unchanged: None means "no agent.id
    # filter", i.e. every agent in the window. Substituting a default here would
    # silently hide alerts from every other agent.
    ingested = ingestor.ingest(
        agent_id=config.agent_id,
        minutes=config.minutes,
        size=config.size,
        level=config.level,
        event_id=config.event_id,
        start=start,
        end=end,
    )

    result.documents = list(ingested.alerts)
    # Only advertise a raw file that actually exists: an empty window creates
    # nothing, and printing a path to a missing file reads as data loss.
    if ingested.raw_path and Path(ingested.raw_path).is_file():
        result.raw_path = str(ingested.raw_path)
    result.agent = dict(ingested.agent)
    result.window_start = ingested.window_start or result.window_start
    result.window_end = ingested.window_end or result.window_end
    # Redacted: a URL may itself embed user:password@, and this string is
    # printed to the console and embedded in run output.
    result.indexer_url = redact_url(getattr(ingestor.client.config, "base_url", "") or "")
    result.fetched = ingested.fetched
    result.invalid = ingested.invalid
    result.usable = ingested.usable
    result.warnings = list(ingested.validation_warnings)
    if ingested.validation_warnings:
        logger.warning("Wazuh validation warnings: %s", "; ".join(ingested.validation_warnings[:5]))
    if not result.documents:
        scope = f"agent {config.agent_id}" if config.agent_id else "all agents"
        reason = explain_empty(client, config, start, end)
        # A dry run exists to prove connectivity, credentials and the query. A
        # quiet agent must not look like a broken pipeline, so report the empty
        # window as a successful, fully-explained result. A real investigation
        # run still refuses to fabricate a report from nothing.
        if config.dry_run:
            result.empty_reason = reason
            return result
        raise RuntimeError(
            f"Wazuh returned no usable alerts for the window {result.window_start} .. "
            f"{result.window_end} ({scope}). {reason}"
        )
    logger.info("Fetched %d Wazuh alert(s) -> %s", len(result.documents), result.raw_path)

    analyzed = analyze_wazuh_documents(
        ingested.alerts, run_id=result.run_id, config=config,
        agent=ingested.agent, window_start=result.window_start,
        window_end=result.window_end,
        raw_path=str(ingested.raw_path) if ingested.raw_path else None)
    # `analyzed` is what callers receive, so the fetch-stage counts have to be
    # carried over to it; the intermediate `result` above is only a staging shell.
    analyzed.indexer_url = result.indexer_url
    analyzed.fetched = result.fetched
    analyzed.invalid = result.invalid
    analyzed.usable = result.usable
    analyzed.warnings = result.warnings
    logger.info("Wazuh stages complete: %d evidence, %d detection(s), %d correlation(s)",
                analyzed.evidence_count, len(analyzed.detections), len(analyzed.correlations))
    return analyzed


def explain_empty(client: Any, config: WazuhRunConfig,
                  start: datetime, end: datetime) -> str:
    """Explain a zero-alert window from real telemetry, never from a guess.

    An empty window has two very different causes - the window is simply too
    narrow, or the agent has stopped reporting - and only the index can say
    which. The newest alert is therefore read from the indexer (one document,
    no window filter) and turned into a concrete suggestion.
    """
    newest: Optional[datetime] = None
    try:
        alert = client.newest_alert(agent_id=config.agent_id)
    except Exception as exc:  # noqa: BLE001 - diagnostics must never mask the error
        logger.debug("Could not read the newest Wazuh alert: %s", type(exc).__name__)
        alert = None
    if isinstance(alert, dict):
        newest = parse_timestamp(alert.get("timestamp")) or parse_timestamp(alert.get("@timestamp"))

    if newest is None:
        return ("The index matched no alerts at all, so check that the agent is "
                "reporting and that WAZUH_INDEXER_INDEX matches your indices.")

    age_minutes = max(0, int((end - newest).total_seconds() // 60))
    scope = f"agent {config.agent_id}" if config.agent_id else "any agent"
    if newest < start:
        return (f"The newest alert for {scope} is {format_timestamp(newest)}, "
                f"about {age_minutes} minutes before this window opened: the window "
                f"is too narrow. Re-run with --minutes {int((end - newest).total_seconds() // 60) + 5}.")
    return (f"The newest alert for {scope} is {format_timestamp(newest)}, inside the "
            "window, so the alerts were rejected by validation rather than missing.")


def _wrap(text: str, width: int) -> list[str]:
    words, lines, current = text.split(), [], ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


def summarize(result: WazuhRunResult) -> str:
    """Human-readable counts, used by both the dry run and the normal run."""
    lines = [
        "=" * 72,
        f"WAZUH RUN  |  run_id={result.run_id}",
        "=" * 72,
        "  Wazuh connection  : OK",
    ]
    if result.indexer_url:
        lines.append(f"  Indexer            : {result.indexer_url}")
    lines.append(f"  window             : {result.window_start} .. {result.window_end}")
    scope = f"{result.config.agent_id}" if result.config.agent_id else "all agents"
    lines.append(f"  Agent filter       : {scope}")
    if result.agent and result.agent.get("name"):
        version = result.agent.get("version")
        lines.append(f"  Agent identity     : {result.agent.get('id') or 'not available in telemetry'} / "
                     f"{result.agent.get('name')} "
                     f"(ip={result.agent.get('ip') or 'not available in telemetry'}, "
                     f"version={version or 'not available in telemetry'})")
    fetched = result.fetched if result.fetched is not None else len(result.documents)
    usable = result.usable if result.usable is not None else len(result.documents)
    lines.append(f"  Alerts fetched     : {fetched}")
    if result.invalid:
        lines.append(f"  rejected           : {result.invalid} (not JSON objects)")
    lines.append(f"  Validated          : {len(result.documents)}")
    lines.append(f"  Usable             : {usable} (Windows event ID resolved)")
    if result.warnings:
        lines.append(f"  validation warnings: {len(result.warnings)}")
        for warning in result.warnings[:5]:
            lines.append(f"    ! {warning}")
    lines.append(f"  normalized events  : {len(result.normalized)}")
    lines.append(f"  Evidence           : {result.evidence_count}")
    lines.append(f"  Detections         : {len(result.detections)}")
    for d in result.detections:
        lines.append(f"    - {d.detection_id} {d.detection_name} "
                     f"[{d.severity_candidate}/{d.confidence}] {d.evidence_ids}")
    lines.append(f"  Correlations       : {len(result.correlations)}")
    for c in result.correlations:
        lines.append(f"    - {c.correlation_id} {c.correlation_name} "
                     f"[{c.confidence}] {c.evidence_ids}")
    if result.empty_reason:
        lines.append("")
        lines.append("  No alerts in the requested window - this is a real result, not a failure:")
        for chunk in _wrap(result.empty_reason, 66):
            lines.append(f"    {chunk}")
    if result.raw_path:
        lines.append(f"  raw alerts         : {result.raw_path}")
    if result.config.dry_run:
        lines.append("  Report             : not generated (dry run)")
    lines.append("=" * 72)
    return "\n".join(lines)


__all__ = [
    "WazuhRunConfig",
    "WazuhRunResult",
    "run_wazuh_stages",
    "analyze_wazuh_documents",
    "build_wazuh_evidence",
    "build_ioc_only_view",
    "evidence_id_for",
    "summarize",
    "EVIDENCE_ID_PREFIX",
]

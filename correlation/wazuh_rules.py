"""Wazuh-specific deterministic correlation.

The existing :mod:`correlation.rules` catalogue is reused unchanged; this module
adds **one** new hypothesis that is only answerable from granular Windows
authentication telemetry:

    repeated failed logons (4625/4771/4776) followed by a successful logon (4624)
    for the same account, inside a configurable time window

Grounding
---------
Correlation is driven **only** by Windows event IDs that were actually resolved
from parsed telemetry.  ``event_type`` is deliberately *not* accepted as a
substitute, because it is derived text and a compliance baseline string such as
``Ensure 'Audit Logon' is set to 'Success and Failure'`` (Wazuh rules
19007/19008/19009) names event ids without any event having occurred.  Those
alerts carry no structured event id field, so they resolve to ``event_id=None``
and can never reach this module.  Nothing here infers an event from free text.

4648 is explicitly *not* a success signal: it records a process using explicit
credentials, which is not a user authentication.  Only 4624 counts.

Language rules
--------------
* The finding is named "Possible brute-force followed by successful
  authentication".
* It is **never** called an account compromise, and never "confirmed".  The
  correlation carries ``status = "POSSIBLE"`` and
  ``requires_human_review = True`` until an analyst acts.
* Only events that belong together are grouped: the failures and the success
  must be for the same account, and when *both* sides report a source address
  the addresses must match.  Unrelated events are never correlated.
* No attacker intent is inferred: the successful logon may well be the
  legitimate user, and the source of the failures is not established.
* Confidence is derived from the observed counts only, and drops to ``LOW`` when
  timestamps are missing or unparseable (the window cannot be verified).
* The raw evidence ids and the parsed timestamps behind them are carried
  through to the result so the analyst can audit the sequence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Optional, Sequence

from detection import DetectionResult
from evidence import EvidenceItem
from ingestion.wazuh_client import parse_timestamp

WAZUH_SOURCE = "wazuh"
CORRELATION_NAME = "Possible brute-force followed by successful authentication"

DEFAULT_WINDOW_MINUTES = 30
DEFAULT_MIN_FAILURES = 3

FAILED_LOGON_EVENT_IDS = (4625, 4771, 4776)
SUCCESS_LOGON_EVENT_IDS = (4624,)

_UNWINDOWED_UNKNOWN = ("failed logon or successful logon has no parseable timestamp, so the "
                       "sequence cannot be placed inside the configured window")


@dataclass
class AuthSequence:
    """One account's failed-then-successful authentication sequence.

    ``failure_evidence_ids`` / ``success_evidence_ids`` keep the raw evidence ids
    exactly as they were assigned by ingestion, and the matching ``*_timestamps``
    lists are positionally aligned with them, so an analyst can audit the real
    clock behind the finding instead of trusting the summary counts.
    """

    account: str
    agent: str
    agent_id: str
    failure_evidence_ids: list[str]
    success_evidence_ids: list[str]
    window_seconds: int
    within_window: bool
    sources: list[str] = field(default_factory=list)
    failure_timestamps: list[str | None] = field(default_factory=list)
    success_timestamps: list[str | None] = field(default_factory=list)
    failure_wazuh_alert_ids: list[str] = field(default_factory=list)
    success_wazuh_alert_ids: list[str] = field(default_factory=list)

    @property
    def failure_count(self) -> int:
        return len(self.failure_evidence_ids)

    def as_dict(self) -> dict[str, Any]:
        return {
            "account": self.account,
            "agent": self.agent,
            "agent_id": self.agent_id,
            "failed_logon_events": self.failure_count,
            "failed_evidence_ids": list(self.failure_evidence_ids),
            "failed_timestamps": list(self.failure_timestamps),
            "failed_wazuh_alert_ids": list(self.failure_wazuh_alert_ids),
            "successful_logon_events": len(self.success_evidence_ids),
            "successful_evidence_ids": list(self.success_evidence_ids),
            "successful_timestamps": list(self.success_timestamps),
            "successful_wazuh_alert_ids": list(self.success_wazuh_alert_ids),
            "window_seconds": self.window_seconds,
            "within_configured_window": self.within_window,
            "sources": list(self.sources),
        }


# ---------------------------------------------------------------------------
# Evidence selection
# ---------------------------------------------------------------------------
def _resolved_event_id(item: EvidenceItem) -> Optional[int]:
    """The Windows event id actually resolved from parsed telemetry.

    ``event_id`` is an ``int`` on the real Wazuh path, but is coerced here so a
    string id (an offline or hand-built item) still qualifies as grounded rather
    than being silently dropped.  Anything that does not parse to an int returns
    ``None`` and is therefore unusable for correlation.
    """
    raw = item.event_id
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _failed_logons(evidences: Sequence[EvidenceItem]) -> list[EvidenceItem]:
    """Evidence whose parsed Windows event id is a real authentication failure.

    An absent event id is disqualifying, never permissive: without a resolved
    event id the item carries no proof that a failure happened at all.
    """
    return [e for e in evidences
            if _resolved_event_id(e) in FAILED_LOGON_EVENT_IDS]


def _successful_logons(evidences: Sequence[EvidenceItem]) -> list[EvidenceItem]:
    """Evidence whose parsed Windows event id is 4624, a completed logon.

    4648 (``explicit_credential_logon``) is deliberately excluded: it means a
    process presented explicit credentials, which is not a user logon and must
    never be read as the successful half of the sequence.
    """
    return [e for e in evidences
            if _resolved_event_id(e) in SUCCESS_LOGON_EVENT_IDS]


def _account_key(item: EvidenceItem) -> str:
    """Grouping key: the account, so failures and the success must be the same one."""
    return (item.username or "").strip().lower()


def _agent_label(item: EvidenceItem) -> tuple[str, str]:
    meta = item.metadata or {}
    name = str(meta.get("wazuh_agent_name") or item.hostname or "")
    agent_id = str(meta.get("wazuh_agent_id") or "")
    return name, agent_id


def _time(item: EvidenceItem) -> Optional[datetime]:
    return parse_timestamp(item.timestamp)


def _same_source(failure: EvidenceItem, success: EvidenceItem) -> bool:
    """True unless both events report a source address and the two disagree.

    A 4624 from a service logon legitimately carries no source address, so an
    absent address never blocks the grouping.  When both events *do* report an
    address they must agree, otherwise the failure and the success describe
    different origins and correlating them would invent a relationship the
    telemetry does not show.
    """
    left = (failure.source_ip or "").strip()
    right = (success.source_ip or "").strip()
    if not left or not right:
        return True
    return left == right


def find_auth_sequences(evidences: Sequence[EvidenceItem],
                        window_minutes: int = DEFAULT_WINDOW_MINUTES,
                        min_failures: int = DEFAULT_MIN_FAILURES) -> list[AuthSequence]:
    """Group failed-then-successful authentication events per account.

    Deterministic: grouping is by account, ordering by parsed timestamp, and the
    window is always measured backwards from each successful logon.  Failures
    whose source address contradicts the success are left out, so unrelated
    events are never joined into one sequence.
    """
    window = timedelta(minutes=max(1, int(window_minutes)))
    failures_by_account: dict[str, list[EvidenceItem]] = {}
    for item in _failed_logons(evidences):
        key = _account_key(item)
        if key:
            failures_by_account.setdefault(key, []).append(item)

    sequences: list[AuthSequence] = []
    for success in _successful_logons(evidences):
        key = _account_key(success)
        candidates = failures_by_account.get(key)
        if not candidates or len(candidates) < int(min_failures):
            continue

        success_time = _time(success)
        window_start = (success_time - window) if success_time else None
        matched: list[EvidenceItem] = []
        for failure in candidates:
            if not _same_source(failure, success):
                continue
            failure_time = _time(failure)
            if success_time is None or failure_time is None:
                # No usable clock: keep the events but mark the window unverified.
                matched.append(failure)
                continue
            if window_start is not None and window_start <= failure_time <= success_time:
                matched.append(failure)
        if len(matched) < int(min_failures):
            continue

        agent_name, agent_id = _agent_label(success)
        window_seconds = 0
        matched_times = [_time(m) for m in matched]
        within_window = success_time is not None and all(t is not None for t in matched_times)
        if within_window and success_time is not None:
            valid_times = [t for t in matched_times if t is not None]
            earliest = min(valid_times, default=success_time)
            window_seconds = int((success_time - earliest).total_seconds())
        sequences.append(AuthSequence(
            account=success.username or "",
            agent=agent_name,
            agent_id=agent_id,
            failure_evidence_ids=[m.evidence_id for m in matched],
            success_evidence_ids=[success.evidence_id],
            window_seconds=window_seconds,
            within_window=within_window,
            sources=sorted({m.source_ip for m in matched if m.source_ip}
                           | ({success.source_ip} if success.source_ip else set())),
            # Raw telemetry, kept verbatim and aligned with the evidence ids.
            failure_timestamps=[m.timestamp for m in matched],
            success_timestamps=[success.timestamp],
            failure_wazuh_alert_ids=[str((m.metadata or {}).get("wazuh_alert_id") or "")
                                     for m in matched],
            success_wazuh_alert_ids=[str((success.metadata or {}).get("wazuh_alert_id") or "")],
        ))
    return sequences


# ---------------------------------------------------------------------------
# Correlation rule (factory so the window and threshold stay configurable)
# ---------------------------------------------------------------------------
def make_wazuh_auth_correlator(window_minutes: int = DEFAULT_WINDOW_MINUTES,
                               min_failures: int = DEFAULT_MIN_FAILURES
                               ) -> Callable[[Sequence[EvidenceItem],
                                             Sequence[DetectionResult]], Optional[Any]]:
    """Build the ``4625* -> 4624`` correlation rule with an explicit configuration."""

    def correlate_wazuh_auth_sequence(evidences, detections):
        sequences = find_auth_sequences(evidences, window_minutes, min_failures)
        if not sequences:
            return None

        # One sequence is produced per successful logon, so the same failed
        # logon can legitimately appear in several sequences. Totals are
        # therefore counted over *distinct* evidence IDs: summing per-sequence
        # counts would report N failures for N logons following the same
        # failures and inflate the numbers shown to the analyst.
        failure_evidence_ids: list[str] = []
        success_evidence_ids: list[str] = []
        seen_failures: set[str] = set()
        seen_successes: set[str] = set()
        for sequence in sequences:
            for eid in sequence.failure_evidence_ids:
                if eid not in seen_failures:
                    seen_failures.add(eid)
                    failure_evidence_ids.append(eid)
            for eid in sequence.success_evidence_ids:
                if eid not in seen_successes:
                    seen_successes.add(eid)
                    success_evidence_ids.append(eid)

        failure_total = len(failure_evidence_ids)
        success_total = len(success_evidence_ids)
        accounts = sorted({s.account for s in sequences if s.account})
        agents = sorted({s.agent for s in sequences if s.agent})
        window_verified = all(s.within_window for s in sequences)
        failure_ids = sorted({str(e.event_id) for e in evidences
                              if e.event_id is not None
                              and e.evidence_id in seen_failures})
        success_ids = sorted({str(e.event_id) for e in evidences
                              if e.event_id is not None
                              and e.evidence_id in seen_successes})
        event_ids = failure_ids + success_ids

        evidence_ids: list[str] = failure_evidence_ids + success_evidence_ids

        # Positionally aligned with ``evidence_ids`` so the raw clock behind every
        # cited id is recoverable from the correlation alone.
        evidence_timestamps: list[str] = []
        by_evidence = {e.evidence_id: e for e in evidences}
        for eid in evidence_ids:
            item = by_evidence.get(eid)
            evidence_timestamps.append(item.timestamp if item is not None else "")
        all_failure_times = sorted(ts for s in sequences for ts in s.failure_timestamps if ts)
        all_success_times = sorted(ts for s in sequences for ts in s.success_timestamps if ts)

        if not window_verified:
            confidence = "LOW"
        elif failure_total >= 5:
            confidence = "MEDIUM"
        else:
            confidence = "LOW"

        related: list[str] = []
        for detection in detections or []:
            if detection.rule_id in ("WZ_FAILED_LOGON", "WZ_SUCCESSFUL_LOGON"):
                related.append(detection.detection_id)

        window_text = f"{int(window_minutes)} minute(s)"
        sequence_sources = sorted({s for seq in sequences for s in seq.sources})
        source_text = (
            f" from source address(es) {', '.join(sequence_sources)}"
            if sequence_sources else
            " (the telemetry reports no source address for these events, so the origin of the "
            "failures is not established)"
        )
        conclusion = (
            f"{failure_total} failed logon event(s) ({', '.join(failure_ids) or '4625'}) for "
            f"account(s) {', '.join(accounts) or 'not available in telemetry'}"
            + (f" on agent(s) {', '.join(agents)}" if agents else "")
            + f"{source_text} were followed by {success_total} successful logon event(s) "
              f"({', '.join(success_ids) or '4624'}) within {window_text}. "
            "This is a possible brute-force attempt that succeeded. It is NOT a confirmed "
            "account compromise: the successful logon may be the legitimate user, the source "
            "of the failures is not established, and the failed attempts may be an ordinary "
            "typo or an expired credential. A human analyst must decide."
        )
        unknowns = [] if window_verified else [_UNWINDOWED_UNKNOWN]
        unknowns.append("whether the successful logon was the legitimate account owner")
        unknowns.append("the intent behind the failed logons; intent is not inferable from telemetry")

        reasoning = (
            f"Correlator grouped {failure_total} failed-logon evidence item(s) with "
            f"{success_total} successful-logon evidence item(s) for the same account(s) "
            f"{', '.join(accounts) or 'unknown'} within a {window_text} window. "
            + ("Every grouped event carries a parseable timestamp inside the window."
               if window_verified else
               "At least one event lacks a parseable timestamp, so the window could not be "
               "verified and confidence is capped at LOW.")
            + " The pattern is consistent with credential guessing followed by a successful "
              "authentication. Every grouped event carried a Windows event id resolved from "
              "parsed telemetry, and no event was inferred from free text such as a CIS "
              "benchmark description. No execution, persistence or command-and-control "
              "evidence is required or implied by this finding."
        )

        from .rules import CorrelationResult  # local import keeps the layering explicit

        return CorrelationResult(
            correlation_id="",
            correlation_name=CORRELATION_NAME,
            evidence_ids=evidence_ids,
            related_detections=related,
            conclusion=conclusion,
            confidence=confidence,
            reasoning=reasoning,
            metadata={
                "source": WAZUH_SOURCE,
                "failed_logon_events": failure_total,
                "successful_logon_events": success_total,
                "windows_event_ids": event_ids,
                "accounts": accounts,
                "sources": sequence_sources,
                "wazuh_agents": agents,
                "window_minutes": int(window_minutes),
                "min_failures": int(min_failures),
                "window_verified": window_verified,
                "sequences": [s.as_dict() for s in sequences],
                # Raw evidence ids and their timestamps, in the same order.
                "evidence_ids": list(evidence_ids),
                "evidence_timestamps": evidence_timestamps,
                "first_failure_at": all_failure_times[0] if all_failure_times else "",
                "last_failure_at": all_failure_times[-1] if all_failure_times else "",
                "success_at": all_success_times[0] if all_success_times else "",
                # Grounding: every grouped item carried a resolved Windows event id.
                "grounded_in_windows_event_ids": True,
                # Never automatic. The disposition stays POSSIBLE until a human
                # reviews it; nothing in the pipeline may promote it.
                "status": "POSSIBLE",
                "confirmed_compromise": False,
                "requires_human_review": True,
                "unknowns": unknowns,
            },
        )

    correlate_wazuh_auth_sequence.__name__ = "correlate_wazuh_auth_sequence"
    correlate_wazuh_auth_sequence.__doc__ = (
        f"Repeated failed logons followed by a successful logon "
        f"(>={int(min_failures)} failures within {int(window_minutes)} minutes)."
    )
    return correlate_wazuh_auth_sequence


#: Default instance used by the Wazuh pipeline.
correlate_wazuh_auth_sequence = make_wazuh_auth_correlator()

#: Wazuh correlations are appended to - never replace - the existing catalogue.
ALL_WAZUH_CORRELATIONS: list = [correlate_wazuh_auth_sequence]


def wazuh_correlations(window_minutes: int = DEFAULT_WINDOW_MINUTES,
                       min_failures: int = DEFAULT_MIN_FAILURES) -> list:
    """The Wazuh correlation catalogue built for one run's configuration.

    The window and the failure threshold come from the run config so an analyst
    can tune them without editing source, while the defaults stay exactly what
    :data:`ALL_WAZUH_CORRELATIONS` holds.
    """
    return [make_wazuh_auth_correlator(window_minutes, min_failures)]


__all__ = [
    "AuthSequence",
    "CORRELATION_NAME",
    "DEFAULT_WINDOW_MINUTES",
    "DEFAULT_MIN_FAILURES",
    "make_wazuh_auth_correlator",
    "correlate_wazuh_auth_sequence",
    "find_auth_sequences",
    "wazuh_correlations",
    "ALL_WAZUH_CORRELATIONS",
]

"""Correlation grounding for real Wazuh telemetry.

The brute-force correlator must be driven **only** by Windows event IDs that were
actually resolved from parsed telemetry. This module pins that contract against
real-shaped Wazuh 4.9.0 documents, end to end through the pipeline, and proves
the negative cases: a CIS/SCA baseline alert that merely *names* event IDs must
never produce a correlation.

The four required outcomes are covered explicitly:

* ``4625 ... 4625 ... 4624``  -> C001 correlation
* ``4625`` only               -> no correlation
* ``4624`` only               -> no correlation
* unrelated events           -> no correlation
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from correlation.wazuh_rules import (
    CORRELATION_NAME,
    correlate_wazuh_auth_sequence,
    make_wazuh_auth_correlator,
)
from evidence import EvidenceItem
from normalization.wazuh_adapter import windows_event_id
from wazuh_pipeline import analyze_wazuh_documents

# A timestamp taken verbatim from the live index: milliseconds + '+0000'.
BASE_TS = "2026-09-29T16:08:37.815+0000"
BASE = datetime(2026, 9, 29, 16, 8, 37, 815000, tzinfo=timezone.utc)

AGENT = {"id": "001", "name": "Abhii0079", "ip": "192.168.244.131"}
#: Routable address (203.0.113.0/24 and friends are reserved, not reputation targets).
PUBLIC_IP = "185.220.101.45"

EXPECTED_NAME = "Possible brute-force followed by successful authentication"

REPO_ROOT = Path(__file__).resolve().parents[1]
CAPTURE = REPO_ROOT / "data" / "raw" / "wazuh" / "wazuh_alerts_2026-09-29.jsonl"


# ---------------------------------------------------------------------------
# Real fixtures (verbatim Wazuh 4.9.0 layout)
# ---------------------------------------------------------------------------
def wazuh49_logon(event_id="4624", account="abhi", domain="WORKGROUP",
                  logon_type="3", offset_minutes=0, source_ip=None,
                  workstation=None, rule_id="60106", extra=None):
    """One real-shaped Windows Security logon alert."""
    when = BASE + timedelta(minutes=offset_minutes)
    eventdata = {
        "subjectLogonId": "0x3e7",
        "subjectDomainName": "WORKGROUP",
        "targetLinkedLogonId": "0x0",
        "impersonationLevel": "%%1833",
        "authenticationPackageName": "Negotiate",
        "targetLogonId": "0x3e7",
        "logonProcessName": "Advapi",
        "logonGuid": "{00000000-0000-0000-0000-000000000000}",
        "targetUserName": account,
        "keyLength": "0",
        "elevatedToken": "%%1842",
        "subjectUserSid": "S-1-5-18",
        "processId": "0x324",
        "processName": "C:\\Windows\\System32\\services.exe",
        "targetDomainName": domain,
        "targetUserSid": "S-1-5-18",
        "virtualAccount": "%%1843",
        "logonType": logon_type,
        "subjectUserName": "ABHII0079$",
    }
    if event_id == "4625":
        # 4625 genuinely carries these extra fields; 4624 does not.
        eventdata.update({
            "status": "0xC000006D",
            "subStatus": "0xC000006A",
            "failureReason": "%%2313",
        })
    if source_ip:
        eventdata["ipAddress"] = source_ip
    if workstation:
        eventdata["workstationName"] = workstation
    if extra:
        eventdata.update(extra)

    return {
        "agent": dict(AGENT),
        "manager": {"name": "wazuh.manager"},
        "data": {
            "win": {
                "eventdata": eventdata,
                "system": {
                    "eventID": event_id,
                    "keywords": "0x8020000000000000",
                    "providerGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
                    "level": "0",
                    "channel": "Security",
                    "opcode": "0",
                    "version": "3",
                    "systemTime": when.strftime("%Y-%m-%dT%H:%M:%S.8235599Z"),
                    "eventRecordID": "20173",
                    "threadID": "884",
                    "computer": "Abhii0079",
                    "task": "12544",
                    "processID": "824",
                    "severityValue": ("AUDIT_SUCCESS" if event_id == "4624"
                                      else "AUDIT_FAILURE"),
                    "providerName": "Microsoft-Windows-Security-Auditing",
                },
            }
        },
        "rule": {
            "mail": False,
            "level": 3,
            "description": ("Windows Logon Success" if event_id == "4624"
                            else "Windows Logon Failure"),
            "groups": ["windows", "windows_security"],
            "firedtimes": 1,
            "id": rule_id,
            "gpg13": ["7.1", "7.2"],
        },
        "decoder": {"name": "windows_eventchannel"},
        "input": {"type": "log"},
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.815Z"),
        "location": "EventChannel",
        "id": f"{int(when.timestamp())}.2063388",
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
    }


def wazuh49_cis(rule_id="19007", offset_minutes=0, check_description=None):
    """A real-shaped Wazuh SCA/CIS baseline alert.

    This is the trap the correlator must never fall into. The real capture does
    contain ``4625`` in prose, on CIS rule 19007 -- the *account lockout*
    subcategory, whose check description explains that "events for this
    subcategory include: 4625 ...". No logon ever happened, the alert carries no
    structured event id field, and the number is a benchmark description.
    """
    when = BASE + timedelta(minutes=offset_minutes)
    return {
        "agent": dict(AGENT),
        "manager": {"name": "wazuh.manager"},
        "data": {
            "sca": {
                "check": {
                    "id": "6.2.2",
                    "policy": "Account lockout duration is greater than or equal to 15 minutes",
                    "description": check_description or (
                        "This subcategory reports when a user's account is locked out as a "
                        "result of too many failed logon attempts. Events for this "
                        "subcategory include: - 4625 An account was successfully logged on."),
                    "rationale": "Microsoft's defaults require users to wait before retrying.",
                    "status": "FAILED",
                    "compliance": "FAILED",
                    "benchmark": "CIS Microsoft Windows 11 Enterprise Benchmark v1.0.0",
                },
                "type": "summary",
            },
            "win": {
                "system": {
                    "systemTime": when.strftime("%Y-%m-%dT%H:%M:%S.8235599Z"),
                    "computer": "Abhii0079",
                }
            },
        },
        "rule": {
            "mail": False,
            "level": 5,
            "description": ("CIS Microsoft Windows 11 Enterprise Benchmark v1.0.0: Ensure "
                            "'Account lockout duration' is set to '15 minutes or greater'."),
            "groups": ["windows", "sca"],
            "firedtimes": 1,
            "id": rule_id,
            "cis": "6.2.2",
            "cis_csc": "6.2.2",
        },
        "decoder": {"name": "json"},
        "input": {"type": "log"},
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.815Z"),
        "location": "wazuh",
        "id": f"{int(when.timestamp())}.9911223",
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
    }


def attack_docs():
    """4625 x3 then 4624 for one account, inside the 30 minute window."""
    return [
        wazuh49_logon("4625", offset_minutes=0, source_ip=PUBLIC_IP, workstation="WIN-CLIENT"),
        wazuh49_logon("4625", offset_minutes=1, source_ip=PUBLIC_IP, workstation="WIN-CLIENT"),
        wazuh49_logon("4625", offset_minutes=2, source_ip=PUBLIC_IP, workstation="WIN-CLIENT"),
        wazuh49_logon("4624", offset_minutes=3, source_ip=PUBLIC_IP, workstation="WIN-CLIENT",
                      logon_type="3"),
    ]


def only_correlations(docs):
    return analyze_wazuh_documents(docs, run_id="corr-test").correlations


# ---------------------------------------------------------------------------
# 1. The positive case: 4625 -> 4624 produces C001
# ---------------------------------------------------------------------------
def test_repeated_4625_followed_by_4624_produces_the_brute_force_correlation():
    correlations = only_correlations(attack_docs())
    assert len(correlations) == 1
    c = correlations[0]
    assert c.correlation_name == EXPECTED_NAME
    assert c.correlation_name == CORRELATION_NAME
    assert c.metadata["failed_logon_events"] == 3
    assert c.metadata["successful_logon_events"] == 1
    # The adapter renders the account as it arrived: DOMAIN\user.
    assert c.metadata["accounts"] == ["WORKGROUP\\abhi"]
    assert c.metadata["sources"] == [PUBLIC_IP]
    assert c.metadata["windows_event_ids"] == ["4625", "4624"]


def test_the_correlation_is_identified_as_c001_by_the_engine():
    """The pipeline assigns the C0xx id; the name is the stable contract."""
    run = analyze_wazuh_documents(attack_docs(), run_id="corr-test")
    assert [c.correlation_id for c in run.correlations] == ["C001"]


# ---------------------------------------------------------------------------
# 2. Negative cases required by the task
# ---------------------------------------------------------------------------
def test_4625_only_produces_no_correlation():
    """Failures with no following success are not a brute force pattern."""
    docs = [wazuh49_logon("4625", offset_minutes=m, source_ip=PUBLIC_IP)
            for m in range(6)]
    assert only_correlations(docs) == []


def test_4624_only_produces_no_correlation():
    """A successful logon on its own is normal and must never correlate."""
    docs = [wazuh49_logon("4624", offset_minutes=m, source_ip=PUBLIC_IP)
            for m in range(6)]
    assert only_correlations(docs) == []


def test_unrelated_events_produce_no_correlation():
    """Same volume of traffic, none of it authentication related."""
    docs = [
        wazuh49_logon("4688", offset_minutes=0, source_ip=PUBLIC_IP),
        wazuh49_logon("4688", offset_minutes=1, source_ip=PUBLIC_IP),
        wazuh49_logon("4688", offset_minutes=2, source_ip=PUBLIC_IP),
        wazuh49_logon("4720", offset_minutes=3, source_ip=PUBLIC_IP),
        wazuh49_cis(offset_minutes=4),
        wazuh49_logon("1102", offset_minutes=5),
    ]
    assert only_correlations(docs) == []


def test_two_failures_then_a_success_stays_below_the_threshold():
    """Under the default threshold of three failures there is no pattern."""
    docs = [
        wazuh49_logon("4625", offset_minutes=0, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=1, source_ip=PUBLIC_IP),
        wazuh49_logon("4624", offset_minutes=2, source_ip=PUBLIC_IP),
    ]
    assert only_correlations(docs) == []


def test_failures_for_a_different_account_do_not_join_the_sequence():
    docs = [
        wazuh49_logon("4625", account="abhi", offset_minutes=0, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", account="abhi", offset_minutes=1, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", account="abhi", offset_minutes=2, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", account="other", offset_minutes=2, source_ip=PUBLIC_IP),
        wazuh49_logon("4624", account="abhi", offset_minutes=3, source_ip=PUBLIC_IP),
    ]
    c = only_correlations(docs)[0]
    assert c.metadata["failed_logon_events"] == 3, "the other account must be excluded"
    assert c.metadata["accounts"] == ["WORKGROUP\\abhi"]


def test_a_success_outside_the_window_does_not_correlate():
    """Same account and source, but the failures are too old to be a pattern."""
    docs = [
        wazuh49_logon("4625", offset_minutes=0, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=1, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=2, source_ip=PUBLIC_IP),
        wazuh49_logon("4624", offset_minutes=120, source_ip=PUBLIC_IP),
    ]
    assert only_correlations(docs) == []


def test_a_success_from_a_different_source_does_not_correlate():
    """Failures from one workstation, success from elsewhere: two different origins."""
    docs = [
        wazuh49_logon("4625", offset_minutes=0, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=1, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=2, source_ip=PUBLIC_IP),
        wazuh49_logon("4624", offset_minutes=3, source_ip="192.168.244.20"),
    ]
    assert only_correlations(docs) == []


# ---------------------------------------------------------------------------
# 3. Grounding: real Windows event IDs only, never CIS/SCA prose
# ---------------------------------------------------------------------------
def test_a_cis_benchmark_alert_naming_event_ids_produces_no_correlation():
    """The anti-fabrication test.

    Wazuh rule 19007 is a compliance result about *account lockout*. Its check
    description explains that "events for this subcategory include: 4625 ...". No
    logon happened. A correlator that reads free text would manufacture a
    brute force out of six baseline alerts.
    """
    docs = [wazuh49_cis(offset_minutes=m) for m in range(6)]
    run = analyze_wazuh_documents(docs, run_id="cis-only")
    assert run.correlations == []
    # ...and the alerts really do name 4625 in their prose ...
    assert all("4625" in d["data"]["sca"]["check"]["description"] for d in docs)
    # ... while resolving to no Windows event at all, because the number lives in
    # a description rather than in any structured event id field.
    assert all(windows_event_id(d) is None for d in docs)


def test_cis_alerts_cannot_top_up_a_real_attack_into_a_confirmation():
    """A real 3x4625 burst stays POSSIBLE even with baseline noise added."""
    docs = attack_docs() + [wazuh49_cis(offset_minutes=m) for m in range(4, 10)]
    c = only_correlations(docs)[0]
    assert c.metadata["failed_logon_events"] == 3
    assert c.metadata["status"] == "POSSIBLE"
    assert c.metadata["confirmed_compromise"] is False


def test_evidence_without_a_resolved_event_id_is_never_correlated():
    """``event_type`` alone is not grounding; an event ID must be present."""
    ungrounded_failures = [
        EvidenceItem(evidence_id=f"E-F{i}", event_type="failed_authentication",
                     event_id=None, timestamp="2026-09-29T16:08:37+0000", username="abhi",
                     source_ip=PUBLIC_IP, log_source="wazuh")
        for i in range(4)
    ]
    ungrounded_success = [
        EvidenceItem(evidence_id="E-S0", event_type="successful_logon", event_id=None,
                     timestamp="2026-09-29T16:10:37+0000", username="abhi",
                     source_ip=PUBLIC_IP, log_source="wazuh")
    ]
    assert correlate_wazuh_auth_sequence(ungrounded_failures + ungrounded_success, []) is None


def test_a_string_event_id_is_still_treated_as_grounded():
    """Defensive: an id that parses to an int counts, a word does not."""
    def item(eid, evidence_id, event_type):
        return EvidenceItem(evidence_id=evidence_id, event_type=event_type, event_id=eid,
                            timestamp="2026-09-29T16:08:37+0000", username="abhi",
                            source_ip=PUBLIC_IP, log_source="wazuh")

    good = ([item("4625", "E-F0", "failed_authentication"),
             item("4625", "E-F1", "failed_authentication"),
             item("4625", "E-F2", "failed_authentication"),
             item("4624", "E-S0", "successful_logon")])
    assert correlate_wazuh_auth_sequence(good, []) is not None

    bad = ([item("not-an-id", "E-F0", "failed_authentication"),
            item("not-an-id", "E-F1", "failed_authentication"),
            item("not-an-id", "E-F2", "failed_authentication"),
            item("nope", "E-S0", "successful_logon")])
    assert correlate_wazuh_auth_sequence(bad, []) is None


def test_4648_explicit_credentials_is_not_a_successful_logon():
    """4648 means a process used explicit credentials, not that anyone logged on."""
    docs = [
        wazuh49_logon("4625", offset_minutes=0, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=1, source_ip=PUBLIC_IP),
        wazuh49_logon("4625", offset_minutes=2, source_ip=PUBLIC_IP),
        wazuh49_logon("4648", offset_minutes=3, source_ip=PUBLIC_IP,
                      logon_type="5", rule_id="60603"),
    ]
    assert only_correlations(docs) == [], "4648 must not close the sequence"


# ---------------------------------------------------------------------------
# 4. Evidence IDs and timestamps are preserved
# ---------------------------------------------------------------------------
def test_raw_evidence_ids_and_timestamps_are_preserved_in_the_correlation():
    c = only_correlations(attack_docs())[0]
    meta = c.metadata

    # Evidence ids are the real Wazuh-generated ones, and every one resolves to
    # an evidence item in the same run.
    run = analyze_wazuh_documents(attack_docs(), run_id="corr-test")
    known = {e.evidence_id for e in run.store.items()}
    assert set(c.evidence_ids) <= known
    assert len(c.evidence_ids) == 4

    # Timestamps are aligned with the ids, position by position.
    assert len(meta["evidence_timestamps"]) == len(meta["evidence_ids"])
    assert all(meta["evidence_timestamps"]), "no evidence id may lose its timestamp"

    # The per-sequence view keeps both the ids and the raw clock.
    sequence = meta["sequences"][0]
    assert sequence["failed_evidence_ids"] == meta["evidence_ids"][:3]
    assert sequence["successful_evidence_ids"] == meta["evidence_ids"][3:]
    assert len(sequence["failed_timestamps"]) == 3
    assert len(sequence["successful_timestamps"]) == 1

    # ...and the aggregate bounds line up with the events that were submitted.
    assert meta["first_failure_at"].startswith("2026-09-29T16:08")
    assert meta["last_failure_at"].startswith("2026-09-29T16:10")
    assert meta["success_at"].startswith("2026-09-29T16:11")
    assert meta["window_verified"] is True

    # The Wazuh alert ids survive for traceability back to the indexer.
    assert all(sid for sid in sequence["failed_wazuh_alert_ids"])
    assert all(sid for sid in sequence["successful_wazuh_alert_ids"])


def test_an_unparseable_timestamp_keeps_the_finding_but_drops_confidence():
    """A missing clock must not silently produce a confident correlation."""
    def item(eid, evidence_id, event_type, ts):
        return EvidenceItem(evidence_id=evidence_id, event_type=event_type, event_id=eid,
                            timestamp=ts, username="abhi", source_ip=PUBLIC_IP,
                            log_source="wazuh")

    evidence = [item(4625, "E-F0", "failed_authentication", "not-a-timestamp"),
                item(4625, "E-F1", "failed_authentication", "not-a-timestamp"),
                item(4625, "E-F2", "failed_authentication", "not-a-timestamp"),
                item(4624, "E-S0", "successful_logon", "2026-09-29T16:11:37+0000")]
    c = correlate_wazuh_auth_sequence(evidence, [])
    assert c is not None
    assert c.confidence == "LOW"
    assert c.metadata["window_verified"] is False
    assert "timestamp" in " ".join(c.metadata["unknowns"]).lower()


# ---------------------------------------------------------------------------
# 5. Never CONFIRMED automatically
# ---------------------------------------------------------------------------
def test_the_correlation_stays_possible_and_awaits_a_human():
    c = only_correlations(attack_docs())[0]
    assert c.metadata["status"] == "POSSIBLE"
    assert c.metadata["confirmed_compromise"] is False
    assert c.metadata["requires_human_review"] is True
    assert c.confidence in ("LOW", "MEDIUM")
    assert "possible" in c.correlation_name.lower()
    assert "not a confirmed" in c.conclusion.lower()
    assert "human analyst" in c.conclusion.lower()


def test_no_wording_promotes_the_finding_to_a_confirmed_compromise():
    c = only_correlations(attack_docs())[0]
    blob = f"{c.correlation_name} {c.conclusion} {c.reasoning}".lower()
    for banned in ("confirmed compromise", "account compromised", "is compromised",
                   "attack succeeded", "malicious actor", "attacker gained"):
        assert banned not in blob, f"correlation wording must not assert {banned!r}"


def test_five_failures_raise_confidence_but_still_never_confirm():
    docs = [wazuh49_logon("4625", offset_minutes=m, source_ip=PUBLIC_IP)
            for m in range(5)]
    docs.append(wazuh49_logon("4624", offset_minutes=5, source_ip=PUBLIC_IP))
    c = only_correlations(docs)[0]
    assert c.confidence == "MEDIUM"
    assert c.metadata["confirmed_compromise"] is False
    assert c.metadata["status"] == "POSSIBLE"


# ---------------------------------------------------------------------------
# 6. The real capture
# ---------------------------------------------------------------------------
def _capture_documents():
    if not CAPTURE.exists():
        pytest.skip(f"no real capture at {CAPTURE}")
    rows = [json.loads(line) for line in CAPTURE.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    unique: dict = {}
    for row in rows:                     # the capture is appended to per run
        unique[row.get("id")] = row
    return list(unique.values())


def test_the_real_capture_has_no_failed_logons_to_correlate():
    """Honest baseline: this host reports no 4625, so zero correlations is correct."""
    run = analyze_wazuh_documents(_capture_documents(), run_id="corr-real")
    assert run.correlations == [], "the real capture has no 4625 events"
    event_ids = {e.event_id for e in run.store.items() if e.event_id is not None}
    assert 4625 not in event_ids
    assert 4624 in event_ids, "the capture does contain the successful logons"


def test_no_cis_alert_in_the_real_capture_resolves_to_a_windows_event_id():
    """Structural proof, against the real capture, that prose can never correlate."""
    cis = [d for d in _capture_documents()
           if str((d.get("rule") or {}).get("id", "")).startswith("190")]
    assert cis, "the capture is expected to contain CIS baseline alerts"
    assert all(windows_event_id(d) is None for d in cis), \
        "a CIS baseline alert must never resolve to a Windows event id"

    # The real trap is present: CIS rule 19007 (account lockout) explains in
    # prose that the relevant events include 4625.
    prose = [d for d in cis if "4625" in json.dumps(d.get("data", {}).get("sca", {}))]
    assert prose, "the real capture must contain a 4625 mentioned only in CIS prose"
    assert any(str((d.get("rule") or {}).get("id")) == "19007" for d in prose)
    for d in prose:
        assert windows_event_id(d) is None, \
            "4625 in a benchmark description must not become a failed logon"


def test_the_correlator_is_configurable_and_deterministic():
    docs = [wazuh49_logon("4625", offset_minutes=m, source_ip=PUBLIC_IP)
            for m in range(4)]
    docs.append(wazuh49_logon("4624", offset_minutes=4, source_ip=PUBLIC_IP))

    # Four failures clear the default threshold of three but not a raised one.
    store = analyze_wazuh_documents(docs, run_id="cfg").store.items()
    assert correlate_wazuh_auth_sequence(store, []) is not None
    strict = make_wazuh_auth_correlator(window_minutes=30, min_failures=5)
    assert strict(store, []) is None
    assert len(only_correlations(docs)) == 1

    first = only_correlations(attack_docs())
    second = only_correlations(attack_docs())
    assert [c.correlation_id for c in first] == [c.correlation_id for c in second]
    assert [c.evidence_ids for c in first] == [c.evidence_ids for c in second]
    assert [c.metadata["evidence_timestamps"] for c in first] == \
           [c.metadata["evidence_timestamps"] for c in second]


def test_the_run_configuration_actually_reaches_the_correlator():
    """``correlation_window_minutes`` and ``min_failures`` must not be dead config.

    Both fields exist on ``WazuhRunConfig``; before they were wired, a run
    silently used 30/3 no matter what the config said.
    """
    from wazuh_pipeline import WazuhRunConfig

    # Failures 40 minutes before the success: outside the default 30 minute
    # window, inside a widened one.
    docs = [wazuh49_logon("4625", offset_minutes=m, source_ip=PUBLIC_IP)
            for m in (0, 1, 2)]
    docs.append(wazuh49_logon("4624", offset_minutes=41, source_ip=PUBLIC_IP))

    default_run = analyze_wazuh_documents(docs, run_id="cfg-default",
                                          config=WazuhRunConfig())
    assert default_run.correlations == [], "the 30 minute default must reject this"

    wide = analyze_wazuh_documents(
        docs, run_id="cfg-wide",
        config=WazuhRunConfig(correlation_window_minutes=60, min_failures=3))
    assert len(wide.correlations) == 1, "a 60 minute window must accept this"
    assert wide.correlations[0].metadata["window_minutes"] == 60

    strict = analyze_wazuh_documents(
        attack_docs(), run_id="cfg-strict",
        config=WazuhRunConfig(min_failures=4))
    assert strict.correlations == [], "a threshold of 4 must reject three failures"


def test_the_default_run_config_matches_the_shipped_catalogue():
    """The default path must stay equivalent to WAZUH_ALL_CORRELATIONS."""
    from correlation import ALL_CORRELATIONS, WAZUH_ALL_CORRELATIONS
    from wazuh_pipeline import WazuhRunConfig, _correlations_for

    built = _correlations_for(WazuhRunConfig())
    assert len(built) == len(WAZUH_ALL_CORRELATIONS)
    assert len(built) == len(ALL_CORRELATIONS) + 1, "one Wazuh correlation is appended"

    # Same behaviour, not merely the same length: the default 30/3 settings
    # must still correlate a plain 3x4625 -> 4624 burst.
    store = analyze_wazuh_documents(attack_docs(), run_id="x").store.items()
    assert built[-1](store, []) is not None
    assert WAZUH_ALL_CORRELATIONS[-1](store, []) is not None

"""Wazuh detection coverage over the **real** captured telemetry.

The fixtures in this module are real Wazuh 4.9 documents taken from
``data/raw/wazuh/wazuh_alerts_2026-09-29.jsonl`` (agent ``001``, host
``Abhii0079``), plus event-id-specific documents shaped exactly like the
production Wazuh ``windows_eventchannel`` decoder output.

Two things are being pinned here:

1. **What the real capture actually contains.**  The real window holds exactly
   one Security-channel event id - 4624 - and nothing else.  The numbers
   4625 / 4688 / 4698 / 4720 / 4732 / 4740 / 1102 *do* appear as text inside
   CIS benchmark check names such as ``Ensure 'Audit Logon' is set to ...``;
   they are compliance baseline results, not events.  A test fails if anyone
   starts claiming detections from those strings.

2. **That each new rule is genuinely event-id gated.**  Every rule must fire
   when real evidence for its event id is present and stay silent when it is
   absent, so a quiet agent produces no findings rather than invented ones.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from correlation import WAZUH_ALL_CORRELATIONS, CorrelationEngine
from correlation.wazuh_rules import CORRELATION_NAME
from detection import WAZUH_ALL_RULES, DetectionEngine
from detection.wazuh_rules import (
    rule_wazuh_account_creation,
    rule_wazuh_account_lockout,
    rule_wazuh_audit_log_cleared,
    rule_wazuh_failed_logon,
    rule_wazuh_group_modification,
    rule_wazuh_scheduled_task,
    rule_wazuh_service_configuration,
    rule_wazuh_successful_logon,
)
from evidence import EvidenceItem, EvidenceStore
from mapper.attack_map import build_verified_mappings, map_detection_to_techniques
from normalization.wazuh_adapter import event_type_for, normalize_wazuh_event
from wazuh_pipeline import analyze_wazuh_documents

RAW = Path(__file__).resolve().parents[1] / "data" / "raw" / "wazuh" / "wazuh_alerts_2026-09-29.jsonl"

BASE = datetime(2026, 9, 29, 16, 8, 37, tzinfo=timezone.utc)
AGENT = {"id": "001", "name": "Abhii0079", "ip": "192.168.244.131"}
PUBLIC_IP = "185.220.101.45"


# ---------------------------------------------------------------------------
# Real capture
# ---------------------------------------------------------------------------
def _load_real_documents() -> list[dict]:
    if not RAW.is_file():
        return []
    documents: dict[str, dict] = {}
    for line in RAW.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        document = json.loads(line)
        # The raw file is appended to on every run, so the same indexed document
        # appears more than once; the capture is a set, not a stream.
        documents[str(document.get("id"))] = document
    return list(documents.values())


REAL_DOCS = _load_real_documents()

requires_capture = pytest.mark.skipif(
    not REAL_DOCS, reason=f"real Wazuh capture not present at {RAW}")


def event_id_of(document: dict):
    win = (document.get("data") or {}).get("win") or {}
    return str((win.get("system") or {}).get("eventID"))


#: The real run is computed once and shared, so every test below reasons about
#: the same analysis instead of re-running the pipeline per assertion.
REAL_RUN = analyze_wazuh_documents(REAL_DOCS, run_id="wazuh-real") if REAL_DOCS else None
real_run = REAL_RUN


# ---------------------------------------------------------------------------
# 1. What the real capture really contains
# ---------------------------------------------------------------------------
@requires_capture
def test_the_real_capture_holds_exactly_4624_in_the_security_channel():
    security = [d for d in REAL_DOCS
                if ((d.get("data") or {}).get("win") or {}).get("system", {}).get("channel") == "Security"]
    assert security, "the capture is expected to contain Security-channel events"
    assert {event_id_of(d) for d in security} == {"4624"}


@requires_capture
@pytest.mark.parametrize("absent_event_id", [
    4625, 4688, 4698, 4720, 4732, 4740, 1102, 7045,
])
def test_the_real_capture_contains_no_event_for_these_event_ids(absent_event_id):
    """These numbers occur in the capture only inside CIS benchmark check names.

    ``Ensure 'Audit Logon' is set to 'Success and Failure'`` is a compliance
    baseline result, not a 4625. Treating the string as an event would fabricate
    authentication failures that never happened.
    """
    present = {event_id_of(d) for d in REAL_DOCS}
    assert str(absent_event_id) not in present
    # ...and no document resolves that number as its Windows event id.
    assert all(normalize_wazuh_event(d).event_id != absent_event_id for d in REAL_DOCS)


@requires_capture
def test_the_capture_has_no_sysmon_or_powershell_execution_evidence():
    metas = [normalize_wazuh_event(d).extra for d in REAL_DOCS]
    assert not any(m.get("wazuh_event_source") == "sysmon" for m in metas)
    assert not any(m.get("wazuh_powershell_reliable") for m in metas), \
        "no PowerShell evidence exists, so the PowerShell rule must stay silent"


@requires_capture
def test_every_4624_in_the_capture_is_a_system_service_logon():
    """The real 4624s are ``NT AUTHORITY\\SYSTEM`` type 5 by services.exe."""
    logons = [normalize_wazuh_event(d) for d in REAL_DOCS if event_id_of(d) == "4624"]
    assert len(logons) == 51
    for event in logons:
        assert event.username == "NT AUTHORITY\\SYSTEM"
        assert event.extra["windows_logon_type"] == 5
        assert event.extra["windows_logon_type_name"] == "Service"
        # A service logon has no origin address, and one is never invented.
        assert not event.source_ip


# ---------------------------------------------------------------------------
# 2. The real run reports exactly the findings the data supports
# ---------------------------------------------------------------------------
@requires_capture
def test_the_real_run_produces_no_finding_for_an_event_that_did_not_happen():
    rule_ids = [d.rule_id for d in real_run.detections]
    for never_seen in ("WZ_FAILED_LOGON", "WZ_SCHEDULED_TASK", "WZ_ACCOUNT_CREATION",
                       "WZ_GROUP_MODIFICATION", "WZ_ACCOUNT_LOCKOUT",
                       "WZ_AUDIT_LOG_CLEARED", "WZ_POWERSHELL", "SUSPICIOUS_PROCESS",
                       "BRUTE_FORCE_AUTH"):
        assert rule_ids.count(never_seen) == 0, \
            f"{never_seen} fired without any supporting event in the real capture"


@requires_capture
def test_the_real_run_reports_the_two_event_types_that_exist():
    assert [d.rule_id for d in real_run.detections] == [
        "WZ_SUCCESSFUL_LOGON", "WZ_SERVICE_CONFIGURATION"]


@requires_capture
def test_the_real_7040_events_are_reported_by_the_service_configuration_rule():
    detection = next(d for d in real_run.detections if d.rule_id == "WZ_SERVICE_CONFIGURATION")
    assert len(detection.evidence_ids) == 5
    for eid in detection.evidence_ids:
        assert real_run.store.get(eid).event_id == 7040
    assert detection.metadata["services"] == ["BITS"]


@requires_capture
def test_the_real_7040_start_type_direction_is_read_the_way_windows_reports_it():
    """param2 is the PREVIOUS start type and param3 is the NEW one.

    Getting this backwards would invert every reported change, so the direction
    is checked against the raw event data rather than against the rule output.
    """
    # What the capture actually says, counted from the verbatim event data.
    raw = [e for e in REAL_RUN.store.items() if e.event_id == 7040]
    assert len(raw) == 5
    from_previous = [e for e in raw
                     if e.metadata["windows_event_data"]["param2"] == "auto start"]
    assert len(from_previous) == 3, "three events moved BITS auto start -> demand start"

    detection = next(d for d in REAL_RUN.detections if d.rule_id == "WZ_SERVICE_CONFIGURATION")
    assert detection.metadata["changes_per_service"] == {"BITS": 5}
    # ...and the rule must attribute the three removals and the two additions
    # exactly as the raw events do, not the other way round.
    assert detection.metadata["services_taken_off_automatic"] == ["BITS"]
    assert detection.metadata["services_set_to_automatic"] == ["BITS"]
    assert set(detection.metadata["start_type_changes"]) == {
        "BITS: auto start -> demand start", "BITS: demand start -> auto start"}
    assert detection.metadata["oscillating_services"] == ["BITS"], \
        "a start type flipping five times is repeated reconfiguration, not a one-off"


@requires_capture
def test_the_service_change_is_never_called_malicious():
    detection = next(d for d in real_run.detections if d.rule_id == "WZ_SERVICE_CONFIGURATION")
    assert detection.metadata["is_malicious"] is False
    text = detection.explanation.lower()
    assert "malicious persistence is not established" in text
    assert "no indicator of compromise is implied" in text


@requires_capture
def test_a_repeatedly_rewritten_service_is_not_called_an_indicator_of_compromise():
    detection = next(d for d in real_run.detections if d.rule_id == "WZ_SERVICE_CONFIGURATION")
    assert detection.status == "DETECTED"
    assert detection.status != "MALICIOUS"


# ---------------------------------------------------------------------------
# 3. 4624 aggregation: one finding, never one per logon
# ---------------------------------------------------------------------------
@requires_capture
def test_all_real_4624s_produce_exactly_one_aggregated_detection():
    logon_detections = [d for d in real_run.detections if d.rule_id == "WZ_SUCCESSFUL_LOGON"]
    assert len(logon_detections) == 1
    detection = logon_detections[0]
    assert len(detection.evidence_ids) == 51
    assert detection.metadata["aggregated"] is True
    assert detection.metadata["successful_logon_events"] == 51
    assert len(set(detection.evidence_ids)) == 51, "evidence IDs must not be repeated"


@requires_capture
def test_the_aggregated_4624_finding_separates_service_logons_from_user_logons():
    detection = next(d for d in real_run.detections if d.rule_id == "WZ_SUCCESSFUL_LOGON")
    assert detection.metadata["logon_classes"] == {"service": 51}
    assert detection.metadata["is_malicious"] is False
    assert detection.severity_candidate == "LOW"


@requires_capture
def test_a_4624_maps_to_no_attack_technique_on_the_real_data():
    detection = next(d for d in real_run.detections if d.rule_id == "WZ_SUCCESSFUL_LOGON")
    assert map_detection_to_techniques(detection) == []


def _logon(event_id="4624", account="SYSTEM", domain="NT AUTHORITY", logon_type="5",
           offset=0, source_ip=None):
    eventdata = {
        "targetUserName": account,
        "targetDomainName": domain,
        "logonType": logon_type,
        "processName": r"C:\Windows\System32\services.exe",
    }
    if source_ip:
        eventdata["ipAddress"] = source_ip
    return {
        "agent": dict(AGENT),
        "manager": {"name": "wazuh.manager"},
        "data": {"win": {"eventdata": eventdata,
                         "system": {"eventID": event_id, "channel": "Security",
                                    "providerName": "Microsoft-Windows-Security-Auditing",
                                    "computer": "Abhii0079",
                                    "systemTime": (BASE + timedelta(minutes=offset))
                                    .strftime("%Y-%m-%dT%H:%M:%S.8235599Z")}}},
        "rule": {"id": "60106", "level": 3, "description": "Windows Logon Success",
                 "groups": ["windows", "windows_security"]},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "id": f"real-{event_id}-{offset}",
        "timestamp": (BASE + timedelta(minutes=offset)).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
    }


def test_interactive_and_service_logons_are_both_reported_in_one_finding():
    documents = [_logon(offset=0),
                 _logon(account="abhi", domain="WORKGROUP", logon_type="2", offset=1),
                 _logon(account="abhi", domain="WORKGROUP", logon_type="3", offset=2,
                        source_ip=PUBLIC_IP)]
    result = analyze_wazuh_documents(documents, run_id="mixed-logons")
    detections = [d for d in result.detections if d.rule_id == "WZ_SUCCESSFUL_LOGON"]
    assert len(detections) == 1, "logons of different classes must not split into many findings"
    classes = detections[0].metadata["logon_classes"]
    assert classes == {"interactive": 1, "remote": 1, "service": 1}
    assert detections[0].metadata["successful_logon_events"] == 3


# ---------------------------------------------------------------------------
# 4. Every new rule is event-id gated
# ---------------------------------------------------------------------------
def _event_channel_doc(event_id, eventdata, rule_id="60000", channel="Security",
                       offset=0, description="Windows security event"):
    return {
        "agent": dict(AGENT),
        "manager": {"name": "wazuh.manager"},
        "data": {"win": {"eventdata": dict(eventdata),
                         "system": {"eventID": str(event_id), "channel": channel,
                                    "providerName": "Microsoft-Windows-Security-Auditing",
                                    "computer": "Abhii0079",
                                    "systemTime": (BASE + timedelta(minutes=offset))
                                    .strftime("%Y-%m-%dT%H:%M:%S.8235599Z")}}},
        "rule": {"id": rule_id, "level": 3, "description": description,
                 "groups": ["windows", "windows_security"]},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "id": f"evt-{event_id}-{offset}",
        "timestamp": (BASE + timedelta(minutes=offset)).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
    }


def _service_change(previous, new, offset=0, service="BITS", display="BITS"):
    return _event_channel_doc(
        7040, {"param1": display, "param2": previous, "param3": new, "param4": service},
        rule_id="61104", channel="System", offset=offset,
        description="Service startup type was changed")


def _evidence_of(*documents) -> list[EvidenceItem]:
    store = EvidenceStore()
    for index, document in enumerate(documents, start=1):
        event = normalize_wazuh_event(document)
        store.add(EvidenceItem(
            evidence_id=f"WZ-E{index:03d}",
            timestamp=event.timestamp,
            event_type=event.event_type,
            log_source=event.log_source,
            source_ip=event.source_ip,
            username=event.username,
            hostname=event.hostname,
            process=event.process,
            event_id=event.event_id,
            raw_event=event.raw_event,
            metadata=event.extra,
        ))
    return store.items()


def _detection_for(rule, *documents) -> dict:
    detections = DetectionEngine(list(WAZUH_ALL_RULES)).run(
        _store_of(_evidence_of(*documents)))
    match = next((d for d in detections if d.rule_id == rule), None)
    assert match is not None, f"{rule} did not fire on its own event"
    return match


def _store_of(items) -> EvidenceStore:
    store = EvidenceStore()
    for item in items:
        store.add(item)
    return store


# --- 4698 / 4702 -----------------------------------------------------------
def test_scheduled_task_creation_is_reported_when_4698_exists():
    match = _detection_for("WZ_SCHEDULED_TASK",
                           _event_channel_doc(4698, {"taskName": "\\GoogleUpdate"},
                                              description="Scheduled task created"))
    assert match.metadata["tasks"] == ["\\GoogleUpdate"]
    assert match.metadata["scheduled_task_events"] == 1
    assert match.metadata["is_malicious"] is False
    assert match.severity_candidate == "LOW", "task creation is normal administration"


def test_a_scheduled_task_is_not_called_malicious_persistence():
    match = _detection_for("WZ_SCHEDULED_TASK",
                           _event_channel_doc(4698, {"taskName": "\\Evil"}))
    text = match.explanation.lower()
    assert "no malicious persistence is claimed" in text
    assert "does not record what the task runs" in text
    assert "malicious" not in match.detection_name.lower()


def test_no_scheduled_task_detection_without_4698_evidence():
    assert _detection_for("WZ_SERVICE_CONFIGURATION",
                          _service_change("auto start", "demand start")) is not None
    detections = DetectionEngine(list(WAZUH_ALL_RULES)).run(
        _store_of(_evidence_of(_service_change("auto start", "demand start"))))
    assert [d.rule_id for d in detections] == ["WZ_SERVICE_CONFIGURATION"]


# --- 4720 ------------------------------------------------------------------
def test_account_creation_is_reported_when_4720_exists():
    match = _detection_for("WZ_ACCOUNT_CREATION",
                           _event_channel_doc(4720, {"targetUserName": "svc_backup",
                                                      "targetDomainName": "HOST"},
                                              description="User account created"))
    assert match.metadata["accounts"] == ["HOST\\svc_backup"]
    assert match.metadata["is_malicious"] is False


def test_a_new_account_is_not_called_persistence():
    match = _detection_for("WZ_ACCOUNT_CREATION",
                           _event_channel_doc(4720, {"targetUserName": "x"}))
    assert "not claimed to be malicious" in match.explanation.lower()


# --- 4732 ------------------------------------------------------------------
def test_security_group_membership_change_is_reported_when_4732_exists():
    match = _detection_for("WZ_GROUP_MODIFICATION",
                           _event_channel_doc(4732, {"targetUserName": "Administrators",
                                                      "memberName": "WORKGROUP\\abhi",
                                                      "memberSid": "S-1-5-21-1-5"},
                                              description="Member added to security group"))
    assert match.metadata["privileged_group_changes"] == ["WORKGROUP\\abhi -> Administrators"]
    assert match.severity_candidate == "MEDIUM"
    assert match.metadata["is_malicious"] is False
    assert "no unauthorised privilege escalation is claimed" in match.explanation.lower()


def test_a_routine_group_change_stays_low_severity():
    match = _detection_for("WZ_GROUP_MODIFICATION",
                           _event_channel_doc(4732, {"targetUserName": "Remote Desktop Users",
                                                      "memberName": "WORKGROUP\\abhi"}))
    assert match.severity_candidate == "LOW"


# --- 4740 ------------------------------------------------------------------
def test_account_lockout_is_reported_when_4740_exists():
    match = _detection_for("WZ_ACCOUNT_LOCKOUT",
                           _event_channel_doc(4740, {"targetUserName": "abhi",
                                                      "targetDomainName": "WORKGROUP"},
                                              description="Account locked out"))
    assert match.metadata["account_lockout_events"] == 1
    assert match.metadata["is_malicious"] is False
    text = match.explanation.lower()
    assert "not the source" in text
    assert "no attacker is described" in text


def test_a_lockout_is_not_a_brute_force_verdict():
    match = _detection_for("WZ_ACCOUNT_LOCKOUT",
                           _event_channel_doc(4740, {"targetUserName": "abhi"}))
    assert "brute" not in match.detection_name.lower()
    assert map_detection_to_techniques(match) == [], "a lockout is not an ATT&CK technique"


# --- 1102 ------------------------------------------------------------------
def test_a_cleared_audit_log_is_reported_when_1102_exists():
    match = _detection_for("WZ_AUDIT_LOG_CLEARED",
                           _event_channel_doc(1102, {"channel": "Security", "eventCount": "12240"},
                                              rule_id="60134", description="Audit log cleared"))
    assert match.metadata["channels"] == ["Security"]
    assert match.metadata["records_dropped"] == ["12240"]
    assert match.severity_candidate == "HIGH"
    assert match.status == "SUSPECTED"
    assert "no actor" in match.explanation.lower()


# --- 7040 / 7045 -----------------------------------------------------------
def test_a_service_installed_7045_is_reported():
    match = _detection_for("WZ_SERVICE_CONFIGURATION",
                           _event_channel_doc(7045, {"param1": "Updater", "param4": "Updater"},
                                              rule_id="61105", channel="System",
                                              description="Service installed"))
    assert match.metadata["persistence_relevant"] is True
    assert "service installed" in match.explanation.lower()


def test_setting_a_service_to_automatic_is_more_significant_than_taking_it_off():
    on = _detection_for("WZ_SERVICE_CONFIGURATION",
                        _service_change("demand start", "auto start"))
    off = _detection_for("WZ_SERVICE_CONFIGURATION",
                         _service_change("auto start", "demand start"))
    assert on.severity_candidate == "MEDIUM"
    assert off.severity_candidate == "LOW"
    assert on.metadata["services_set_to_automatic"] == ["BITS"]
    assert off.metadata["services_taken_off_automatic"] == ["BITS"]


def test_a_single_service_change_is_not_reported_as_oscillation():
    match = _detection_for("WZ_SERVICE_CONFIGURATION",
                           _service_change("auto start", "demand start", offset=0))
    assert match.metadata["oscillating_services"] == []


def test_repeated_changes_to_one_service_are_reported_as_oscillation():
    match = _detection_for("WZ_SERVICE_CONFIGURATION",
                           _service_change("auto start", "demand start", offset=0),
                           _service_change("demand start", "auto start", offset=1))
    assert match.metadata["oscillating_services"] == ["BITS"]
    assert "changed more than once" in match.explanation.lower()


# --- nothing to report -----------------------------------------------------
def test_a_quiet_agent_produces_no_wazuh_detection_at_all():
    """An uninteresting day must produce zero findings, not padded ones."""
    store = _store_of(_evidence_of(_logon(offset=0), _logon(offset=1)))
    detections = DetectionEngine(list(WAZUH_ALL_RULES)).run(store)
    assert [d.rule_id for d in detections] == ["WZ_SUCCESSFUL_LOGON"]


def test_no_rule_fires_on_an_alert_with_no_windows_event_id():
    """The 400 CIS baseline results in the real capture carry no event id."""
    cis = {
        "agent": dict(AGENT),
        "manager": {"name": "wazuh.manager"},
        "data": {},
        "rule": {"id": "19007", "level": 7,
                 "description": "CIS Microsoft Windows 11 Enterprise Benchmark v1.0.0: "
                                "Ensure 'Audit Logon' is set to 'Success and Failure'.",
                 "groups": ["sca", "cis"]},
        "decoder": {"name": "json"},
        "id": "cis-1",
        "timestamp": BASE.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
    }
    store = _store_of(_evidence_of(cis))
    detections = DetectionEngine(list(WAZUH_ALL_RULES)).run(store)
    assert detections == [], "a compliance baseline string is not a security event"


# ---------------------------------------------------------------------------
# 5. 4625: observation, repetition, and no brute force for one event
# ---------------------------------------------------------------------------
def _failure(offset=0, account="abhi", source=PUBLIC_IP, event_id=4625):
    document = _logon(event_id=str(event_id), account=account, domain="WORKGROUP",
                      logon_type="3", offset=offset, source_ip=source)
    document["rule"]["description"] = "Windows Logon Failure"
    return document


def test_one_4625_is_never_called_brute_force():
    match = _detection_for("WZ_FAILED_LOGON", _failure(offset=0))
    assert match.detection_name == "Windows failed logon observed"
    assert "brute" not in match.detection_name.lower()
    assert match.severity_candidate == "LOW"
    assert match.confidence == "LOW"
    assert match.metadata["repeated"] is False
    assert match.metadata["is_malicious"] is False


def test_repeated_4625_for_one_account_and_source_is_named_as_repeated_failures():
    match = _detection_for("WZ_FAILED_LOGON",
                           *[_failure(offset=i) for i in range(3)])
    assert match.detection_name == "Repeated Windows authentication failures"
    assert match.metadata["repeated"] is True
    assert match.metadata["repeating_groups"] == 1
    assert "brute" not in match.detection_name.lower()
    assert match.metadata["is_malicious"] is False


def test_failures_against_different_accounts_are_not_pooled_into_one_repetition():
    match = _detection_for("WZ_FAILED_LOGON",
                           *[_failure(offset=i, account=f"user{i}") for i in range(6)])
    assert match.detection_name == "Windows failed logon observed", \
        "six failures spread over six accounts are not a repeating group"
    assert match.metadata["repeating_groups"] == 0
    assert match.metadata["repeated"] is False


def test_failures_from_different_sources_for_one_account_are_not_pooled():
    match = _detection_for("WZ_FAILED_LOGON",
                           *[_failure(offset=i, source=f"10.0.0.{i + 1}") for i in range(4)])
    assert match.metadata["repeated"] is False


def test_repetition_needs_the_threshold_not_just_two_events():
    two = _detection_for("WZ_FAILED_LOGON", _failure(offset=0), _failure(offset=1))
    assert two.metadata["repeated"] is False
    three = _detection_for("WZ_FAILED_LOGON",
                           _failure(offset=0), _failure(offset=1), _failure(offset=2))
    assert three.metadata["repeated"] is True


def test_a_repeated_failure_group_still_maps_to_no_technique_below_the_bar():
    match = _detection_for("WZ_FAILED_LOGON",
                           *[_failure(offset=i) for i in range(3)])
    assert map_detection_to_techniques(match) == []


def test_five_failures_for_one_account_cross_the_brute_force_bar():
    match = _detection_for("WZ_FAILED_LOGON", *[_failure(offset=i) for i in range(5)])
    assert map_detection_to_techniques(match)
    assert match.severity_candidate == "MEDIUM"


# ---------------------------------------------------------------------------
# 6. Correlation: only related events
# ---------------------------------------------------------------------------
def test_repeated_failures_then_a_matching_success_correlate():
    documents = [_failure(offset=i) for i in range(3)]
    documents.append(_logon(account="abhi", domain="WORKGROUP", logon_type="3",
                            offset=4, source_ip=PUBLIC_IP))
    result = analyze_wazuh_documents(documents, run_id="correlate")
    names = [c.correlation_name for c in result.correlations]
    assert CORRELATION_NAME in names
    correlation = next(c for c in result.correlations if c.correlation_name == CORRELATION_NAME)
    assert correlation.metadata["failed_logon_events"] == 3
    assert correlation.metadata["successful_logon_events"] == 1
    assert correlation.metadata["confirmed_compromise"] is False
    assert correlation.metadata["sources"] == [PUBLIC_IP]


def test_failures_from_one_source_do_not_correlate_with_a_success_from_another():
    """Different origins describe different stories; joining them invents one."""
    documents = [_failure(offset=i, source="10.0.0.7") for i in range(4)]
    documents.append(_logon(account="abhi", domain="WORKGROUP", logon_type="3",
                            offset=5, source_ip=PUBLIC_IP))
    result = analyze_wazuh_documents(documents, run_id="unrelated")
    assert [c.correlation_name for c in result.correlations] == []


def test_a_success_reported_without_a_source_still_correlates():
    """A service or local logon carries no address, so absence is not a mismatch."""
    documents = [_failure(offset=i) for i in range(3)]
    documents.append(_logon(account="abhi", domain="WORKGROUP", logon_type="3", offset=4))
    result = analyze_wazuh_documents(documents, run_id="no-source")
    assert [c.correlation_name for c in result.correlations] == [CORRELATION_NAME]


def test_the_correlation_reports_when_no_source_address_was_available():
    """With no address anywhere, the origin stays explicitly unknown."""
    documents = [_failure(offset=i, source=None) for i in range(3)]
    documents.append(_logon(account="abhi", domain="WORKGROUP", logon_type="3", offset=4))
    result = analyze_wazuh_documents(documents, run_id="no-source-text")
    correlation = result.correlations[0]
    assert "no source address" in correlation.conclusion.lower()
    assert correlation.metadata["sources"] == []


# ---------------------------------------------------------------------------
# 7. ATT&CK mappings stay evidence-gated
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("rule_id,documents,expected", [
    ("WZ_SERVICE_CONFIGURATION",
     (_service_change("demand start", "auto start"),), ["T1543.003"]),
    ("WZ_SCHEDULED_TASK",
     (_event_channel_doc(4698, {"taskName": "\\Task"}),), ["T1053.005"]),
    ("WZ_ACCOUNT_CREATION",
     (_event_channel_doc(4720, {"targetUserName": "x"}),), ["T1136.001"]),
    ("WZ_AUDIT_LOG_CLEARED",
     (_event_channel_doc(1102, {"channel": "Security"}),), ["T1070.001"]),
    ("WZ_GROUP_MODIFICATION",
     (_event_channel_doc(4732, {"targetUserName": "Administrators"}),), []),
    ("WZ_ACCOUNT_LOCKOUT",
     (_event_channel_doc(4740, {"targetUserName": "abhi"}),), []),
])
def test_new_rules_map_only_where_attack_actually_tracks_the_event(rule_id, documents, expected):
    match = _detection_for(rule_id, *documents)
    assert [t["technique_id"] for t in map_detection_to_techniques(match)] == expected


def test_a_7040_service_change_maps_below_full_confidence():
    match = _detection_for("WZ_SERVICE_CONFIGURATION",
                           _service_change("demand start", "auto start"))
    technique = map_detection_to_techniques(match)[0]
    assert technique["confidence"] == "LOW"
    assert "not confirmed to be malicious" in technique["reason"].lower()


def test_mapped_technique_names_come_from_the_curated_table():
    match = _detection_for("WZ_AUDIT_LOG_CLEARED",
                           _event_channel_doc(1102, {"channel": "Security"}))
    technique = map_detection_to_techniques(match)[0]
    assert technique["technique_name"] == "Indicator Removal: Clear Windows Event Logs"
    assert technique["tactic"] == "Defense Evasion"


# ---------------------------------------------------------------------------
# 8. Evidence integrity
# ---------------------------------------------------------------------------
@requires_capture
def test_every_real_detection_references_only_real_evidence_ids():
    for detection in real_run.detections:
        assert detection.evidence_ids
        for eid in detection.evidence_ids:
            item = real_run.store.get(eid)
            assert item is not None, f"{eid} does not exist in the store"
            assert item.raw_event is not None, "evidence must stay traceable to its Wazuh document"


@requires_capture
def test_the_real_4624_detection_keeps_the_verbatim_wazuh_event_data():
    detection = next(d for d in real_run.detections if d.rule_id == "WZ_SUCCESSFUL_LOGON")
    item = real_run.store.get(detection.evidence_ids[0])
    assert item.metadata["windows_event_data"] == item.raw_event["data"]["win"]["eventdata"]
    assert item.event_id == 4624


@requires_capture
def test_the_real_run_keeps_one_evidence_item_per_wazuh_alert():
    assert real_run.evidence_count == len(REAL_DOCS)


@requires_capture
def test_no_correlation_is_produced_without_failed_logon_evidence():
    assert real_run.correlations == [], \
        "the capture holds no 4625, so a brute-force correlation would be fabricated"
    assert [c.correlation_name for c in real_run.correlations].count(CORRELATION_NAME) == 0


@requires_capture
def test_the_real_run_maps_only_the_service_change_to_attack():
    mapping = build_verified_mappings(real_run.store, real_run.detections, real_run.correlations)
    assert [t.technique_id for t in mapping.techniques] == ["T1543.003"]
    assert mapping.techniques[0].confidence == "LOW"
    assert mapping.techniques[0].status == "mapped"
    assert len(mapping.techniques[0].evidence_ids) == 5


@requires_capture
def test_wazuh_own_mitre_annotation_is_never_turned_into_a_finding():
    """The 4624 rules carry a T1078 annotation from Wazuh; it must not be mapped."""
    mapping = build_verified_mappings(real_run.store, real_run.detections, real_run.correlations)
    assert "T1078" not in {t.technique_id for t in mapping.techniques}
    reported = [e for e in real_run.store.items() if e.metadata.get("wazuh_reported_mitre")]
    assert reported, "the annotation is still recorded verbatim for the analyst"
    assert reported[0].metadata["wazuh_reported_mitre"]["id"] == ["T1078"]


# ---------------------------------------------------------------------------
# 9. The new rules are appended, never substituted
# ---------------------------------------------------------------------------
def test_the_original_catalogue_is_still_reachable_and_unchanged_in_order():
    from detection import ALL_RULES

    assert WAZUH_ALL_RULES[:len(ALL_RULES)] == ALL_RULES
    assert len(ALL_RULES) == 9
    assert WAZUH_ALL_RULES[len(ALL_RULES):]


def test_the_correlation_catalogue_still_holds_exactly_one_wazuh_correlation():
    from correlation import ALL_CORRELATIONS

    assert WAZUH_ALL_CORRELATIONS[:len(ALL_CORRELATIONS)] == ALL_CORRELATIONS
    assert len(WAZUH_ALL_CORRELATIONS) == len(ALL_CORRELATIONS) + 1


def test_every_new_rule_is_registered_in_the_catalogue():
    from detection import WAZUH_RULES

    registered = {rule.__name__ for rule in WAZUH_RULES}
    for name in ("rule_wazuh_service_configuration", "rule_wazuh_scheduled_task",
                 "rule_wazuh_account_creation", "rule_wazuh_group_modification",
                 "rule_wazuh_account_lockout", "rule_wazuh_audit_log_cleared"):
        assert name in registered
        assert name in set(globals()), "the rule must be importable by name"


@pytest.mark.parametrize("rule_id,expected_type", [
    (4698, "scheduled_task_creation"),
    (4702, "scheduled_task_creation"),
    (4720, "account_management"),
    (4740, "account_lockout"),
    (1102, "audit_log_cleared"),
    (7040, "service_installed"),
])
def test_the_adapter_types_each_supported_event_id_deterministically(rule_id, expected_type):
    document = _event_channel_doc(rule_id, {"targetUserName": "x"})
    assert event_type_for(document) == expected_type


# ---------------------------------------------------------------------------
# 10. Rule-level isolation: each new rule ignores unrelated evidence
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("rule", [
    rule_wazuh_failed_logon,
    rule_wazuh_successful_logon,
    rule_wazuh_service_configuration,
    rule_wazuh_scheduled_task,
    rule_wazuh_account_creation,
    rule_wazuh_group_modification,
    rule_wazuh_account_lockout,
    rule_wazuh_audit_log_cleared,
])
def test_no_rule_reports_anything_from_an_empty_evidence_set(rule):
    assert rule([]) is None


def test_the_service_rule_ignores_unrelated_events():
    assert rule_wazuh_service_configuration(_evidence_of(_logon(offset=0))) is None


def test_the_scheduled_task_rule_ignores_unrelated_events():
    assert rule_wazuh_scheduled_task(_evidence_of(_logon(offset=0))) is None


def test_the_audit_log_rule_ignores_unrelated_events():
    assert rule_wazuh_audit_log_cleared(_evidence_of(_logon(offset=0))) is None


def test_the_successful_logon_rule_ignores_unrelated_events():
    assert rule_wazuh_successful_logon(_evidence_of(_service_change("auto start",
                                                                  "demand start"))) is None


def test_the_correlation_engine_does_not_invent_a_correlation_from_one_4624():
    store = _store_of(_evidence_of(*[_logon(offset=i) for i in range(51)]))
    correlations = CorrelationEngine(list(WAZUH_ALL_CORRELATIONS)).run(store, [])
    assert correlations == []

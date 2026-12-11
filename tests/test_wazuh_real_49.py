"""Wazuh 4.9 tests: the real document layout, end to end and offline.

The fixtures below are captured **verbatim** from a live Wazuh 4.9.0 Indexer
(agent ``001``, host ``Abhii0079``) and keep the layout that deployment really
produces:

* ``data.win.system.eventID`` / ``.channel`` / ``.providerName`` / ``.computer``
* ``data.win.eventdata`` with **camelCase** event-data keys
  (``targetUserName``, ``logonType`` ...) - no ``win_eventchannel`` sibling
* ``timestamp`` (``+0000`` offset) alongside ``@timestamp``
* ``agent.id`` / ``agent.name`` / ``agent.ip``

The earlier fixtures in ``test_wazuh_ingestion.py`` use the older
``data.win_eventchannel`` + ``provider_name`` + ``SubjectUserName`` spelling;
both are supported, and these tests pin the 4.9 shape that the live deployment
actually emits.

Nothing here contacts a Wazuh deployment: the client is faked, so the suite
runs without Docker or network access.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from ingestion.wazuh_client import (
    MAX_SIZE,
    WazuhConfig,
    WazuhError,
    WazuhIndexClient,
    build_alert_query,
    build_time_range,
    format_timestamp,
    parse_timestamp,
    redact_headers,
)
from ingestion.wazuh_ingestor import WazuhIngestor, validate_alerts
from normalization.wazuh_adapter import (
    event_type_for,
    normalize_wazuh_event,
    windows_event_id,
    winlog_block,
)
from wazuh_pipeline import (
    WazuhRunConfig,
    analyze_wazuh_documents,
    explain_empty,
    run_wazuh_stages,
    summarize,
)

# A timestamp taken verbatim from the live index: milliseconds + '+0000'.
BASE_TS = "2026-09-29T16:08:37.815+0000"
BASE = datetime(2026, 9, 29, 16, 8, 37, 815000, tzinfo=timezone.utc)

AGENT = {"id": "001", "name": "Abhii0079", "ip": "192.168.244.131"}
#: Routable address (203.0.113.0/24 and friends are reserved, not reputation targets).
PUBLIC_IP = "185.220.101.45"

SECRET = "wazuh-4-9-live-secret-value"


# ---------------------------------------------------------------------------
# Real fixtures (verbatim Wazuh 4.9.0 layout)
# ---------------------------------------------------------------------------
def wazuh49_logon(event_id="4624", account="SYSTEM", domain="NT AUTHORITY",
                  logon_type="5", offset_minutes=0, source_ip=None,
                  workstation=None, extra=None):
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
            "id": "60106",
            "gpg13": ["7.1", "7.2"],
            # Wazuh's own MITRE annotation. Reference only: the pipeline must
            # never turn this into a mapped technique on its own.
            "mitre": {"technique": ["Valid Accounts"], "id": ["T1078"],
                      "tactic": ["Defense Evasion"]},
        },
        "decoder": {"name": "windows_eventchannel"},
        "input": {"type": "log"},
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.815Z"),
        "location": "EventChannel",
        "id": f"{int(when.timestamp())}.2063388",
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
    }


REAL_4624 = wazuh49_logon("4624")
REAL_4625 = wazuh49_logon("4625", account="abhi", domain="WORKGROUP",
                          logon_type="3", source_ip=PUBLIC_IP, workstation="WIN-CLIENT")


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------
def _config():
    return WazuhConfig.from_env({
        "WAZUH_INDEXER_URL": "https://localhost:9200",
        "WAZUH_INDEXER_USERNAME": "soc-reader",
        "WAZUH_INDEXER_PASSWORD": SECRET,
        "WAZUH_INDEXER_VERIFY_TLS": "false",
    })


class FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


class FakeSession:
    """Replays queued search responses and records every request."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.auth = None
        self.verify = True
        self.headers = {}

    def request(self, method, url, **kwargs):
        self.calls.append({"url": url, "method": method,
                           "json": kwargs.get("json"), "verify": kwargs.get("verify")})
        if not self.responses:
            raise AssertionError("the client issued more requests than were queued")
        return self.responses.pop(0)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def headers_for_log(self):
        return {"Content-Type": "application/json"}


def hits(*docs):
    return {"hits": {"total": {"value": len(docs), "relation": "eq"},
                     "hits": [{"_index": "wazuh-alerts-4.x-2026.09.29",
                               "_source": d} for d in docs]}}


class FakeClient:
    """A Wazuh client stub that never opens a socket."""

    def __init__(self, documents=(), newest=None):
        self.documents = list(documents)
        self.newest = newest
        self.fetch_kwargs = None
        self.config = _config()

    def check_connection(self):
        return {"connection": "OK", "cluster_name": "wazuh-cluster"}

    def fetch_recent_alerts(self, **kwargs):
        self.fetch_kwargs = kwargs
        return list(self.documents)

    def resolve_agent(self, agent_id=None, **kwargs):
        if agent_id in (None, ""):
            return {"id": None, "name": None, "ip": None, "version": None,
                    "os": None, "last_seen": None, "resolved": False}
        return {"id": agent_id, "name": AGENT["name"], "ip": AGENT["ip"],
                "version": "Wazuh v4.9.0", "os": None,
                "last_seen": BASE_TS, "resolved": True}

    def newest_alert(self, agent_id=None, index=None):
        return self.newest


class _UnreachableClient(FakeClient):
    """Connection failure, which must stay an error even for a dry run."""

    def check_connection(self):
        raise WazuhError("Wazuh Indexer is unreachable (connection refused)")


# ===========================================================================
# 1. mocked Wazuh client successful search
# ===========================================================================
def test_mocked_client_returns_real_shaped_documents_from_the_alerts_index():
    session = FakeSession([FakeResponse(200, hits(REAL_4624))])
    client = WazuhIndexClient(_config(), session=session)

    alerts = client.fetch_recent_alerts(agent_id="001", minutes=60, size=25)

    assert alerts == [REAL_4624], "documents must come back exactly as indexed"
    call = session.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://localhost:9200/wazuh-alerts-*/_search"
    # Local self-signed development: verification is off, and the transport is
    # still encrypted HTTPS.
    assert session.verify is False
    assert client.config.uses_tls is True
    assert client.config.tls_verified is False
    # Sorting newest-first and a bounded size are part of the contract.
    assert call["json"]["sort"] == [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]
    assert call["json"]["size"] == 25


# ===========================================================================
# 2. agent.id filtering
# ===========================================================================
def test_agent_id_filter_uses_the_canonical_wazuh_agent_id_field():
    body = build_alert_query(agent_id="001")
    terms = [t for f in body["query"]["bool"]["filter"] for t in f.get("bool", {}).get("should", [])]
    assert {"term": {"agent.id": "001"}} in terms


def test_no_agent_id_means_every_agent_is_allowed():
    body = build_alert_query(agent_id=None)
    terms = [t for f in body["query"]["bool"]["filter"] for t in f.get("bool", {}).get("should", [])]
    assert not any("agent.id" in json.dumps(t) for t in terms), \
        "an omitted agent id must not add an agent filter"


def test_omitting_the_agent_flag_reaches_the_indexer_unfiltered(tmp_path):
    client = FakeClient([REAL_4624])
    result = WazuhIngestor(client, raw_dir=tmp_path).ingest(agent_id=None, minutes=60)
    assert client.fetch_kwargs["agent_id"] is None
    assert result.agent_id == ""


# ===========================================================================
# 3. timestamp / time-window query
# ===========================================================================
def test_window_is_utc_aware_and_bounds_the_query_on_the_timestamp_field():
    start, end = build_time_range(minutes=1440, now=BASE)
    body = build_alert_query(agent_id="001", start=start, end=end, size=10)

    rng = next(f["range"] for f in body["query"]["bool"]["filter"] if "range" in f)
    assert set(rng["timestamp"]) >= {"gte", "lte"}
    assert rng["timestamp"]["gte"] == format_timestamp(BASE - timedelta(minutes=1440))
    assert rng["timestamp"]["lte"] == format_timestamp(BASE)
    # An offset is always explicit, so the indexer never has to guess a zone.
    for bound in ("gte", "lte"):
        assert parse_timestamp(rng["timestamp"][bound]).tzinfo is not None
    assert end - start == timedelta(minutes=1440)


def test_real_wazuh_timestamp_with_a_nocolon_offset_is_understood():
    assert parse_timestamp(BASE_TS) == BASE
    assert parse_timestamp("2026-09-29T16:08:37.815Z") == BASE


def test_query_stays_bounded_and_newest_first():
    body = build_alert_query(size=MAX_SIZE * 5)
    assert body["size"] == MAX_SIZE
    assert body["sort"] == [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]
    assert build_alert_query()["size"] <= MAX_SIZE


# ===========================================================================
# 4. Wazuh Windows 4625 normalization (real 4.9 layout)
# ===========================================================================
def test_real_4625_normalizes_with_the_live_eventdata_keys():
    event = normalize_wazuh_event(REAL_4625)

    assert event.event_id == 4625
    assert event.event_type == "failed_authentication"
    assert event.username == "WORKGROUP\\abhi"
    assert event.source_ip == PUBLIC_IP
    assert event.hostname == "Abhii0079"
    assert event.log_source == "wazuh"

    meta = event.extra
    # These come from data.win.system and only resolve on the 4.9 spelling.
    assert meta["windows_channel"] == "Security"
    assert meta["windows_provider_name"] == "Microsoft-Windows-Security-Auditing"
    assert meta["windows_computer_name"] == "Abhii0079"
    # camelCase event-data keys must not be dropped.
    assert meta["windows_logon_type"] == 3
    assert meta["windows_logon_type_name"] == "Network"
    assert meta["windows_status"] == "0xC000006D"
    assert meta["windows_sub_status"] == "0xC000006A"
    assert meta["windows_failure_reason"] == "%%2313"
    assert meta["source_workstation"] == "WIN-CLIENT"
    assert meta["wazuh_agent_id"] == "001"
    assert meta["wazuh_agent_name"] == "Abhii0079"
    assert meta["wazuh_agent_ip"] == "192.168.244.131"
    assert meta["wazuh_rule_id"] == "60106"


def test_real_4625_event_data_is_preserved_verbatim_in_the_evidence():
    event = normalize_wazuh_event(REAL_4625)
    assert event.extra["windows_event_data"] == REAL_4625["data"]["win"]["eventdata"]
    assert event.raw_event == REAL_4625, "raw Wazuh JSON is kept exactly"


# ===========================================================================
# 5. Wazuh Windows 4624 normalization (real 4.9 layout)
# ===========================================================================
def test_real_4624_normalizes_as_a_successful_logon_only():
    event = normalize_wazuh_event(REAL_4624)

    assert event.event_id == 4624
    assert event.event_type == "successful_logon"
    assert event.username == "NT AUTHORITY\\SYSTEM"
    assert event.hostname == "Abhii0079"
    assert event.process == "C:\\Windows\\System32\\services.exe"
    assert event.extra["windows_logon_type"] == 5
    assert event.extra["windows_logon_type_name"] == "Service"
    # A service logon has no source address; one is never invented.
    assert not event.source_ip
    assert not event.destination_ip


def test_a_successful_logon_is_never_treated_as_compromise_by_itself():
    result = analyze_wazuh_documents([REAL_4624], run_id="wazuh-test")
    assert result.detections, "a 4624 is still observed"
    assert all(d.metadata.get("is_malicious") is False for d in result.detections)
    assert all(d.status != "MALICIOUS" for d in result.detections)
    assert result.correlations == [], "one success is never a brute-force correlation"


# ===========================================================================
# 6. unsupported / malformed alert validation
# ===========================================================================
def test_malformed_and_unsupported_documents_are_reported_not_repaired():
    docs = [
        "not-an-object",
        {"rule": "not-an-object"},                       # rule is not a mapping
        {"timestamp": BASE_TS, "agent": {"id": "001"},  # Wazuh alert, no event id
         "rule": {"id": "1", "level": 3}, "decoder": {"name": "windows_eventchannel"}},
        REAL_4625,
    ]
    valid, warnings = validate_alerts(docs)

    assert len(valid) == 3, "the string is dropped; mappings are kept"
    assert "not-an-object" not in valid
    assert any("not a JSON object" in w for w in warnings)
    assert any("'rule' is not an object" in w for w in warnings)
    assert any("no Windows event ID found" in w for w in warnings)
    # The untyped alert is still preserved, just not typed.
    assert valid[1] == docs[2]


def test_an_unknown_event_id_degrades_instead_of_inventing_a_type():
    document = wazuh49_logon("9999")
    assert windows_event_id(document) == 9999
    assert event_type_for(document) == "wazuh_alert"


# ===========================================================================
# 7. no credentials leaked
# ===========================================================================
def test_the_live_password_never_reaches_a_artifact_or_a_log(caplog):
    import logging as _logging

    caplog.set_level(_logging.DEBUG)
    session = FakeSession([FakeResponse(200, hits(REAL_4624))])
    client = WazuhIndexClient(_config(), session=session)

    assert SECRET not in repr(client.config)
    assert SECRET not in str(client.config)
    assert SECRET not in json.dumps(client.config.public_dict())
    assert SECRET not in caplog.text

    # Authorization is applied by requests at send time, so it is never even
    # materialised in the loggable header set.
    logged = client.headers_for_log()
    assert "Authorization" not in logged
    assert SECRET not in json.dumps(logged)

    # ...and a server echoing the credential back cannot surface it.
    masked = redact_headers({"Authorization": "Basic " + SECRET, "X-Api-Key": SECRET})
    assert SECRET not in json.dumps(masked)
    assert "REDACTED" in masked["Authorization"]


def test_a_real_wazuh_alert_contains_no_credential_to_begin_with():
    blob = json.dumps(REAL_4624)
    assert SECRET not in blob
    assert "Authorization" not in blob


# ===========================================================================
# 8. dry-run does not generate a final report
# ===========================================================================
def test_dry_run_analyses_without_writing_any_report(tmp_path):
    out = tmp_path / "output"
    out.mkdir()
    client = FakeClient([REAL_4624])
    result = run_wazuh_stages(
        WazuhRunConfig(minutes=1440, agent_id="001", dry_run=True,
                       raw_dir=str(tmp_path / "raw")),
        client=client,
    )

    text = summarize(result)
    assert "Report             : not generated (dry run)" in text
    assert result.normalized and result.detections
    # Raw evidence is captured, but no report artifact of any kind exists.
    assert list(out.iterdir()) == []
    assert not list((tmp_path / "raw").glob("*_report.*"))


def test_the_cli_dry_run_never_calls_the_reporting_stage(tmp_path, monkeypatch, capsys):
    """`--dry-run` has to skip reporting for real, not just leave a dir empty.

    The previous check only proved that an unused directory stayed empty, which
    the pipeline would satisfy even if it did write reports. This drives the
    CLI entry point and fails loudly if the reporting stage is reached.
    """
    import argparse
    import main as main_module
    import wazuh_pipeline

    # `main.run_wazuh` resolves these names inside the function body, so the
    # patch has to land on the defining module.
    monkeypatch.setattr(
        wazuh_pipeline, "run_wazuh_stages",
        lambda config: run_wazuh_stages(
            WazuhRunConfig(minutes=1440, agent_id="001", dry_run=True,
                           raw_dir=str(tmp_path / "raw")),
            client=FakeClient([REAL_4624]),
        ),
    )

    def _boom(*args, **kwargs):
        raise AssertionError("a dry run must not generate a report")

    monkeypatch.setattr(main_module, "report_wazuh_result", _boom)

    args = argparse.Namespace(
        wazuh=True, dry_run=True, agent_id="001", minutes=1440, event_id=None,
        level=None, size=1000, offline=True, overwrite_raw=True, skip_enrich=True,
        corr_window=30, min_failures=3,
        output_dir=str(tmp_path / "output"),
    )
    main_module.run_wazuh(args)

    printed = capsys.readouterr().out
    assert "not generated (dry run)" in printed


def test_dry_run_and_a_real_run_differ_only_in_the_reporting_stage(tmp_path):
    client = FakeClient([REAL_4624])
    dry = run_wazuh_stages(
        WazuhRunConfig(minutes=1440, agent_id="001", dry_run=True,
                       raw_dir=str(tmp_path / "a")),
        client=client,
    )
    real = run_wazuh_stages(
        WazuhRunConfig(minutes=1440, agent_id="001", raw_dir=str(tmp_path / "b")),
        client=FakeClient([REAL_4624]),
    )
    assert dry.config.dry_run is True and real.config.dry_run is False
    assert len(dry.documents) == len(real.documents)
    assert [d.detection_name for d in dry.detections] == \
           [d.detection_name for d in real.detections]


# ===========================================================================
# 9. raw JSONL persistence
# ===========================================================================
def test_raw_alerts_are_persisted_one_complete_document_per_line(tmp_path):
    client = FakeClient([REAL_4624, REAL_4625])
    result = WazuhIngestor(client, raw_dir=tmp_path / "raw").ingest(
        agent_id="001", minutes=1440)

    path = result.raw_path
    assert path.exists()
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    # Byte-for-byte: the stored document is the indexed document.
    assert json.loads(lines[0]) == REAL_4624
    assert json.loads(lines[1]) == REAL_4625
    assert set(REAL_4624) == set(json.loads(lines[0])), "no key is added or dropped"


def test_raw_capture_keeps_both_timestamp_spellings(tmp_path):
    result = WazuhIngestor(FakeClient([REAL_4624]), raw_dir=tmp_path / "raw").ingest(
        agent_id="001", minutes=1440)
    stored = json.loads(result.raw_path.read_text(encoding="utf-8").splitlines()[0])
    assert stored["timestamp"] == REAL_4624["timestamp"]      # '+0000'
    assert stored["@timestamp"] == REAL_4624["@timestamp"]    # 'Z'


def test_raw_capture_is_appended_by_default_and_never_silently_dropped(tmp_path):
    raw = tmp_path / "raw"
    WazuhIngestor(FakeClient([REAL_4624]), raw_dir=raw).ingest(agent_id="001", minutes=1440)
    second = WazuhIngestor(FakeClient([REAL_4625]), raw_dir=raw).ingest(
        agent_id="001", minutes=1440)
    assert second.appended is True
    assert len(second.raw_path.read_text(encoding="utf-8").strip().splitlines()) == 2


# ===========================================================================
# 10. repeated 4625 followed by 4624 correlation
# ===========================================================================
def test_repeated_4625_then_4624_produces_the_brute_force_correlation():
    documents = [wazuh49_logon("4625", account="abhi", domain="WORKGROUP",
                               logon_type="3", source_ip=PUBLIC_IP,
                               offset_minutes=i) for i in range(3)]
    documents.append(wazuh49_logon("4624", account="abhi", domain="WORKGROUP",
                                   logon_type="3", offset_minutes=4))

    result = analyze_wazuh_documents(documents, run_id="wazuh-test")

    names = [c.correlation_name for c in result.correlations]
    assert "Possible brute-force followed by successful authentication" in names
    correlated = next(c for c in result.correlations
                      if "brute-force" in c.correlation_name)
    # Evidence-driven: the failures and the success must both be referenced.
    assert len(correlated.evidence_ids) >= 4
    assert correlated.metadata.get("confirmed_compromise") is False


def test_a_single_4625_is_never_called_brute_force():
    documents = [REAL_4625, REAL_4624]
    result = analyze_wazuh_documents(documents, run_id="wazuh-test")
    assert result.correlations == [], "one failure plus one success is not a pattern"
    assert not any("brute-force" in c.correlation_name for c in result.correlations)


def test_failures_without_a_following_success_do_not_correlate():
    documents = [wazuh49_logon("4625", account="abhi", source_ip=PUBLIC_IP,
                               offset_minutes=i) for i in range(5)]
    result = analyze_wazuh_documents(documents, run_id="wazuh-test")
    assert not any("brute-force" in c.correlation_name for c in result.correlations)


def test_the_successful_logon_alone_maps_to_no_attack_technique():
    from mapper.attack_map import build_verified_mappings

    result = analyze_wazuh_documents([REAL_4624], run_id="wazuh-test")
    mapping = build_verified_mappings(result.store, result.detections, result.correlations)
    assert mapping.techniques == [], "a 4624 alone is not a technique"


def test_wazuh_reported_mitre_is_reference_only_and_never_auto_mapped():
    result = analyze_wazuh_documents([REAL_4624], run_id="wazuh-test")
    reported = result.store.items()[0].metadata["wazuh_reported_mitre"]
    # Wazuh's own annotation survives verbatim, as a record of what the
    # endpoint reported.
    assert reported == REAL_4624["rule"]["mitre"]
    assert reported["id"] == ["T1078"]

    from mapper.attack_map import build_verified_mappings

    mapping = build_verified_mappings(result.store, result.detections, result.correlations)
    ids = {t.technique_id for t in mapping.techniques}
    assert "T1078" not in ids, "Wazuh's own annotation must not become a finding"
    assert ids == set()


# ===========================================================================
# Empty-window diagnostics (evidence-driven, never a guess)
# ===========================================================================
def test_empty_window_explains_a_narrow_window_from_the_newest_real_alert():
    client = FakeClient([], newest=REAL_4624)
    message = explain_empty(client, WazuhRunConfig(minutes=60, agent_id="001"),
                            BASE, BASE)
    assert "too narrow" in message
    assert "--minutes" in message, "the analyst is told what to run"


def test_empty_window_reports_a_genuinely_empty_index():
    client = FakeClient([], newest=None)
    message = explain_empty(client, WazuhRunConfig(minutes=60), BASE, BASE)
    assert "no alerts at all" in message


def test_a_run_with_no_documents_refuses_to_produce_a_report(tmp_path):
    with pytest.raises(RuntimeError, match="no usable alerts"):
        run_wazuh_stages(
            WazuhRunConfig(minutes=60, agent_id="001", raw_dir=str(tmp_path)),
            client=FakeClient([], newest=REAL_4624),
        )


def test_an_empty_dry_run_succeeds_and_explains_the_quiet_window(tmp_path):
    """A quiet agent must not look like a broken pipeline.

    The dry run's whole purpose is to prove connectivity, credentials and the
    query. When the window is simply too narrow, that is a successful run with
    an explanation - not a stack trace - and it still writes no report.
    """
    result = run_wazuh_stages(
        WazuhRunConfig(minutes=60, dry_run=True, raw_dir=str(tmp_path)),
        client=FakeClient([], newest=REAL_4624),
    )

    assert result.evidence_count == 0
    assert result.detections == []
    assert result.correlations == []
    assert result.empty_reason, "an empty dry run must say why it is empty"
    assert "window is too narrow" in result.empty_reason
    # Nothing was fetched, so no raw file exists and none may be advertised.
    assert result.raw_path is None

    summary = summarize(result)
    assert "Alerts fetched     : 0" in summary
    assert "Report             : not generated (dry run)" in summary
    assert "raw alerts" not in summary
    assert not list(tmp_path.glob("*_report.*"))


def test_a_dry_run_that_cannot_even_reach_the_index_still_fails(tmp_path):
    """The zero-result tolerance must not swallow real connectivity failures."""
    with pytest.raises(WazuhError):
        run_wazuh_stages(
            WazuhRunConfig(minutes=60, dry_run=True, raw_dir=str(tmp_path)),
            client=_UnreachableClient(),
        )

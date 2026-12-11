"""Wazuh ingestion tests: adapter, raw preservation, evidence IDs, IOC view.

No test here contacts a Wazuh deployment: the client is faked, so the suite runs
without Docker or network access.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from ingestion.wazuh_client import WazuhConfig
from ingestion.wazuh_ingestor import WazuhIngestor, validate_alerts
from normalization.wazuh_adapter import (
    event_type_for,
    normalize_wazuh_event,
    powershell_evidence,
    wazuh_ioc_fields,
    wazuh_timestamp,
)
from wazuh_pipeline import build_ioc_only_view, build_wazuh_evidence, evidence_id_for

BASE = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
AGENT = {"id": "001", "name": "Abhii0079", "ip": "192.168.244.131", "version": "Wazuh v4.9.0"}
#: A genuinely routable address; 203.0.113.0/24 and friends are reserved ranges.
PUBLIC_IP = "185.220.101.45"


def alert(event_id, **event_data):
    return {
        "timestamp": BASE.isoformat().replace("+00:00", "Z"),
        "id": f"WZ-{event_id}-1",
        "agent": dict(AGENT),
        "manager": {"name": "wazuh-manager"},
        "rule": {"id": f"6{event_id}", "level": 3, "description": f"Windows event {event_id}",
                 "groups": ["windows", "security"], "firedtimes": 1,
                 "decoder": "windows_eventchannel"},
        "decoder": {"name": "windows_eventchannel"},
        "data": {"win": {"system": {"provider_name": "Microsoft-Windows-Security-Auditing",
                                    "eventID": str(event_id)}},
                 "win_eventchannel": {"eventID": str(event_id), **event_data}},
    }


def logon_alert(event_id, account="abhi", source=PUBLIC_IP, offset_minutes=0):
    stamp = (BASE + timedelta(minutes=offset_minutes)).isoformat().replace("+00:00", "Z")
    document = alert(event_id, SubjectUserName=account, TargetUserName=account,
                     IpAddress=source, LogonType="3")
    document["timestamp"] = stamp
    return document


class FakeClient:
    """A Wazuh client stub that never opens a socket."""

    def __init__(self, documents):
        self.documents = list(documents)
        self.pinged = 0
        self.config = WazuhConfig.from_env({
            "WAZUH_INDEXER_URL": "https://localhost:9200",
            "WAZUH_INDEXER_USERNAME": "soc-reader",
            "WAZUH_INDEXER_PASSWORD": "test-password",
            "WAZUH_INDEXER_VERIFY_TLS": "false",
        })

    def check_connection(self):
        self.pinged += 1
        return {"connection": "OK", "cluster_name": "wazuh-cluster"}

    def ping(self):
        return self.check_connection()

    def fetch_recent_alerts(self, **kwargs):
        self.fetch_kwargs = kwargs
        return list(self.documents)

    def resolve_agent(self, agent_id="001", **kwargs):
        return {"id": agent_id, "name": AGENT["name"], "ip": AGENT["ip"],
                "version": AGENT["version"]}


# ---------------------------------------------------------------------------
# Adapter: one Wazuh document -> one normalized event
# ---------------------------------------------------------------------------
def test_failed_logon_is_typed_as_a_failed_authentication():
    event = normalize_wazuh_event(logon_alert(4625))
    assert event.event_type == "failed_authentication"
    assert event.event_id == 4625
    assert event.username == "abhi"
    assert event.source_ip == PUBLIC_IP
    assert event.hostname == "Abhii0079"
    assert event.log_source == "wazuh"


def test_successful_logon_is_typed_as_a_successful_logon():
    event = normalize_wazuh_event(logon_alert(4624))
    assert event.event_type == "successful_logon"
    assert event.event_id == 4624


@pytest.mark.parametrize("event_id,expected", [
    (4771, "failed_authentication"),
    (4776, "failed_authentication"),
    (4648, "explicit_credential_logon"),
    (4688, "process_execution"),
    (7045, "service_installed"),
    (4720, "account_management"),
])
def test_known_windows_event_ids_map_to_deterministic_types(event_id, expected):
    assert event_type_for(alert(event_id, TargetUserName="abhi")) == expected


def test_unknown_event_falls_back_to_a_generic_telemetry_type():
    assert event_type_for(alert(4798, TargetUserName="abhi")) == "wazuh_alert"


def test_raw_document_is_preserved_verbatim():
    document = logon_alert(4625)
    assert normalize_wazuh_event(document).raw_event is document


def test_metadata_carries_full_traceability():
    metadata = normalize_wazuh_event(logon_alert(4625)).extra
    assert metadata["source"] == "wazuh"
    assert metadata["wazuh_agent_id"] == "001"
    assert metadata["wazuh_agent_name"] == "Abhii0079"
    assert metadata["wazuh_rule_id"] == "64625"
    assert metadata["windows_event_id"] == 4625
    assert metadata["windows_logon_type"] == 3
    assert metadata["windows_logon_type_name"] == "Network"


def test_missing_fields_are_left_empty_never_invented():
    event = normalize_wazuh_event({"timestamp": BASE.isoformat(), "rule": {"id": "1"}})
    assert event.event_type == "wazuh_alert"
    assert event.username == ""
    assert event.source_ip == ""


def test_at_timestamp_is_accepted_as_the_alert_time():
    document = logon_alert(4625)
    document["@timestamp"] = document.pop("timestamp")
    assert wazuh_timestamp(document) is not None
    assert normalize_wazuh_event(document).timestamp is not None


def test_non_object_document_is_rejected():
    with pytest.raises(TypeError):
        normalize_wazuh_event(["not", "an", "object"])


# ---------------------------------------------------------------------------
# PowerShell: reliable evidence only
# ---------------------------------------------------------------------------
def test_powershell_process_image_is_reliable_evidence():
    document = alert(4688, NewProcessName=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                     CommandLine="powershell.exe -enc SQBFAFgA",
                     ParentProcessName=r"C:\Windows\explorer.exe")
    ps = powershell_evidence(document)
    assert ps is not None and ps["reliable"] is True
    assert ps["encoded"] is True
    event = normalize_wazuh_event(document)
    assert event.event_type == "process_execution"
    assert event.extra["wazuh_powershell_reliable"] is True


def test_ordinary_process_is_not_powershell_evidence():
    document = alert(4688, NewProcessName=r"C:\Windows\System32\notepad.exe",
                     CommandLine="notepad.exe notes.txt")
    assert powershell_evidence(document) is None
    assert normalize_wazuh_event(document).extra["wazuh_powershell_reliable"] is False


def test_a_rule_that_merely_mentions_powershell_is_not_evidence():
    document = alert(4625, TargetUserName="abhi")
    document["rule"]["description"] = "Suspicious PowerShell login detected by Wazuh"
    assert powershell_evidence(document) is None


def test_powershell_event_channel_is_reliable_evidence():
    document = {"timestamp": BASE.isoformat(), "agent": dict(AGENT),
                "rule": {"id": "91001", "level": 5, "decoder": "windows_eventchannel"},
                "decoder": {"name": "windows_eventchannel"},
                "data": {"winlog": {"event_id": "4104", "channel": "Microsoft-Windows-PowerShell/Operational",
                                    "computer_name": "ABHII0079",
                                    "eventdata": {"ScriptBlockText": "Get-Process"}}}}
    ps = powershell_evidence(document)
    assert ps is not None and ps["evidence_kind"] == "event_channel"
    assert normalize_wazuh_event(document).event_type == "powershell_execution"


# ---------------------------------------------------------------------------
# IOC projection: public indicators only
# ---------------------------------------------------------------------------
def test_ioc_view_excludes_internal_infrastructure():
    document = logon_alert(4625, account="abhi", source=PUBLIC_IP)
    iocs = wazuh_ioc_fields(document)
    assert iocs["ipv4"] == [PUBLIC_IP]
    # The monitored host's own address, the hostname and the account are not IOCs.
    assert AGENT["ip"] not in iocs["ipv4"]
    assert "abhi" not in json.dumps(iocs)
    assert "Abhii0079" not in json.dumps(iocs)


def test_private_and_reserved_addresses_are_not_reputation_targets():
    assert wazuh_ioc_fields(logon_alert(4625, source="192.168.244.131"))["ipv4"] == []
    assert wazuh_ioc_fields(logon_alert(4625, source="127.0.0.1"))["ipv4"] == []
    assert wazuh_ioc_fields(logon_alert(4625, source="203.0.113.44"))["ipv4"] == []


def test_powershell_view_carries_no_command_line():
    document = alert(4688, NewProcessName=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                     CommandLine="powershell.exe -enc SQBFAFgA")
    view = build_ioc_only_view([document])
    assert set(view[0]) == {"_wazuh_ioc_view", "ipv4", "domain", "url", "hash"}
    assert "SQBFAFgA" not in json.dumps(view)


# ---------------------------------------------------------------------------
# Evidence construction
# ---------------------------------------------------------------------------
def test_evidence_ids_are_deterministic_and_sequential():
    assert [evidence_id_for(i) for i in (1, 2, 3, 10, 100)] == [
        "WZ-E001", "WZ-E002", "WZ-E003", "WZ-E010", "WZ-E100"]


def test_each_alert_becomes_exactly_one_evidence_item():
    documents = [logon_alert(4625, offset_minutes=i) for i in range(4)]
    normalized, store = build_wazuh_evidence(documents)
    assert len(normalized) == len(store) == len(documents)
    assert [i.evidence_id for i in store.items()] == [
        "WZ-E001", "WZ-E002", "WZ-E003", "WZ-E004"]


def test_evidence_ids_resolve_in_the_store():
    _normalized, store = build_wazuh_evidence([logon_alert(4625)])
    assert store.get("WZ-E001") is not None
    assert store.get("WZ-E999") is None


def test_evidence_keeps_the_original_wazuh_document():
    document = logon_alert(4625)
    _normalized, store = build_wazuh_evidence([document])
    assert store.get("WZ-E001").raw_event is document


# ---------------------------------------------------------------------------
# Raw preservation
# ---------------------------------------------------------------------------
def test_raw_alerts_are_stored_one_json_object_per_line(tmp_path):
    ingestor = WazuhIngestor(FakeClient([]), raw_dir=tmp_path)
    documents = [logon_alert(4625, offset_minutes=i) for i in range(3)]
    path, written, appended, created = ingestor.store_raw(documents)
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert written == 3
    assert created is True and appended is False
    assert lines == documents


def test_raw_alerts_are_appended_by_default_never_overwritten(tmp_path):
    ingestor = WazuhIngestor(FakeClient([]), raw_dir=tmp_path)
    ingestor.store_raw([logon_alert(4625, offset_minutes=0)])
    path, written, appended, created = ingestor.store_raw([logon_alert(4625, offset_minutes=1)])
    assert appended is True and created is False
    assert len(path.read_text(encoding="utf-8").strip().splitlines()) == 2


def test_overwrite_is_opt_in(tmp_path):
    ingestor = WazuhIngestor(FakeClient([]), raw_dir=tmp_path, overwrite=True)
    ingestor.store_raw([logon_alert(4625, offset_minutes=0)])
    path, _written, appended, _created = ingestor.store_raw([logon_alert(4625, offset_minutes=1)])
    assert appended is False
    assert len(path.read_text(encoding="utf-8").strip().splitlines()) == 1


def test_validation_reports_problems_without_rewriting_documents():
    documents = [logon_alert(4625), "not-an-object", {"rule": {"id": "1"}}]
    valid, warnings = validate_alerts(documents)
    assert valid[0] is documents[0]
    assert len(valid) == 2
    assert any("not a JSON object" in w for w in warnings)
    assert any("no timestamp" in w for w in warnings)


def test_ingest_resolves_the_agent_and_preserves_the_window(tmp_path):
    client = FakeClient([logon_alert(4625), logon_alert(4624, offset_minutes=1)])
    ingestor = WazuhIngestor(client, raw_dir=tmp_path)
    result = ingestor.ingest(agent_id="001", minutes=60)
    assert result.fetched == 2
    assert result.agent["name"] == "Abhii0079"
    assert result.window_start and result.window_end
    assert result.raw_path.exists()
    assert client.pinged == 0


# ---------------------------------------------------------------------------
# Pipeline orchestration
# ---------------------------------------------------------------------------
def wazuh_run_documents():
    documents = [logon_alert(4625, offset_minutes=i) for i in range(5)]
    documents.append(logon_alert(4624, offset_minutes=6))
    return documents


def test_wazuh_stages_run_end_to_end_without_a_server(tmp_path):
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages, summarize

    client = FakeClient(wazuh_run_documents())
    result = run_wazuh_stages(
        WazuhRunConfig(minutes=60, agent_id="001", raw_dir=str(tmp_path)),
        client=client,
    )

    assert client.pinged == 1, "connectivity must be proven before fetching"
    assert len(result.documents) == 6
    assert result.evidence_count == 6
    assert [i.evidence_id for i in result.store.items()][:2] == ["WZ-E001", "WZ-E002"]

    rule_ids = [d.rule_id for d in result.detections]
    assert "WZ_FAILED_LOGON" in rule_ids
    assert "WZ_SUCCESSFUL_LOGON" in rule_ids
    assert "WZ_POWERSHELL" not in rule_ids, "normal PowerShell evidence is absent"

    from correlation.wazuh_rules import CORRELATION_NAME
    assert CORRELATION_NAME in [c.correlation_name for c in result.correlations]

    text = summarize(result)
    assert "WAZUH RUN" in text
    assert "Evidence           : 6" in text
    assert "Abhii0079" in text
    assert result.raw_path and len(result.raw_path) > 0


def test_summary_reports_each_run_stage_and_says_no_report_for_a_dry_run(tmp_path):
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages, summarize

    client = FakeClient(wazuh_run_documents())
    result = run_wazuh_stages(
        WazuhRunConfig(minutes=60, agent_id="001", dry_run=True, raw_dir=str(tmp_path)),
        client=client,
    )
    text = summarize(result)

    for expected in (
        "Wazuh connection  : OK",
        "Alerts fetched     : 6",
        "Validated          : 6",
        "Usable             : 6",
        "Evidence           : 6",
        "Detections         :",
        "Correlations       :",
        "Report             : not generated (dry run)",
    ):
        assert expected in text, f"missing summary line: {expected!r}"
    assert "001 / Abhii0079" in text


def test_summary_never_prints_credentials_embedded_in_the_url(tmp_path):
    """A user:password@ URL must be redacted before it reaches the console."""
    from ingestion.wazuh_client import WazuhConfig
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages, summarize

    client = FakeClient(wazuh_run_documents())
    client.config = WazuhConfig.from_env({
        "WAZUH_INDEXER_URL": "https://url-user:url-pass@localhost:9200",
        "WAZUH_INDEXER_USERNAME": "soc-reader",
        "WAZUH_INDEXER_PASSWORD": "url-pass",
        "WAZUH_INDEXER_VERIFY_TLS": "false",
    })
    result = run_wazuh_stages(
        WazuhRunConfig(minutes=60, agent_id="001", raw_dir=str(tmp_path)),
        client=client,
    )
    text = summarize(result)

    assert "url-pass" not in text
    assert "url-user" not in text
    assert "localhost:9200" in text


def test_summary_counts_validated_and_usable_separately(tmp_path):
    """A document that cannot be typed is still preserved, but is not usable."""
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages, summarize

    untyped = logon_alert(4625, offset_minutes=0)
    untyped["data"] = {"winlog": {"no_event_data": {"EventID": "x"}}}
    client = FakeClient([untyped])
    result = run_wazuh_stages(
        WazuhRunConfig(minutes=60, agent_id="001", raw_dir=str(tmp_path)),
        client=client,
    )
    text = summarize(result)

    assert result.fetched == 1
    assert result.usable == 0
    assert len(result.documents) == 1, "an untyped alert is still preserved"
    assert "Usable             : 0" in text
    assert "validation warnings: 1" in text


def test_wazuh_run_refuses_to_continue_on_an_empty_result(tmp_path):
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages

    with pytest.raises(RuntimeError, match="no usable alerts"):
        run_wazuh_stages(
            WazuhRunConfig(minutes=60, agent_id="001", raw_dir=str(tmp_path)),
            client=FakeClient([]),
        )


def test_wazuh_run_requires_credentials_when_no_client_is_given(monkeypatch, tmp_path):
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages
    import ingestion.wazuh_client as wazuh_client

    for name in ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_USERNAME", "WAZUH_INDEXER_PASSWORD",
                 "WAZUH_INDEXER_VERIFY_TLS", "WAZUH_INDEXER_INDEX",
                 "WAZUH_INDEXER_CA_CERT", "WAZUH_INDEXER_TIMEOUT",
                 "WAZUH_INDEXER_ALLOW_INSECURE_TLS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)  # no .env in this directory
    # from_env searches parent directories, so prevent the repository's local
    # .env from leaking real developer credentials into this isolation test.
    monkeypatch.setattr(wazuh_client, "load_dotenv_file", lambda: False)
    with pytest.raises(RuntimeError, match="environment"):
        run_wazuh_stages(WazuhRunConfig(minutes=60), client=None)


def test_run_config_normalizes_minutes_for_window_and_query():
    from ingestion.wazuh_client import build_time_range
    from wazuh_pipeline import WazuhRunConfig

    config = WazuhRunConfig(minutes=0)
    assert config.minutes == 1
    start, end = config.start_end(now=BASE)
    assert build_time_range(minutes=config.minutes, start=start, end=end) == (start, end)
    assert WazuhRunConfig(minutes=20000).minutes == 10080

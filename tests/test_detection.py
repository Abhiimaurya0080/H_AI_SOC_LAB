from conftest import blank_item, make_store

from detection.detection_engine import DetectionEngine
from detection.rules import ALL_RULES, assess_c2
from evidence import EvidenceStore

EXPECTED_SAMPLE_RULES = {
    "BRUTE_FORCE_AUTH",
    "SUCCESS_AFTER_FAILURES",
    "ENCODED_POWERSHELL",
    "CREDENTIAL_DUMP",
    "POSSIBLE_C2",
    "LARGE_OUTBOUND",
    "SUSPICIOUS_EXTERNAL_DEST",
}


def _run(store):
    return DetectionEngine().run(store)


def test_rule_catalog_is_deterministic():
    assert len(ALL_RULES) == 9


def test_sample_detections(sample_store):
    rule_ids = {d.rule_id for d in _run(sample_store)}
    assert rule_ids == EXPECTED_SAMPLE_RULES


def test_brute_force_confidence_high(sample_store):
    d = next(d for d in _run(sample_store) if d.rule_id == "BRUTE_FORCE_AUTH")
    assert d.confidence == "HIGH"
    assert d.severity_candidate == "MEDIUM"
    assert d.status == "DETECTED"


def test_success_after_failures_is_suspected_not_confirmed(sample_store):
    d = next(d for d in _run(sample_store) if d.rule_id == "SUCCESS_AFTER_FAILURES")
    assert d.status == "SUSPECTED"
    assert d.confidence == "HIGH"
    assert "review" in d.explanation.lower()
    assert d.status != "CONFIRMED"


def test_credential_dump_reference_is_not_execution(sample_store):
    d = next(d for d in _run(sample_store) if d.rule_id == "CREDENTIAL_DUMP")
    assert d.metadata.get("execution_confirmed") is False
    assert d.status == "DETECTED"
    assert d.confidence == "MEDIUM"


def test_all_detection_evidence_exists(sample_store):
    valid = {e.evidence_id for e in sample_store.items()}
    for d in _run(sample_store):
        assert set(d.evidence_ids) <= valid


def test_empty_store_no_detections():
    assert _run(EvidenceStore()) == []


def test_benign_telemetry_produces_no_detections():
    store = make_store([
        blank_item(event_type="successful_login", source_ip="10.0.0.5",
                   destination_ip="10.0.0.1", username="alice"),
        blank_item(event_type="web_activity", source_ip="10.0.0.5",
                   destination_ip="172.16.1.9", destination_port=80),
        blank_item(event_type="dns_query", source_ip="10.0.0.5",
                   metadata={"query": "internal.example.com"}),
    ])
    assert _run(store) == []


def test_large_transfer_to_backup_server_is_not_exfiltration():
    store = make_store([
        blank_item(event_type="large_outbound_transfer", source_ip="192.168.1.10",
                   destination_ip="192.168.1.50",
                   metadata={"bytes_sent": int(8 * 1024 ** 3), "protocol": "SMB"}),
    ])
    dets = _run(store)
    large = [d for d in dets if d.rule_id == "LARGE_OUTBOUND"]
    assert large, "large transfer must still be reported"
    assert "NOT CONFIRMED" in large[0].explanation.upper()
    # internal destination must NOT trigger the external-destination rule
    assert "SUSPICIOUS_EXTERNAL_DEST" not in {d.rule_id for d in dets}


def test_periodic_internal_traffic_is_not_high_confidence_c2():
    store = make_store([
        blank_item(event_type="outbound_beacon", source_ip="10.0.0.5",
                   destination_ip="10.0.0.1",
                   metadata={"beacon_interval_seconds": 300}),
    ])
    a = assess_c2(store.items(), ti_by_ioc=None)
    assert a.possible is True
    assert a.confidence != "HIGH"
    assert any("not confirmed" in r.lower() for r in a.reasons)


def test_assess_c2_high_requires_ti_and_process():
    store = make_store([
        blank_item(event_type="outbound_beacon", source_ip="10.0.0.5",
                   destination_ip="45.33.22.11", process="powershell.exe",
                   metadata={"beacon_interval_seconds": 60,
                             "destination_domain": "evil-c2-server.net",
                             "tls_sni": "evil-c2-server.net"}),
    ])
    ti = {"evil-c2-server.net": {"virustotal": {"stats": {"malicious": 12}}}}
    a = assess_c2(store.items(), ti_by_ioc=ti)
    assert a.possible is True
    assert a.confidence == "HIGH"
    assert any("threat intelligence" in r.lower() for r in a.reasons)


def test_benign_encoded_powershell_no_execution_claims():
    store = make_store([
        blank_item(event_type="encoded_powershell", process="powershell.exe",
                   command_line="powershell.exe -enc ZQBjAGgAbwA="),
    ])
    dets = _run(store)
    d = next(d for d in dets if d.rule_id == "ENCODED_POWERSHELL")
    assert d.status == "DETECTED"
    assert "does NOT establish" in d.explanation


def test_spearphishing_requires_user_interaction_and_execution():
    # delivery alone must not fire the rule
    delivered = make_store([
        blank_item(event_type="spearphishing_attachment",
                   metadata={"attachment_name": "invoice.docm"}),
    ])
    assert [d.rule_id for d in _run(delivered)] == []

    # delivery + user opens attachment + process execution fires
    full = make_store([
        blank_item(event_type="spearphishing_attachment",
                   metadata={"attachment_name": "invoice.docm"}),
        blank_item(event_type="malicious_document_execution", process="winword.exe",
                   metadata={"user_interaction": True, "execution_confirmed": True}),
    ])
    dets = _run(full)
    d = next(d for d in dets if d.rule_id == "SPEARPHISHING")
    assert d.status == "SUSPECTED"
    assert d.metadata.get("user_interaction") is True
    assert set(d.evidence_ids) <= {e.evidence_id for e in full.items()}


def test_lsass_memory_access_confirms_credential_dump():
    store = make_store([
        blank_item(event_type="lsass_memory_access", process="powerdump.exe",
                   metadata={"execution_confirmed": True}),
    ])
    d = next(d for d in _run(store) if d.rule_id == "CREDENTIAL_DUMP")
    assert d.metadata.get("execution_confirmed") is True
    assert d.confidence == "HIGH"
    assert d.status == "SUSPECTED"


def test_repeated_granular_failures_from_one_source_cross_the_threshold():
    store = make_store([
        blank_item(evidence_id=f"E{i:03d}", event_type="failed_authentication",
                   source_ip="10.0.0.5", username="alice")
        for i in range(1, 6)
    ])
    matches = [d for d in _run(store) if d.rule_id == "BRUTE_FORCE_AUTH"]
    assert len(matches) == 1
    assert matches[0].metadata["failed_attempts_total"] == 5
    assert len(matches[0].evidence_ids) == 5
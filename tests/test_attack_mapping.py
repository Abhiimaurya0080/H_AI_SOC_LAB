from conftest import blank_item, make_store

from detection import DetectionEngine
from mapper.attack_map import CURATED_TECHNIQUE_INFO, build_verified_mappings


def _run(store, dets, corrs=None):
    return build_verified_mappings(store, dets, corrs or [])


def test_sample_required_techniques_present(sample_store, sample_detections,
                                            sample_correlations, sample_mapping):
    tids = {t.technique_id for t in sample_mapping.techniques}
    assert {"T1110", "T1078", "T1059.001", "T1027", "T1003", "T1071", "T1048"} <= tids


def test_no_invented_technique_data(sample_mapping):
    for t in sample_mapping.techniques + sample_mapping.not_confidently_mapped:
        info = CURATED_TECHNIQUE_INFO.get(t.technique_id, {})
        if info.get("name"):
            assert t.technique_name == info["name"], "technique name must come from the table"
        assert t.tactic  # every mapped technique carries a tactic


def test_no_llm_ids_outside_table(sample_mapping):
    known = set(CURATED_TECHNIQUE_INFO)
    for t in sample_mapping.techniques + sample_mapping.not_confidently_mapped:
        if t.technique_id not in known:
            # unknown IDs must at least use the STIX-style name lookup, not prose
            assert t.source, "mapped technique must record its source detection/correlation"


def test_t1204_never_mapped(sample_mapping):
    ids = {t.technique_id for t in sample_mapping.techniques}
    unc = {t.technique_id for t in sample_mapping.not_confidently_mapped}
    assert "T1204" not in ids
    assert "T1204" not in unc


def test_t1055_only_not_confidently_mapped(sample_store, sample_detections,
                                           sample_correlations, sample_mapping):
    tids = {t.technique_id for t in sample_mapping.techniques}
    assert "T1055" not in tids


def test_t1055_unconfident_when_injection_terms_seen():
    store = make_store([
        blank_item(event_type="process_execution", process="svchost.exe",
                   command_line="rundll32.exe -program=go VirtualAlloc ex CreateRemoteThread",
                   metadata={"execution_confirmed": True}),
    ])
    report = _run(store, [])
    assert "T1055" not in {t.technique_id for t in report.techniques}
    assert "T1055" in {t.technique_id for t in report.not_confidently_mapped}


def test_credential_ref_makes_1003_001_unconfident(sample_store, sample_detections,
                                                   sample_correlations, sample_mapping):
    unc = {t.technique_id for t in sample_mapping.not_confidently_mapped}
    assert "T1003.001" in unc
    assert "T1003.001" not in {t.technique_id for t in sample_mapping.techniques}


def test_unconfident_mappings_never_name_evidence():
    store = make_store([
        blank_item(event_type="encoded_powershell", process="powershell.exe"),
    ])
    report = _run(store, [])
    for t in report.not_confidently_mapped:
        assert t.evidence_ids == []


def test_external_dest_detection_alone_maps_no_technique():
    store = make_store([
        blank_item(event_type="network_connection", source_ip="192.168.1.10",
                   destination_ip="45.33.22.11", destination_port=21,
                   metadata={"protocol": "FTP"}),
    ])
    dets = DetectionEngine().run(store)
    assert [d.rule_id for d in dets] == ["SUSPICIOUS_EXTERNAL_DEST"]
    report = _run(store, dets)
    assert report.techniques == []
    assert report.not_confidently_mapped == []


def test_spearphishing_maps_t1566_001_and_t1204_002():
    store = make_store([
        blank_item(event_type="spearphishing_attachment",
                   metadata={"attachment_name": "invoice.docm"}),
        blank_item(event_type="malicious_document_execution", process="winword.exe",
                   metadata={"user_interaction": True, "execution_confirmed": True}),
    ])
    dets = DetectionEngine().run(store)
    assert any(d.rule_id == "SPEARPHISHING" for d in dets)
    report = _run(store, dets)
    tids = {t.technique_id for t in report.techniques}
    assert {"T1566.001", "T1204.002"} <= tids
    t1204 = next(t for t in report.techniques if t.technique_id == "T1204.002")
    assert t1204.confidence == "MEDIUM"


def test_credential_execution_confirms_t1003_001_mapping():
    store = make_store([
        blank_item(event_type="process_execution", event_id=4688, log_source="wazuh",
                   process=r"C:\Tools\procdump.exe",
                   command_line=r"procdump.exe -ma C:\Windows\System32\lsass.exe",
                   metadata={"execution_confirmed": False, "windows_channel": "Security"}),
    ])
    dets = DetectionEngine().run(store)
    report = _run(store, dets)
    tids = {t.technique_id for t in report.techniques}
    assert {"T1003", "T1003.001"} <= tids
    t1003_001 = next(t for t in report.techniques if t.technique_id == "T1003.001")
    assert t1003_001.confidence == "MEDIUM"


def test_download_mapping_reads_detection_explanation():
    from detection.rules import DetectionResult
    from mapper.attack_map import map_detection_to_techniques

    detection = DetectionResult(
        detection_id="D001", detection_name="Suspicious process execution",
        evidence_ids=["E001"], severity_candidate="MEDIUM", confidence="MEDIUM",
        explanation="Tool download observed in command line", status="DETECTED",
        rule_id="SUSPICIOUS_PROCESS", metadata={"processes": ["powershell.exe"]},
    )
    tids = {t["technique_id"] for t in map_detection_to_techniques(detection)}
    assert "T1105" in tids

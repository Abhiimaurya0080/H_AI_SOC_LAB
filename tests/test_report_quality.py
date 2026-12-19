from types import SimpleNamespace

from ai_report.json_to_markdown import build_markdown
from detection import DetectionEngine, DetectionResult
from enrichment.ioc_enricher import _ti_candidates, build_ioc_report, run_enrichment
from mapper.attack_map import build_verified_mappings
from normalization.wazuh_adapter import wazuh_ioc_fields
from reporting import ReportBundle, build_report
from reporting.report_builder import _recommended_actions
from conftest import blank_item, make_store


def test_confidence_value_is_shared_by_summary_markdown_and_ai_statement():
    bundle = ReportBundle(
        severity={"severity": "LOW", "score": 0, "confidence_applied": "LOW"},
        confidence=[],
        ai_explanation={"summary": "No correlation was produced."},
    )
    report = build_report(bundle)
    markdown = build_markdown(report)
    assert "confidence LOW" in report["executive_summary"]
    assert report["confidence_assessment"][0]["confidence"] == "LOW"
    assert "assessment is LOW" in report["ai_explanation"]["confidence_statement"]
    assert "No confidence assessment produced" not in markdown
    assert "`LOW`" in markdown


def test_existing_overall_confidence_is_normalized_without_duplicates():
    bundle = ReportBundle(
        severity={"severity": "HIGH", "score": 80, "confidence_applied": "HIGH"},
        confidence=[
            {"target": "overall", "confidence": "LOW", "score": 0.2},
            {"target": "overall", "confidence": "MEDIUM", "score": 0.5},
        ],
        ai_explanation={"summary": "The confidence is LOW."},
    )
    report = build_report(bundle)
    markdown = build_markdown(report)
    overall = [row for row in report["confidence_assessment"] if row.get("target") == "overall"]
    assert len(overall) == 1
    assert overall[0]["confidence"] == report["severity"]["confidence_applied"] == "HIGH"
    assert "confidence HIGH" in report["executive_summary"]
    assert "assessment is HIGH" in report["ai_explanation"]["confidence_statement"]
    assert "LOW" not in report["executive_summary"]
    assert "LOW" not in markdown


def test_missing_authoritative_confidence_is_not_invented():
    report = build_report(ReportBundle(confidence=[], severity={}))
    assert report["confidence_assessment"] == []
    assert "not available" in report["ai_explanation"]["confidence_statement"].lower()
    assert "confidence Not available" in report["executive_summary"]


def test_ti_candidates_only_select_public_destinations_and_supported_hashes():
    candidates = _ti_candidates({
        "source_ip": "8.8.4.4", "destination_ip": "1.1.1.1",
        "src": "9.9.9.9", "dst": "10.0.0.7",
        "destination_domain": "api.public.example.com",
        "hostname": "host.public.example.com", "username": "analyst@example.com",
        "command_line": "connect hidden.public.example.com",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "sha1": "a" * 40, "sha256": "b" * 64,
        "invalid_hash": "c" * 33,
    })
    assert candidates["ipv4"] == ["8.8.4.4", "1.1.1.1", "9.9.9.9"]
    assert candidates["domain"] == ["api.public.example.com"]
    assert candidates["hash"] == ["d41d8cd98f00b204e9800998ecf8427e", "a" * 40, "b" * 64]


def test_wazuh_public_ioc_projection_is_supported_but_private_values_stay_local():
    candidates = _ti_candidates({
        "_wazuh_ioc_view": True,
        "ipv4": ["8.8.8.8", "192.168.1.20", "203.0.113.4"],
        "domain": ["public.example.com", "host.internal"],
        "hash": ["d41d8cd98f00b204e9800998ecf8427e", "f" * 33],
    })
    assert candidates["ipv4"] == ["8.8.8.8"]
    assert candidates["domain"] == ["public.example.com"]
    assert candidates["hash"] == ["d41d8cd98f00b204e9800998ecf8427e"]


def test_internal_domains_private_ips_and_invalid_hashes_are_not_candidates():
    candidates = _ti_candidates({
        "destination_domain": "workstation.internal", "dns_query": "server.local",
        "destination_ip": "192.168.1.20", "sha256": "g" * 64, "hash": "f" * 33,
    })
    assert candidates == {"ipv4": [], "domain": [], "hash": []}


def test_ad_domain_and_public_looking_org_domain_are_not_ti_candidates():
    candidates = _ti_candidates({
        "domain": "contoso.com", "TargetDomainName": "corp.contoso.com",
        "machine_domain": "corp.contoso.com",
        "destination_domain": "corp.contoso.com",
        "dns_query": "_ldap._tcp.corp.contoso.com",
    })
    assert candidates["domain"] == []


def test_explicit_public_destination_domain_is_not_suppressed_by_hostname():
    candidates = _ti_candidates({
        "hostname": "ws01.vendor.net",
        "destination_domain": "updates.vendor.net",
        "domain": "contoso.com",
    })
    assert candidates["domain"] == ["updates.vendor.net"]


def test_wazuh_domain_projection_excludes_ad_identity_domain_fields():
    iocs = wazuh_ioc_fields({"data": {"win": {"eventdata": {
        "Domain": "contoso.com", "TargetDomainName": "corp.contoso.com",
        "question": "updates.vendor.net",
        "DestinationHostname": "dc.corp.contoso.com",
    }}}})
    assert iocs["domain"] == ["updates.vendor.net"]


def test_entities_are_not_sent_to_ti_and_missing_telemetry_is_explicit():
    item = blank_item(event_type="process_execution", process=r"C:\Tools\dump.exe",
                      username="analyst1", hostname="ws01.corp",
                      command_line="dump.exe -arg C:\\Temp\\sample.dmp")
    process_item = blank_item(event_type="process_execution", process="dump.exe")
    iocs = build_ioc_report([item, process_item], [])
    indexed = {row.value: row for row in iocs}
    assert indexed["analyst1"].classification == "account_observation"
    assert indexed["ws01.corp"].classification == "asset_observation"
    assert indexed[r"C:\Tools\dump.exe"].classification == "file_observation"
    assert indexed["dump.exe"].classification == "process_observation"
    assert "dump.exe -arg C:\\Temp\\sample.dmp" not in indexed

    missing = blank_item(event_type="process_execution")
    report = build_report(ReportBundle(evidence=[missing.as_dict()]))
    row = report["evidence_summary"][0]
    assert row["source_ip"] == "Not available in telemetry"
    assert row["destination_ip"] == "Not available in telemetry"
    assert row["command_line"] == "Not available in telemetry"


def test_enrichment_only_sends_public_structured_network_values():
    seen = []

    class Provider:
        def check(self, value, *args):
            seen.append(value)
            return {}

    event = {
        "destination_ip": "8.8.8.8", "source_ip": "8.8.4.4",
        "hostname": "ws01.corp", "username": "analyst1",
        "process": r"C:\Tools\dump.exe", "command_line": "connect secret.internal",
    }
    private_event = {"source_ip": "192.168.1.5", "destination_ip": "10.0.0.7"}
    enriched = run_enrichment([event, private_event], {"virustotal": Provider()},
                              SimpleNamespace(delay=0), None)
    assert set(seen) == {"8.8.4.4", "8.8.8.8"}
    assert "secret.internal" not in str(enriched[0].get("enrichment"))


def test_credential_tool_reference_is_qualified_and_traceable():
    store = make_store([blank_item(event_type="credential_dump_reference",
                                  command_line="dump tool referenced")])
    detections = DetectionEngine().run(store)
    mappings = build_verified_mappings(store, detections, [])
    tool_mapping = next(t for t in mappings.not_confidently_mapped if t.technique_id == "T1003.001")
    assert "not confirmed" in tool_mapping.mapping_reason.lower()
    assert tool_mapping.evidence_ids == [store.items()[0].evidence_id]


def test_confirmed_credential_execution_is_not_marked_unconfident():
    store = make_store([blank_item(
        event_type="process_execution", event_id=4688, log_source="wazuh",
        process=r"C:\Tools\procdump.exe",
        command_line=r"procdump.exe -ma C:\Windows\System32\lsass.exe",
            metadata={"execution_confirmed": False, "windows_channel": "Security"},
    )])
    detections = DetectionEngine().run(store)
    mappings = build_verified_mappings(store, detections, [])
    assert any(t.technique_id == "T1003.001" and t.confidence == "MEDIUM"
               for t in mappings.techniques)
    assert not any(t.technique_id == "T1003.001"
                   for t in mappings.not_confidently_mapped)


def test_mapper_does_not_trust_detection_execution_metadata_without_evidence():
    item = blank_item(event_type="credential_dump_reference", command_line="procdump mentioned")
    store = make_store([item])
    forged = DetectionResult(
        detection_id="D-CRED", detection_name="Credential dump", evidence_ids=[item.evidence_id],
        severity_candidate="HIGH", confidence="HIGH", explanation="untrusted flag",
        status="SUSPECTED", rule_id="CREDENTIAL_DUMP",
        metadata={"execution_confirmed": True},
    )
    mappings = build_verified_mappings(store, [forged], [])
    assert not any(t.technique_id == "T1003.001" for t in mappings.techniques)
    lead = next(t for t in mappings.not_confidently_mapped if t.technique_id == "T1003.001")
    assert lead.confidence == "LOW"
    assert lead.evidence_ids == [item.evidence_id]


def test_recommendations_follow_entity_type_and_avoid_automatic_containment():
    cases = [
        ({"ioc_type": "File", "value": r"C:\Tools\dump.exe", "internal_evidence": ["E001"]},
         "signature", ("authentication", "asset ownership", "network")),
        ({"ioc_type": "User", "value": "analyst1", "internal_evidence": ["E001"]},
         "authentication", ("signature", "asset ownership", "network")),
        ({"ioc_type": "Host", "value": "ws01", "internal_evidence": ["E001"]},
         "asset ownership", ("signature", "authentication", "network")),
    ]
    for ioc, expected, unrelated in cases:
        actions = _recommended_actions(ReportBundle(iocs=[ioc], detections=[{"status": "CONFIRMED"}]))
        all_actions = " ".join(item for group in actions.values() for item in group).lower()
        assert expected in all_actions
        assert all(term not in all_actions for term in unrelated)
        assert not any(term in all_actions for term in
                       ("block", "disable", "isolate", "quarantine", "incident confirmed"))

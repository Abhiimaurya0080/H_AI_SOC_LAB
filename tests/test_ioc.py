from conftest import blank_item, make_store

from enrichment import IOCAnalyzer, build_ioc_report, classify_ioc, type_recommendation

MALICIOUS_TI = {"virustotal": {"stats": {"malicious": 5}}}
CLEAN_TI = {"virustotal": {"stats": {"malicious": 0}}}


def test_classify_ioc_order():
    assert classify_ioc("powershell.exe") == "File"
    assert classify_ioc("185.220.101.45") == "IP"
    assert classify_ioc("evil-c2-server.net") == "Domain"
    assert classify_ioc("user@evil.com") == "Email"
    assert classify_ioc("administrator", "username") == "User"
    assert classify_ioc("d41d8cd98f00b204e9800998ecf8427e") == "Hash"


def test_type_recommendation_matches_type():
    assert "firewall" in type_recommendation("IP")
    assert "DNS" in type_recommendation("Domain")
    assert "EDR" in type_recommendation("Hash")
    assert "quarantine" in type_recommendation("File")
    assert "disable" in type_recommendation("User")


def test_private_ip_is_not_an_external_block_target():
    store = make_store([
        blank_item(event_type="logon", source_ip="192.168.1.10", username="sa"),
    ])
    ioc = [i for i in build_ioc_report(store.items(), []) if i.value == "192.168.1.10"][0]
    assert "Internal address" in ioc.recommendation


def test_malicious_ti_with_internal_evidence_observed():
    store = make_store([
        blank_item(event_type="connection", source_ip="192.168.1.10",
                   destination_ip="185.220.101.45"),
    ])
    one = IOCAnalyzer(store.items()).analyze([("185.220.101.45", "IP", MALICIOUS_TI)])[0]
    assert one.status == "ti_flagged_internal_observed"
    assert one.ti_malicious is True
    assert one.internal_evidence
    assert "not automatically" in one.note.lower()


def test_malicious_ti_without_internal_evidence_never_compromises():
    store = make_store([blank_item(event_type="logon", username="bob")])
    one = IOCAnalyzer(store.items()).analyze([("185.220.101.45", "IP", MALICIOUS_TI)])[0]
    assert one.status == "ti_flagged_no_internal"
    assert one.internal_evidence == []
    assert "Do NOT mark the incident compromised" in one.note
    assert "corroborate internal visibility" in one.recommendation.lower()


def test_clean_ti_with_internal_is_observed_clean():
    store = make_store([
        blank_item(event_type="connection", source_ip="192.168.1.10",
                   destination_ip="45.33.22.11"),
    ])
    one = IOCAnalyzer(store.items()).analyze([("45.33.22.11", "IP", CLEAN_TI)])[0]
    assert one.status == "observed_clean"
    assert one.ti_malicious is False


def test_no_ti_no_internal_is_no_relevance():
    one = IOCAnalyzer([]).analyze([("8.8.8.8", "IP", {})])[0]
    assert one.status == "no_relevance"


def test_reputation_alone_is_never_positive_verdict():
    """A malicious TI lookup can never imply internal observation."""
    one = IOCAnalyzer([]).analyze([("185.220.101.45", "IP", MALICIOUS_TI)])[0]
    assert one.status != "ti_flagged_internal_observed"
    assert one.status == "ti_flagged_no_internal"


def test_sample_iocs_all_internal_observed_no_ti(sample_store, sample_input):
    iocs = build_ioc_report(sample_store.items(), list(sample_input))
    ids = [i.ioc_id for i in iocs]
    assert len(set(ids)) == len(ids)
    valid = {e.evidence_id for e in sample_store.items()}
    for i in iocs:
        assert i.ti_available is False
        assert i.ti_malicious is False
        assert i.status == "internal_observed_no_ti"
        assert i.internal_evidence, "every candidate IOC must tie to internal evidence"
        assert set(i.internal_evidence) <= valid


def test_sample_ioc_types(sample_store, sample_input):
    iocs = build_ioc_report(sample_store.items(), list(sample_input))
    by_value = {i.value: i.ioc_type for i in iocs}
    assert by_value["185.220.101.45"] == "IP"
    assert by_value["192.168.1.10"] == "IP"
    assert by_value["45.33.22.11"] == "IP"
    assert by_value["administrator"] == "User"
    assert by_value["evil-c2-server.net"] == "Domain"
    assert by_value["powershell.exe"] == "File"


def test_threat_intel_from_multiple_events_is_merged():
    ioc = build_ioc_report(
        [blank_item(evidence_id="E001", destination_ip="8.8.8.8")],
        [
            {"enrichment": {"abuseipdb": {"8.8.8.8": {"abuseConfidenceScore": 100}}}},
            {"enrichment": {"virustotal": {"8.8.8.8": {"stats": {"malicious": 0}}}}},
        ],
    )[0]
    assert set(ioc.threat_intel) == {"abuseipdb", "virustotal"}
    assert ioc.ti_malicious is True


def test_malformed_ti_response_does_not_abort_enrichment(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from enrichment.ioc_enricher import AbuseIPDB, Cache, run_enrichment

    class FakeResponse:
        status_code = 200

        def json(self):
            raise ValueError("not json")

    monkeypatch.setattr("enrichment.ioc_enricher.requests.get", lambda *a, **kw: FakeResponse())
    cache = Cache(str(tmp_path / "cache"))
    providers = {"abuseipdb": AbuseIPDB("test-key", cache)}
    events = run_enrichment([{"destination_ip": "8.8.8.8"}], providers,
                            SimpleNamespace(delay=0.0), cache)
    assert "error" in events[0]["enrichment"]["abuseipdb"]["8.8.8.8"]

from normalization import normalize_bundle, normalize_event

EXPECTED_TYPES = {
    "failed_authentication_burst",
    "successful_login",
    "encoded_powershell",
    "credential_dump_reference",
    "outbound_beacon",
    "large_outbound_transfer",
}


def test_fragments_produced(sample_input):
    norm = normalize_bundle(sample_input)
    types = {n.event_type for n in norm}
    assert len(norm) == 6
    assert EXPECTED_TYPES <= types


def test_decomposed_events_have_event_specific_timeline_descriptions(sample_input):
    norm = normalize_bundle(sample_input)
    descriptions = [event.extra["narrative_fragment"] for event in norm]
    assert len(descriptions) == len(set(descriptions))
    assert all("Attacker" not in description for description in descriptions)


def test_large_outbound_destination_resolved(sample_input):
    norm = normalize_bundle(sample_input)
    xfer = [n for n in norm if n.event_type == "large_outbound_transfer"]
    assert len(xfer) == 1
    # destination must resolve to the external IP, never a literal string
    assert xfer[0].destination_ip == "45.33.22.11"
    assert xfer[0].extra["protocol"] == "FTP"
    assert xfer[0].extra["bytes_sent"] == int(2.3 * 1024 ** 3)


def test_beacon_domain_and_interval(sample_input):
    norm = normalize_bundle(sample_input)
    beacons = [n for n in norm if n.event_type == "outbound_beacon"]
    assert len(beacons) == 1
    assert beacons[0].extra.get("destination_domain") == "evil-c2-server.net"
    assert beacons[0].extra.get("beacon_interval_seconds") == 60


def test_burst_attempt_count_carried(sample_input):
    norm = normalize_bundle(sample_input)
    burst = [n for n in norm if n.event_type == "failed_authentication_burst"]
    assert burst[0].extra.get("failed_attempts") == 47


def test_raw_event_preserved(sample_input):
    norm = normalize_bundle(sample_input)
    for n in norm:
        assert n.raw_event is not None
        assert isinstance(n.raw_event, dict)
        assert "summary" in n.raw_event


def test_alias_field_mapping():
    raw = {"src_ip": "1.2.3.4", "dest": "5.6.7.8", "user": "alice", "eventcode": "4625",
           "sourcetype": "win_security", "host": "ws01"}
    events = normalize_event(raw)
    assert len(events) == 1
    e = events[0]
    assert e.source_ip == "1.2.3.4"
    assert e.destination_ip == "5.6.7.8"
    assert e.username == "alice"
    assert e.event_id == 4625
    assert e.log_source == "win_security"
    assert e.hostname == "ws01"


def test_missing_fields_not_invented():
    e = normalize_event({"event_type": "login_failure"})[0]
    assert e.timestamp is None
    assert e.source_ip == ""
    assert e.destination_ip == ""

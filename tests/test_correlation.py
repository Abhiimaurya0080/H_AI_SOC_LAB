from conftest import blank_item, make_store

from correlation.correlation_engine import CorrelationEngine
from detection import DetectionEngine
from evidence import EvidenceStore

EXPECTED_NAMES = {
    "Possible brute-force followed by account compromise",
    "Possible post-compromise activity",
    "Possible C2 beaconing",
    "Possible data exfiltration activity",
}


def _run(store, dets):
    return CorrelationEngine().run(store, dets)


def test_sample_correlations(sample_store, sample_detections):
    names = {c.correlation_name for c in _run(sample_store, sample_detections)}
    assert names == EXPECTED_NAMES


def test_compromise_correlation_needs_analyst(sample_store, sample_detections):
    c = next(c for c in _run(sample_store, sample_detections)
             if "account compromise" in c.correlation_name)
    assert c.confidence == "HIGH"
    assert "review" in c.conclusion.lower()
    assert "not confirmed" in c.conclusion.lower() or "possible" in c.conclusion.lower()


def test_exfiltration_never_confirmed(sample_store, sample_detections):
    c = next(c for c in _run(sample_store, sample_detections)
             if "exfiltration" in c.correlation_name)
    assert "not confirmed" in c.conclusion.lower()


def test_c2_conclusion_is_candidate(sample_store, sample_detections):
    c = next(c for c in _run(sample_store, sample_detections)
             if c.correlation_name == "Possible C2 beaconing")
    assert "candidate" in c.conclusion.lower()
    assert c.confidence != "HIGH"  # no TI, no process attribution available


def test_correlation_references_are_valid(sample_store, sample_detections):
    valid_evidence = {e.evidence_id for e in sample_store.items()}
    valid_detections = {d.detection_id for d in sample_detections}
    for c in _run(sample_store, sample_detections):
        assert set(c.evidence_ids), "correlation must cite evidence"
        assert set(c.evidence_ids) <= valid_evidence
        assert set(c.related_detections) <= valid_detections
        assert len(c.evidence_ids) == len(set(c.evidence_ids))
        assert len(c.related_detections) == len(set(c.related_detections))


def test_c2_reasoning_quotes_suspicious_process_explanation():
    from correlation.rules import correlate_c2
    from detection.rules import DetectionResult

    common = dict(evidence_ids=["E001"], severity_candidate="MEDIUM", confidence="MEDIUM",
                  status="DETECTED", metadata={})
    c2 = DetectionResult(detection_id="D001", detection_name="Possible C2 beaconing",
                         explanation="periodic outbound traffic", rule_id="POSSIBLE_C2", **common)
    proc = DetectionResult(detection_id="D002", detection_name="Suspicious process execution",
                           explanation="known-scripting binary with suspicious arguments",
                           rule_id="SUSPICIOUS_PROCESS", **common)
    result = correlate_c2([], [c2, proc])
    assert result is not None
    assert proc.explanation in result.reasoning


def test_no_correlation_for_isolated_event():
    store = make_store([blank_item(event_type="successful_login", username="bob")])
    assert _run(store, []) == []


def test_isolated_successful_login_after_single_failure_needs_threshold():
    store = make_store([
        blank_item(event_type="failed_authentication", source_ip="203.0.113.9",
                   username="bob", event_id=4625),
        blank_item(event_type="successful_login", source_ip="203.0.113.9",
                   username="bob"),
    ])
    dets = DetectionEngine().run(store)
    corrs = _run(store, dets)
    # a single failed attempt is below the brute-force threshold -> no compromise correlation
    assert not any("account compromise" in c.correlation_name for c in corrs)
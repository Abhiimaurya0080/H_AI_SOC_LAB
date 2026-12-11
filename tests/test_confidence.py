from types import SimpleNamespace

from enrichment import IOCAnalysis
from risk import assess_confidence, assess_correlation_confidence


def test_empty_assessment_is_low():
    a = assess_confidence()
    assert a.level == "LOW"
    assert a.score >= 1.0


def test_stronger_evidence_raises_confidence():
    low = assess_confidence(detection_confidences=["MEDIUM"])
    high = assess_confidence(detection_confidences=["HIGH"], correlation_supported=True,
                             correlation_confidences=["HIGH"], ti_support="positive_internal",
                             evidence_count=4)
    assert high.level == "HIGH"
    assert high.score > low.score


def test_unknowns_lower_confidence():
    base = assess_confidence(detection_confidences=["MEDIUM"], correlation_supported=True,
                             correlation_confidences=["MEDIUM"], evidence_count=2)
    penalized = assess_confidence(detection_confidences=["MEDIUM"], correlation_supported=True,
                                  correlation_confidences=["MEDIUM"], evidence_count=2,
                                  unknowns=["timestamps unavailable", "process unknown"])
    assert penalized.score < base.score
    assert "capped confidence" in " ".join(penalized.reasons)


def test_positive_internal_ti_beats_none():
    a = assess_confidence(detection_confidences=["MEDIUM"], ti_support="none")
    b = assess_confidence(detection_confidences=["MEDIUM"], ti_support="positive_internal")
    assert b.score > a.score


def test_ti_must_intersect_correlation_evidence(sample_store, sample_detections, sample_correlations):
    c = sample_correlations[0]
    alien = IOCAnalysis(ioc_id="IOC-999", ioc_type="IP", value="185.220.101.45",
                        ti_malicious=True, internal_evidence=["E999"])
    a = assess_correlation_confidence(c, sample_store, [alien], sample_detections)
    assert a.ti_support == "none"


def test_ti_overlap_raises_support(sample_store, sample_detections, sample_correlations):
    c = sample_correlations[0]
    in_eid = c.evidence_ids[0]
    overlapping = IOCAnalysis(ioc_id="IOC-001", ioc_type="IP", value="185.220.101.45",
                              ti_malicious=True, internal_evidence=[in_eid])
    a = assess_correlation_confidence(c, sample_store, [overlapping], sample_detections)
    assert a.ti_support == "positive_internal"
    assert a.level == "HIGH"


def test_sample_confidences(sample_store, sample_detections, sample_correlations, sample_iocs):
    for c in sample_correlations:
        a = assess_correlation_confidence(c, sample_store, sample_iocs, sample_detections)
        if "account compromise" in c.correlation_name:
            assert a.level == "HIGH"
        elif "data exfiltration" in c.correlation_name:
            assert a.level == "MEDIUM"
        assert a.score >= 1.0
        assert a.to_dict()["confidence"] in {"LOW", "MEDIUM", "HIGH"}


def _correlation(eids):
    return SimpleNamespace(evidence_ids=eids, metadata={}, confidence="HIGH",
                           related_detections=[])


def _store_for(eids):
    items = [SimpleNamespace(timestamp="2026-01-01T00:00:00") for _ in eids]
    return SimpleNamespace(get_many=lambda requested: items[:len(requested)])


def test_partially_missing_timestamps_reduce_confidence():
    def low_confidence(eids):
        return SimpleNamespace(evidence_ids=eids, metadata={},
                               confidence="LOW", related_detections=[])

    full = assess_correlation_confidence(
        low_confidence(["E001", "E002"]), _store_for(["E001", "E002"]), [])
    partial = assess_correlation_confidence(
        low_confidence(["E001", "E002"]),
        SimpleNamespace(get_many=lambda eids: [
            SimpleNamespace(timestamp="2026-01-01T00:00:00"),
            SimpleNamespace(timestamp=None),
        ]), [])
    assert any("timestamp" in u for u in partial.unknowns)
    assert partial.uncertainty == 1
    assert partial.score < full.score


def test_duplicate_evidence_ids_do_not_inflate_confidence():
    unique = assess_correlation_confidence(
        _correlation(["E001", "E002"]), _store_for(["E001", "E002"]), [])
    duplicated = assess_correlation_confidence(
        _correlation(["E001", "E002", "E001", "E002"]),
        _store_for(["E001", "E002", "E001", "E002"]), [])
    assert duplicated.score == unique.score
    assert duplicated.evidence_strength == unique.evidence_strength
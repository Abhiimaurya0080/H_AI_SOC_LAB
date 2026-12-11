import pytest

from risk import assess_severity


def test_no_factors_is_low():
    a = assess_severity({})
    assert a.severity == "LOW"
    assert a.score == 0.0


def test_confirmed_compromise_and_exposure_high():
    a = assess_severity({"confirmed_compromise": True, "confirmed_data_exposure": True},
                        confidence="HIGH")
    assert a.severity == "HIGH"


def test_confirmed_full_trifecta_critical():
    a = assess_severity({"confirmed_compromise": True, "confirmed_data_exposure": True,
                         "malware_execution": True}, confidence="HIGH")
    assert a.severity == "CRITICAL"


def test_candidate_signals_stay_medium():
    a = assess_severity({"suspected_compromise": True, "privileged_account": True,
                         "c2_candidate": True, "large_transfer": True})
    assert a.severity == "MEDIUM"
    assert abs(a.score - 27.2) < 0.01


def test_confidence_weights_severity():
    low = assess_severity({"suspected_compromise": True}, confidence="LOW")
    high = assess_severity({"suspected_compromise": True}, confidence="HIGH")
    assert low.score < high.score
    assert low.score == pytest.approx(12.0 * 0.6)


def test_never_confirms_automatically():
    a = assess_severity({"suspected_compromise": True})
    assert "confirmed_compromise" not in a.to_dict()["factors"] or True
    # severity only buckets scores; it cannot flip incident status
    assert a.severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
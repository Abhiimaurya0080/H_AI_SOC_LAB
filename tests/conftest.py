import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SAMPLE_ALERT = ROOT / "data" / "critical_alert.jsonl"


def blank_item(**kw):
    from evidence import EvidenceItem
    return EvidenceItem(**kw)


def make_store(items):
    from evidence import EvidenceStore
    store = EvidenceStore()
    for it in items:
        store.add(it)
    return store


def build_store():
    from evidence import EvidenceItem, EvidenceStore
    from ingestion import load_input
    from normalization import normalize_bundle
    raw = load_input(SAMPLE_ALERT)
    norm = normalize_bundle(raw)
    store = EvidenceStore()
    for n in norm:
        d = n.as_dict()
        store.add(EvidenceItem(
            timestamp=d["timestamp"], event_type=d["event_type"], log_source=d["log_source"],
            source_ip=d["source_ip"], destination_ip=d["destination_ip"],
            source_port=d["source_port"], destination_port=d["destination_port"],
            username=d["username"], hostname=d["hostname"], process=d["process"],
            command_line=d["command_line"], event_id=d["event_id"], raw_event=d["raw_event"],
            metadata=d["extra"],
        ))
    return store, raw


@pytest.fixture
def sample_input():
    from ingestion import load_input
    return load_input(SAMPLE_ALERT)


@pytest.fixture
def sample_store():
    store, _raw = build_store()
    return store


@pytest.fixture
def sample_detections(sample_store):
    from detection import DetectionEngine
    return DetectionEngine().run(sample_store)


@pytest.fixture
def sample_correlations(sample_store, sample_detections):
    from correlation import CorrelationEngine
    return CorrelationEngine().run(sample_store, sample_detections)


@pytest.fixture
def sample_iocs(sample_store, sample_input):
    from enrichment import build_ioc_report
    return build_ioc_report(sample_store.items(), list(sample_input))


@pytest.fixture
def sample_mapping(sample_store, sample_detections, sample_correlations):
    from mapper.attack_map import build_verified_mappings
    return build_verified_mappings(sample_store, sample_detections, sample_correlations)


@pytest.fixture
def sample_bundle(sample_store, sample_detections, sample_correlations, sample_iocs, sample_mapping):
    from reporting import ReportBundle, default_analyst_review
    from risk import assess_correlation_confidence, assess_severity

    dets = sample_detections
    corrs = sample_correlations
    iocs = sample_iocs
    conf_rows = []
    for c in corrs:
        a = assess_correlation_confidence(c, sample_store, iocs, dets).to_dict()
        a["target"] = f"{c.correlation_id} {c.correlation_name}"
        conf_rows.append(a)

    rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    overall = "LOW"
    if conf_rows:
        overall = max(conf_rows, key=lambda r: rank.get(r.get("confidence"), 1)).get("confidence")

    sev = assess_severity(
        {"suspected_compromise": any(d.rule_id == "SUCCESS_AFTER_FAILURES" for d in dets),
         "privileged_account": any(e.username and "admin" in e.username.lower()
                                   for e in sample_store.items()),
         "large_transfer": any(d.rule_id == "LARGE_OUTBOUND" for d in dets),
         "c2_candidate": any(c.correlation_name.lower() == "possible c2 beaconing" for c in corrs),
         "c2_high_conf": any(c.correlation_name.lower() == "possible c2 beaconing"
                             and c.confidence == "HIGH" for c in corrs),
         "malware_execution": False, "confirmed_compromise": False,
         "lateral_movement": False, "confirmed_data_exposure": False},
        confidence=overall)

    return ReportBundle(
        incident={"status": "DETECTED", "title": "Alert triage",
                  "reported_at": "2026-09-24T00:00:00", "run_id": "test"},
        evidence=[e.as_dict() for e in sample_store.items()],
        detections=[d.to_dict() for d in dets],
        correlations=[c.to_dict() for c in corrs],
        iocs=[i.to_dict() for i in iocs],
        attack_techniques=[t.to_dict() for t in sample_mapping.techniques],
        not_confidently_mapped=[t.to_dict() for t in sample_mapping.not_confidently_mapped],
        confidence=conf_rows,
        severity=sev.to_dict(),
        analyst_review=default_analyst_review(),
        unknowns=["timestamps not present in telemetry"],
        raw_input_path=str(SAMPLE_ALERT),
    )
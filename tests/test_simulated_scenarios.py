"""Regression tests for the five synthetic SOC scenarios.

The dataset is fabricated Wazuh 4.9-shaped telemetry. These tests pin two things
at once: each scenario reaches the intended deterministic finding, and every
report clearly separates simulated data from genuine Wazuh telemetry.
"""

import json
from pathlib import Path

import pytest

from ai_report.generate_report import generate_ai_explanation
from ai_report.json_to_markdown import build_markdown
from ingestion import load_input
from normalization.wazuh_adapter import is_wazuh_alert, normalize_wazuh_event
from reporting import ReportBundle, ai_input, build_report
from simulation import (
    REAL_WAZUH_PROVENANCE,
    SIMULATED_PROVENANCE,
    apply_simulation_to_incident,
    is_simulated_event,
    summarize_simulation,
)
from wazuh_pipeline import analyze_wazuh_documents

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "data" / "simulated_attack_scenarios.jsonl"
REAL_EXPORT = ROOT / "data" / "raw" / "wazuh" / "wazuh_alerts_2026-11-28.jsonl"


@pytest.fixture(scope="module")
def simulated_documents():
    docs = load_input(DATASET)
    assert docs, "the simulated dataset must not be empty"
    return docs


def scenario_documents(documents, scenario_id):
    return [d for d in documents
            if (d.get("simulation") or {}).get("scenario_id") == scenario_id]


def rules_for(documents):
    result = analyze_wazuh_documents(documents, run_id="test")
    return result, {d.rule_id for d in result.detections}


def sample_bundle(result, simulation):
    return ReportBundle(
        incident={"status": "DETECTED", "title": "Simulated scenario triage",
                  "source": "wazuh-replay"},
        evidence=[e.as_dict() for e in result.store.items()],
        detections=[d.to_dict() for d in result.detections],
        correlations=[c.to_dict() for c in result.correlations],
        severity={"severity": "HIGH", "score": 40, "confidence_applied": "MEDIUM"},
        simulation=simulation,
    )


# ---------------------------------------------------------------------------
# Dataset markers and routing
# ---------------------------------------------------------------------------
def test_every_event_is_explicitly_marked_simulated(simulated_documents):
    assert len(simulated_documents) == 10
    assert all(doc.get("_simulated") is True for doc in simulated_documents)
    assert all(is_simulated_event(doc) for doc in simulated_documents)
    summary = summarize_simulation(simulated_documents)
    assert summary["all_simulated"] is True
    assert summary["data_provenance"] == SIMULATED_PROVENANCE
    assert summary["simulated_event_count"] == summary["event_count"] == 10
    assert {s["scenario_id"] for s in summary["scenarios"]} == {"S1", "S2", "S3", "S4", "S5"}


def test_dataset_routes_to_the_wazuh_replay_path(simulated_documents):
    assert all(is_wazuh_alert(doc) for doc in simulated_documents)
    import main

    assert main.looks_like_wazuh_export(simulated_documents) is True


# ---------------------------------------------------------------------------
# Each scenario reaches its intended finding
# ---------------------------------------------------------------------------
def test_s1_brute_force_correlates(simulated_documents):
    docs = scenario_documents(simulated_documents, "S1")
    result, rules = rules_for(docs)
    assert "BRUTE_FORCE_AUTH" in rules
    assert "WZ_FAILED_LOGON" in rules
    assert "WZ_SUCCESSFUL_LOGON" in rules
    correlation = next(c for c in result.correlations
                       if "brute-force" in c.correlation_name)
    assert correlation.metadata["status"] == "POSSIBLE"
    assert correlation.metadata["confirmed_compromise"] is False
    assert correlation.metadata["requires_human_review"] is True


def test_s2_suspicious_powershell_download_cradle(simulated_documents):
    docs = scenario_documents(simulated_documents, "S2")
    result, rules = rules_for(docs)
    assert "WZ_POWERSHELL" in rules
    assert "SUSPICIOUS_PROCESS" in rules
    assert "ENCODED_POWERSHELL" not in rules, "this command line is not encoded"
    powershell = next(d for d in result.detections if d.rule_id == "WZ_POWERSHELL")
    assert powershell.metadata["encoded"] is False


def test_s3_encoded_powershell(simulated_documents):
    docs = scenario_documents(simulated_documents, "S3")
    result, rules = rules_for(docs)
    assert "ENCODED_POWERSHELL" in rules
    assert "WZ_POWERSHELL" in rules
    powershell = next(d for d in result.detections if d.rule_id == "WZ_POWERSHELL")
    assert powershell.metadata["encoded"] is True


def test_s4_process_creation_is_execution_evidence_but_not_incident_confirmation(simulated_documents):
    docs = scenario_documents(simulated_documents, "S4")
    result, rules = rules_for(docs)
    assert "CREDENTIAL_DUMP" in rules
    assert "SUSPICIOUS_PROCESS" in rules
    dump = next(d for d in result.detections if d.rule_id == "CREDENTIAL_DUMP")
    assert dump.metadata["execution_confirmed"] is True
    assert dump.confidence == "HIGH"
    assert dump.severity_candidate == "MEDIUM"
    assert dump.status == "SUSPECTED"
    assert "successful memory access" in dump.explanation.lower()
    assert dump.metadata["reference_only"] is False
    assert "process execution" in dump.detection_name.lower()


def test_s5_privileged_group_change(simulated_documents):
    docs = scenario_documents(simulated_documents, "S5")
    result, rules = rules_for(docs)
    assert "WZ_GROUP_MODIFICATION" in rules
    change = next(d for d in result.detections if d.rule_id == "WZ_GROUP_MODIFICATION")
    assert change.metadata["privileged_group_changes"]
    assert any("Administrators" in item for item in change.metadata["changes"])


# ---------------------------------------------------------------------------
# Reports must distinguish simulated data from genuine Wazuh telemetry
# ---------------------------------------------------------------------------
def test_simulated_report_is_labelled_everywhere(simulated_documents):
    simulation = summarize_simulation(simulated_documents)
    incident = apply_simulation_to_incident(
        {"status": "DETECTED", "title": "Simulated scenario triage",
         "source": "wazuh-replay"}, simulated_documents)
    assert incident["data_provenance"] == SIMULATED_PROVENANCE
    assert incident["title"].startswith("[SIMULATED]")

    result = analyze_wazuh_documents(simulated_documents, run_id="test")
    assert all(e.metadata["simulated"] is True for e in result.store.items())
    assert all(e.metadata["data_provenance"] == SIMULATED_PROVENANCE
               for e in result.store.items())

    report = build_report(sample_bundle(result, simulation))
    assert report["data_provenance"] == SIMULATED_PROVENANCE
    assert report["simulation"]["all_simulated"] is True
    assert report["incident"]["title"].startswith("[SIMULATED]")
    assert "SIMULATED DATASET" in report["executive_summary"]
    assert all(row["simulated"] is True for row in report["evidence_summary"])

    markdown = build_markdown(report)
    assert "SIMULATED DATASET — NOT REAL TELEMETRY" in markdown
    assert "S1: Windows brute force" in markdown
    assert "SIMULATED" in markdown


def test_real_wazuh_export_is_never_labeled_simulated():
    docs = load_input(REAL_EXPORT)
    assert docs
    assert not any(is_simulated_event(doc) for doc in docs)
    summary = summarize_simulation(docs)
    assert summary["is_simulated"] is False
    assert summary["data_provenance"] == "NOT_SIMULATED"

    event = normalize_wazuh_event(docs[0])
    assert event.extra["simulated"] is False
    assert event.extra["data_provenance"] == REAL_WAZUH_PROVENANCE

    incident = apply_simulation_to_incident(
        {"status": "DETECTED", "title": "Real export", "source": "wazuh-replay"}, docs)
    assert incident["data_provenance"] == REAL_WAZUH_PROVENANCE
    assert not incident["title"].startswith("[SIMULATED]")

    report = build_report(ReportBundle(incident=incident,
                                       severity={"severity": "LOW", "score": 0}))
    assert report["data_provenance"] == REAL_WAZUH_PROVENANCE
    markdown = build_markdown(report)
    assert "REAL WAZUH TELEMETRY" in markdown
    assert "SIMULATED DATASET" not in markdown


def test_offline_explanation_carries_the_simulation_notice(simulated_documents):
    simulation = summarize_simulation(simulated_documents)
    result = analyze_wazuh_documents(simulated_documents, run_id="test")
    bundle = sample_bundle(result, simulation)
    explanation = generate_ai_explanation(ai_input(bundle), offline=True)
    assert "SIMULATED" in explanation["summary"]
    assert explanation["fact_inference_labels"] == [
        "FACT", "INFERENCE", "ANALYST REVIEW REQUIRED"]
    assert all(claim["label"] in explanation["fact_inference_labels"]
               for claim in explanation["claims"])


def test_report_json_remains_serializable(simulated_documents):
    simulation = summarize_simulation(simulated_documents)
    result = analyze_wazuh_documents(simulated_documents, run_id="test")
    report = build_report(sample_bundle(result, simulation))
    assert len(json.dumps(report, default=str)) > 200

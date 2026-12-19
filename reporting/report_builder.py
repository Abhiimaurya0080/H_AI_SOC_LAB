"""Assemble the final evidence-first SOC report from pipeline outputs.

Facts flow from the engineering layers (evidence, detection, correlation,
IOC, ATT&CK, confidence, severity).  The AI contribution is confined to the
``ai_explanation`` block; the report itself never relies on model text.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from simulation import (
    MIXED_PROVENANCE,
    REAL_WAZUH_PROVENANCE,
    SIMULATED_PROVENANCE,
    provenance_for_incident,
)

NOT_AVAILABLE = "Not available in telemetry"

EVENT_INTERPRETATION: dict[str, str] = {
    "failed_authentication_burst": "failures consistent with possible brute force",
    "failed_authentication": "authentication failure",
    "successful_login": "successful authentication",
    "encoded_powershell": "encoded PowerShell execution",
    "credential_dump_reference": "credential-dumping tool reference",
    "process_execution": "process execution",
    "outbound_beacon": "periodic outbound connection",
    "large_outbound_transfer": "large outbound data transfer",
}


@dataclass
class ReportBundle:
    """One container holding every structured pipeline output."""

    incident: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    correlations: list[dict[str, Any]] = field(default_factory=list)
    iocs: list[dict[str, Any]] = field(default_factory=list)
    attack_techniques: list[dict[str, Any]] = field(default_factory=list)
    not_confidently_mapped: list[dict[str, Any]] = field(default_factory=list)
    confidence: list[dict[str, Any]] = field(default_factory=list)
    severity: dict[str, Any] = field(default_factory=dict)
    ai_explanation: dict[str, Any] = field(default_factory=dict)
    analyst_review: dict[str, Any] = field(default_factory=dict)
    unknowns: list[str] = field(default_factory=list)
    simulation: dict[str, Any] = field(default_factory=dict)
    raw_input_path: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "incident": dict(self.incident),
            "evidence": list(self.evidence),
            "detections": list(self.detections),
            "correlations": list(self.correlations),
            "iocs": list(self.iocs),
            "attack_techniques": list(self.attack_techniques),
            "not_confidently_mapped": list(self.not_confidently_mapped),
            "confidence": list(self.confidence),
            "severity": dict(self.severity),
            "ai_explanation": dict(self.ai_explanation),
            "analyst_review": dict(self.analyst_review),
            "unknowns": list(self.unknowns),
            "simulation": dict(self.simulation),
        }


def default_analyst_review() -> dict[str, Any]:
    return {
        "analyst_required": True,
        "review_status": "PENDING",
        "analyst_notes": "",
        "final_disposition": "",
        "instructions": (
            "A human analyst must review this report before any incident is confirmed or "
            "containment actions are executed. The pipeline never marks incidents CONFIRMED "
            "automatically."
        ),
    }


def default_incident(incident: dict[str, Any]) -> dict[str, Any]:
    out = dict(incident)
    out.setdefault("status", "DETECTED")
    out.setdefault("title", "Security incident under investigation")
    out.setdefault("reported_at", datetime.now().isoformat(timespec="seconds"))
    return out


# ---------------------------------------------------------------------------
# deterministic section builders
# ---------------------------------------------------------------------------
def _affected_assets(bundle: ReportBundle) -> dict[str, Any]:
    ips: set[str] = set()
    users: set[str] = set()
    hosts: set[str] = set()
    domains: set[str] = set()
    for row in bundle.evidence:
        for key in ("source_ip", "destination_ip"):
            val = row.get(key)
            if val and val != NOT_AVAILABLE:
                ips.add(val)
        val = row.get("hostname")
        if val and val != NOT_AVAILABLE:
            hosts.add(val)
        val = row.get("username")
        if val and val != NOT_AVAILABLE:
            users.add(val)
        dom = (row.get("metadata") or {}).get("destination_domain")
        if dom:
            domains.add(str(dom))
    return {
        "IPs": sorted(ips),
        "hosts": sorted(hosts),
        "users": sorted(users),
        "domains": sorted(domains),
        "_note": "assets derived from evidence only",
    }


def bucket_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return rows


def _timeline(bundle: ReportBundle, detections_by_evidence: dict[str, list[str]]) -> list[dict[str, Any]]:
    events = []
    for row in bundle.evidence:
        eid = row.get("evidence_id", "")
        events.append({
            "timestamp": row.get("timestamp") or NOT_AVAILABLE,
            "event": (row.get("metadata") or {}).get("narrative_fragment")
                     or f"{row.get('event_type')} detected",
            "evidence_id": eid,
            "log_source": row.get("log_source") or NOT_AVAILABLE,
            "interpretation": EVENT_INTERPRETATION.get(row.get("event_type", ""), "observed event"),
            "confidence": row.get("confidence") or NOT_AVAILABLE,
            "related_detections": detections_by_evidence.get(eid, []),
        })
    def sort_key(e):
        return (e["timestamp"] == NOT_AVAILABLE, e["timestamp"], e["evidence_id"])
    return sorted(events, key=sort_key)


def _evidence_by_detection(detections: list[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for d in detections:
        for eid in d.get("evidence_ids", []):
            out.setdefault(eid, []).append(f"{d.get('detection_id')} {d.get('detection_name')}")
    return out


def _threat_intel_summary(iocs: list[dict[str, Any]]) -> dict[str, Any]:
    flagged = [i for i in iocs if i.get("ti_malicious")]
    internal_only = [i for i in iocs if i.get("internal_evidence")]
    return {
        "flagged_in_threat_intel": len(flagged),
        "observed_internal": len(internal_only),
        "statement": (
            "Threat intelligence and internal telemetry are tracked separately. An IOC is "
            "only treated as a compromise indicator when a malicious TI verdict overlaps with "
            "internal communication/usage evidence."
        ),
    }


def _recommended_actions(bundle: ReportBundle) -> dict[str, Any]:
    immediate: list[str] = []
    investigation: list[str] = []
    recovery: list[str] = []
    prevention: list[str] = []

    for c in bundle.correlations:
        name = c.get("correlation_name", "")
        if "account compromise" in name:
            investigation.append("Review authentication history and account ownership for the correlated account; an analyst decides whether further account action is warranted.")
        if "post-compromise" in name:
            investigation.append("Review EDR process telemetry and parent/child activity for the correlated endpoint evidence.")
        if "c2" in name.lower():
            investigation.append("Validate the candidate network destination against firewall, DNS, and proxy logs; an analyst reviews any response decision.")
        if "exfiltration" in name.lower():
            investigation.append("Preserve relevant transfer telemetry and compare destination, process, user, and volume with the normal baseline.")

    for ioc in bundle.iocs:
        kind = ioc.get("ioc_type")
        value = ioc.get("value", "")
        ref = ", ".join(ioc.get("internal_evidence") or [])
        if kind in {"IP", "Domain", "URL"}:
            investigation.append(f"Network indicator {value}: validate the connection in network telemetry" + (f" ({ref})" if ref else "") + ".")
        elif kind == "Hash":
            investigation.append(f"File hash {value}: search endpoint telemetry and verify matching files" + (f" ({ref})" if ref else "") + ".")
        elif kind == "File":
            investigation.append(f"Observed executable {value}: verify its path and signature and review endpoint process telemetry" + (f" ({ref})" if ref else "") + ".")
        elif kind == "User":
            investigation.append(f"Observed account {value}: review authentication events, account ownership, and recent changes" + (f" ({ref})" if ref else "") + ".")
        elif kind == "Host":
            investigation.append(f"Observed host {value}: confirm asset ownership and review endpoint telemetry" + (f" ({ref})" if ref else "") + ".")

    return {
        "immediate": sorted(set(immediate)),
        "investigation": sorted(set(investigation)),
        "recovery": recovery,
        "prevention": prevention,
    }


def _unknowns(bundle: ReportBundle) -> list[str]:
    out = list(bundle.unknowns)
    for row in bundle.evidence:
        for key in ("timestamp", "source_ip", "destination_ip", "username", "hostname", "process", "command_line"):
            if row.get(key) == NOT_AVAILABLE and f"{key} not available for {row.get('evidence_id')}" not in out:
                out.append(f"{key} not available for {row.get('evidence_id')}")
    return sorted(set(out))


def _provenance_notice(provenance: str, simulation: dict[str, Any]) -> str:
    if provenance == SIMULATED_PROVENANCE:
        return ("SIMULATED DATASET: every event in this report was fabricated for pipeline "
                "validation. It is not real telemetry and does not describe an actual incident.")
    if provenance == MIXED_PROVENANCE:
        return ("MIXED PROVENANCE: this report combines simulated events with non-simulated "
                "input. Synthetic events are marked in the evidence metadata and must not be "
                "read as real telemetry.")
    if provenance == REAL_WAZUH_PROVENANCE:
        return ("Data provenance: real Wazuh alert telemetry, analyzed from the original export "
                "without modification.")
    return "Data provenance: offline input file."


def _executive_summary(bundle: ReportBundle, severity: dict[str, Any], status: str,
                       provenance: str, simulation: dict[str, Any]) -> str:
    parts = [_provenance_notice(provenance, simulation)]
    title = bundle.incident.get("title", "Security incident")
    parts.append(f"{title} is currently {status}. Review by a human analyst is required.")
    corrs = bundle.correlations
    if corrs:
        top = ", ".join(c.get("correlation_name", "") for c in corrs[:3])
        parts.append(f"Engine findings: {top}.")
    else:
        parts.append("No correlating findings were raised from the deterministic correlation engine.")
    confidence = severity.get("confidence_applied")
    confidence_text = confidence if confidence in {"LOW", "MEDIUM", "HIGH"} else "Not available"
    parts.append(
        f"Overall severity is assessed as {severity.get('severity', 'LOW')} at "
        f"{severity.get('score', 0)} with confidence {confidence_text}. "
        "These values are computed deterministically from evidence, not by the AI."
    )
    summary = str(bundle.ai_explanation.get("summary") or "").strip()
    summary = re.sub(r"[^.!?]*\bconfidence\b[^.!?]*[.!?]?", "", summary,
                     flags=re.IGNORECASE).strip()
    if summary:
        parts.append("AI explanation (advisory, evidence is authoritative): " + summary)
    return " ".join(parts)


# ---------------------------------------------------------------------------
# main assembly
# ---------------------------------------------------------------------------
def build_report(bundle: ReportBundle) -> dict[str, Any]:
    incident = default_incident(bundle.incident)
    simulation = dict(bundle.simulation or incident.get("simulation") or {})
    provenance = provenance_for_incident(incident, simulation)
    incident["data_provenance"] = provenance
    incident["simulation"] = simulation or None
    incident["simulated"] = bool(simulation.get("all_simulated"))
    if provenance == SIMULATED_PROVENANCE:
        title = str(incident.get("title") or "Security incident")
        if not title.startswith("[SIMULATED]"):
            incident["title"] = f"[SIMULATED] {title}"

    detections = list(bundle.detections)
    correlations = list(bundle.correlations)
    iocs = list(bundle.iocs)
    techniques = list(bundle.attack_techniques)
    severity_section = dict(bundle.severity)

    detections_by_evidence = _evidence_by_detection(detections)
    timeline = _timeline(bundle, detections_by_evidence)
    assets = _affected_assets(bundle)
    actions = _recommended_actions(bundle)
    unknowns = _unknowns(bundle)
    ti = _threat_intel_summary(iocs)
    exec_summary = _executive_summary(bundle, severity_section,
                                      incident.get("status", "DETECTED"),
                                      provenance, simulation)

    # evidence summary table (id, ts, type, src->dst, user, process)
    evidence_summary = [
        {
            "evidence_id": e.get("evidence_id"),
            "timestamp": e.get("timestamp") or NOT_AVAILABLE,
            "event_type": e.get("event_type"),
            "log_source": e.get("log_source"),
            "source_ip": e.get("source_ip") or NOT_AVAILABLE,
            "destination_ip": e.get("destination_ip") or NOT_AVAILABLE,
            "username": e.get("username") or NOT_AVAILABLE,
            "hostname": e.get("hostname") or NOT_AVAILABLE,
            "process": e.get("process") or NOT_AVAILABLE,
            "command_line": e.get("command_line") or NOT_AVAILABLE,
            "simulated": (e.get("metadata") or {}).get("simulated"),
            "data_provenance": (e.get("metadata") or {}).get("data_provenance"),
        }
        for e in bundle.evidence
    ]

    confidence_rows = list(bundle.confidence)
    authoritative_confidence = severity_section.get("confidence_applied")
    if authoritative_confidence not in {"LOW", "MEDIUM", "HIGH"}:
        authoritative_confidence = None
    overall_rows = [row for row in confidence_rows
                    if str(row.get("target", "")).strip().lower() == "overall"]
    confidence_rows = [row for row in confidence_rows
                       if str(row.get("target", "")).strip().lower() != "overall"]
    if overall_rows:
        overall = dict(overall_rows[0])
        if authoritative_confidence:
            overall["confidence"] = authoritative_confidence
        confidence_rows.append(overall)
    elif authoritative_confidence:
        confidence_rows.append({
            "target": "overall",
            "confidence": authoritative_confidence,
            "score": None,
            "reasons": ["Authoritative overall confidence from deterministic severity assessment."],
            "unknowns": list(bundle.unknowns),
        })

    ai_explanation = dict(bundle.ai_explanation)
    if authoritative_confidence:
        ai_explanation["confidence_statement"] = (
            f"The authoritative deterministic confidence assessment is {authoritative_confidence}. "
            "The AI does not assign confidence."
        )
    else:
        ai_explanation["confidence_statement"] = (
            "Confidence is not available: the deterministic pipeline did not produce an assessment."
        )
    if ai_explanation.get("summary"):
        # Confidence belongs to the deterministic engine. Remove model sentences
        # that could introduce a competing assessment; the authoritative value
        # is rendered directly above and in the confidence section.
        ai_explanation["summary"] = re.sub(
            r"[^.!?]*\bconfidence\b[^.!?]*[.!?]?", "",
            str(ai_explanation["summary"]), flags=re.IGNORECASE,
        ).strip()

    report: dict[str, Any] = {
        "report_schema": "evidence-first-soc-report/v1",
        "executive_summary": exec_summary,
        "data_provenance": provenance,
        "incident_status": incident.get("status"),
        "incident": incident,
        "severity": severity_section,
        "affected_assets": assets,
        "evidence_summary": evidence_summary,
        "evidence": [
            {k: v for k, v in e.items()} for e in bundle.evidence
        ],
        "detection_findings": detections,
        "correlation_findings": correlations,
        "attack_timeline": timeline,
        "ioc_analysis": iocs,
        "threat_intelligence": ti,
        "mitre_attack": {
            "techniques": techniques,
            "not_confidently_mapped": list(bundle.not_confidently_mapped),
            "note": ("Technique IDs are produced by a verified mapping table and are gated by "
                     "evidence. The LLM does not contribute ATT&CK IDs.")
        },
        "confidence_assessment": confidence_rows,
        "impact_assessment": {
            "status": "not determined automatically",
            "business_impact": NOT_AVAILABLE,
            "explanation": ("Business impact requires human judgement. The severity engine "
                            "factored in telemetry-derived indicators only."),
        },
        "recommended_actions": actions,
        "unknowns_limitations": unknowns,
        "analyst_review": bundle.analyst_review or default_analyst_review(),
        "ai_explanation": ai_explanation,
        "artifacts": {
            "raw_input_path": bundle.raw_input_path,
        },
    }

    if simulation:
        report["simulation"] = simulation

    # ---- legacy / compatibility keys -------------------------------------
    report["incident_overview"] = {
        "summary": exec_summary,
        "timestamp": incident.get("reported_at"),
    }
    report["affected_assets_legacy"] = {"IPs": assets["IPs"], "users": assets["users"], "domains": assets["domains"]}
    report["timeline"] = {
        "events": [
            {"time": t.get("timestamp"), "description": f"{t.get('evidence_id')}: {t.get('event')}",
             "evidence_id": t.get("evidence_id")}
            for t in timeline
        ]
    }
    report["threat_analysis"] = {
        "indicators_of_compromise": [
            {"value": i.get("value"), "type": i.get("ioc_type"), "description": i.get("note")}
            for i in iocs
        ],
        "attack_techniques": [
            {"mitre_id": t.get("technique_id"), "name": t.get("technique_name"),
             "tactic": t.get("tactic"), "evidence_ids": t.get("evidence_ids"),
             "confidence": t.get("confidence")}
            for t in techniques
        ],
    }
    report["risk_assessment"] = {
        "severity": severity_section.get("severity"),
        "score": severity_section.get("score"),
        "justification": "Deterministic severity from evidence factors; see severity block.",
        "confidence": severity_section.get("confidence_applied"),
    }
    report["recommended_actions"][".legacy"] = copy.deepcopy(actions)
    report["references"] = []

    return report


def ai_input(bundle: ReportBundle) -> dict[str, Any]:
    """The structured, fact-only bundle handed to the AI for explanation."""
    incident = dict(bundle.incident)
    if bundle.simulation:
        incident.setdefault("simulation", dict(bundle.simulation))
        if bundle.simulation.get("all_simulated"):
            incident.setdefault("data_provenance", SIMULATED_PROVENANCE)
        elif bundle.simulation.get("is_simulated"):
            incident.setdefault("data_provenance", MIXED_PROVENANCE)
    return {
        "incident": incident,
        "evidence": bundle.evidence,
        "detections": bundle.detections,
        "correlations": bundle.correlations,
        "iocs": bundle.iocs,
        "attack_techniques": bundle.attack_techniques,
        "confidence": bundle.confidence,
        "overall_confidence": bundle.severity.get("confidence_applied"),
        "severity": bundle.severity,
        "unknowns": bundle.unknowns,
    }


def save_report(report: dict[str, Any], path) -> None:
    import os
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)


__all__ = ["ReportBundle", "build_report", "ai_input", "save_report",
           "default_analyst_review", "default_incident"]

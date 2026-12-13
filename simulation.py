"""Provenance helpers for clearly-labelled synthetic telemetry.

The laboratory ships two kinds of input:

* genuine Wazuh telemetry (a captured export or a live Indexer run), and
* fabricated events used to exercise the deterministic pipeline.

Fabricated events are not an attack record and must never be presented as one.
Every synthetic document therefore carries a marker, and this module turns those
markers into a report-level provenance block.  The helpers are deliberately
read-only: they inspect the raw documents and never modify telemetry.
"""

from __future__ import annotations

from typing import Any, Iterable

SIMULATED_DATASET = "simulated_attack_scenarios"
SIMULATED_DISCLAIMER = (
    "Every event in this dataset is fabricated for pipeline validation. It is "
    "not real telemetry, it does not describe an actual security incident, and "
    "it must not be used as evidence about any real host, account or network."
)
REAL_WAZUH_PROVENANCE = "REAL_WAZUH_TELEMETRY"
SIMULATED_PROVENANCE = "SIMULATED"
MIXED_PROVENANCE = "MIXED_SIMULATED_AND_REAL"
OFFLINE_PROVENANCE = "OFFLINE_INPUT"


def _marker_block(doc: Any) -> dict[str, Any] | None:
    if not isinstance(doc, dict):
        return None
    block = doc.get("simulation")
    if not isinstance(block, dict):
        block = {}
    if doc.get("_simulated") is True or block.get("simulated") is True:
        return block
    return None


def is_simulated_event(doc: Any) -> bool:
    """True only when the document explicitly declares itself synthetic."""
    return _marker_block(doc) is not None


def simulation_marker(doc: Any) -> dict[str, Any] | None:
    """The normalised simulation marker for one document, or ``None``."""
    block = _marker_block(doc)
    if block is None:
        return None
    return {
        "simulated": True,
        "data_provenance": SIMULATED_PROVENANCE,
        "simulation_scenario_id": block.get("scenario_id"),
        "simulation_scenario_name": block.get("scenario_name"),
        "simulation_dataset": block.get("dataset") or SIMULATED_DATASET,
    }


def simulation_metadata(doc: Any) -> dict[str, Any]:
    """Marker fields safe to copy into evidence metadata (empty for real data)."""
    return dict(simulation_marker(doc) or {})


def summarize_simulation(documents: Iterable[Any]) -> dict[str, Any]:
    """Summarise how much of a document set is synthetic.

    ``data_provenance`` is one of ``SIMULATED`` (every event marked),
    ``MIXED_SIMULATED_AND_REAL`` (some marked, some not) or ``NOT_SIMULATED``.
    The report layer maps the last value to the concrete source it knows
    (real Wazuh export or offline file).
    """
    docs = [doc for doc in documents]
    markers = [marker for marker in (simulation_marker(doc) for doc in docs) if marker]
    total = len(docs)
    simulated_count = len(markers)

    if simulated_count == 0:
        provenance = "NOT_SIMULATED"
    elif simulated_count == total:
        provenance = SIMULATED_PROVENANCE
    else:
        provenance = MIXED_PROVENANCE

    scenarios: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for marker in markers:
        key = str(marker.get("simulation_scenario_id") or "unlabelled")
        counts[key] = counts.get(key, 0) + 1
    names: dict[str, Any] = {}
    for marker in markers:
        key = str(marker.get("simulation_scenario_id") or "unlabelled")
        names.setdefault(key, marker.get("simulation_scenario_name"))
    for key in sorted(counts):
        scenarios.append({
            "scenario_id": key,
            "scenario_name": names.get(key),
            "event_count": counts[key],
        })

    datasets = sorted({str(marker.get("simulation_dataset")) for marker in markers
                       if marker.get("simulation_dataset")})

    summary: dict[str, Any] = {
        "is_simulated": simulated_count > 0,
        "all_simulated": total > 0 and simulated_count == total,
        "data_provenance": provenance,
        "event_count": total,
        "simulated_event_count": simulated_count,
        "scenarios": scenarios,
        "dataset": datasets[0] if datasets else None,
    }
    if simulated_count:
        summary["notice"] = (
            "SIMULATED DATASET - fabricated events used to validate the pipeline. "
            "Not real telemetry and not an actual security incident."
        )
        summary["disclaimer"] = SIMULATED_DISCLAIMER
    return summary


def provenance_for_incident(incident: dict[str, Any], simulation: dict[str, Any]) -> str:
    """Resolve the provenance label shown in a report."""
    explicit = incident.get("data_provenance")
    if explicit:
        return str(explicit)
    status = simulation.get("data_provenance")
    if status == SIMULATED_PROVENANCE:
        return SIMULATED_PROVENANCE
    if status == MIXED_PROVENANCE:
        return MIXED_PROVENANCE
    if incident.get("source") in ("wazuh", "wazuh-replay"):
        return REAL_WAZUH_PROVENANCE
    return OFFLINE_PROVENANCE


def apply_simulation_to_incident(incident: dict[str, Any], documents: Iterable[Any]) -> dict[str, Any]:
    """Attach the simulation summary and a `[SIMULATED]` title to an incident."""
    simulation = summarize_simulation(documents)
    incident = dict(incident)
    incident["simulation"] = simulation
    incident["data_provenance"] = provenance_for_incident(incident, simulation)
    incident["simulated"] = bool(simulation.get("all_simulated"))
    if simulation.get("all_simulated"):
        title = str(incident.get("title") or "Security incident")
        if not title.startswith("[SIMULATED]"):
            incident["title"] = f"[SIMULATED] {title}"
    return incident


__all__ = [
    "SIMULATED_DATASET",
    "SIMULATED_DISCLAIMER",
    "REAL_WAZUH_PROVENANCE",
    "SIMULATED_PROVENANCE",
    "MIXED_PROVENANCE",
    "OFFLINE_PROVENANCE",
    "is_simulated_event",
    "simulation_marker",
    "simulation_metadata",
    "summarize_simulation",
    "provenance_for_incident",
    "apply_simulation_to_incident",
]

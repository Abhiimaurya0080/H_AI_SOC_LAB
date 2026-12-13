import argparse
import json
import logging
import os
import shutil
import sys
import time
from datetime import datetime
from typing import Optional
from pathlib import Path

import requests

# Load a project-root .env before any module reads the environment: the AI and
# reporting modules resolve OLLAMA_* at import time, so a .env value would
# otherwise be ignored. Real environment variables always win, and a missing or
# broken .env is never fatal.
try:  # python-dotenv is optional; the pipeline runs without it.
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # noqa: BLE001 - a .env problem must not break the CLI
    pass

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("master_pipeline")

ROOT = Path(__file__).resolve().parent
AUDIT_TRAIL = ROOT / "logs" / "processed_alerts.jsonl"
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")

from ai_report.generate_report import generate_ai_explanation  # noqa: E402
from ai_report.json_to_markdown import build_markdown  # noqa: E402
try:
    from ai_report.markdown_to_pdf import build_pdf  # noqa: E402
except ImportError:  # fpdf2 is optional: the pipeline runs without it, PDF is skipped
    build_pdf = None  # type: ignore[assignment]
from correlation import CorrelationEngine  # noqa: E402
from detection import DetectionEngine  # noqa: E402
from enrichment import build_ioc_report, make_providers, run_enrichment  # noqa: E402
from evidence import EvidenceItem, EvidenceStore  # noqa: E402
from ingestion import load_input, write_jsonl  # noqa: E402
from ingestion.wazuh_client import WazuhError  # noqa: E402
from mapper.attack_map import build_verified_mappings  # noqa: E402
from normalization import normalize_bundle  # noqa: E402
from wazuh_pipeline import build_ioc_only_view  # noqa: E402
from enrichment.ioc_enricher import Cache  # noqa: E402
from reporting import ReportBundle, ai_input, build_report, default_analyst_review  # noqa: E402
from risk import assess_correlation_confidence, assess_severity  # noqa: E402
from simulation import SIMULATED_PROVENANCE, apply_simulation_to_incident  # noqa: E402


def now_iso() -> str:
    return datetime.now().isoformat()


def audit(record: dict) -> None:
    AUDIT_TRAIL.parent.mkdir(parents=True, exist_ok=True)
    with open(AUDIT_TRAIL, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, default=str) + "\n")


def detect_ollama(timeout: float = 3.0) -> bool:
    try:
        resp = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=timeout)
        return resp.status_code == 200
    except Exception:  # noqa: BLE001
        return False


def evidence_from_normalized(nev) -> EvidenceItem:
    d = nev.as_dict()
    return EvidenceItem(
        timestamp=d["timestamp"],
        event_type=d["event_type"],
        log_source=d["log_source"],
        source_ip=d["source_ip"],
        destination_ip=d["destination_ip"],
        source_port=d["source_port"],
        destination_port=d["destination_port"],
        username=d["username"],
        hostname=d["hostname"],
        process=d["process"],
        command_line=d["command_line"],
        event_id=d["event_id"],
        raw_event=d["raw_event"],
        metadata=d["extra"],
    )


def build_severity_factors(detections, correlations, confidence, store) -> dict:
    factors = {
        "confirmed_compromise": False,
        "suspected_compromise": False,
        "privileged_account": False,
        "critical_asset": False,
        "malware_execution": False,
        "persistence": False,
        "c2_high_conf": False,
        "c2_candidate": False,
        "lateral_movement": False,
        "confirmed_data_exposure": False,
        "large_transfer": False,
        "business_medium": False,
        "business_high": False,
    }
    for d in detections:
        if d.rule_id == "SUCCESS_AFTER_FAILURES":
            factors["suspected_compromise"] = True
        if d.rule_id == "CREDENTIAL_DUMP" and d.metadata.get("execution_confirmed"):
            factors["malware_execution"] = True
        if d.rule_id == "LARGE_OUTBOUND":
            factors["large_transfer"] = True
    for item in store.items():
        if item.username and "admin" in item.username.lower():
            factors["privileged_account"] = True
        if item.metadata.get("critical_asset"):
            factors["critical_asset"] = True
    c2_high = any(c.metadata.get("confidence") == "HIGH"
                  or (c.correlation_name.lower() == "possible c2 beaconing" and c.confidence == "HIGH")
                  for c in correlations)
    c2_cand = any(c.correlation_name.lower() == "possible c2 beaconing" for c in correlations)
    factors["c2_high_conf"] = c2_high
    factors["c2_candidate"] = c2_cand and not c2_high
    # Repeated authentication failures followed by a success are a *suspicion*,
    # never a confirmation: this raises impact without ever asserting a
    # compromise the telemetry does not prove.
    for c in correlations:
        meta = c.metadata or {}
        if (meta.get("failed_logon_events") and meta.get("successful_logon_events")
                and meta.get("confirmed_compromise") is not True):
            factors["suspected_compromise"] = True
    return factors


def count_wazuh_alerts(events) -> int:
    """How many loaded documents are Wazuh alerts."""
    from normalization.wazuh_adapter import is_wazuh_alert
    return sum(1 for e in events if isinstance(e, dict) and is_wazuh_alert(e))


def looks_like_wazuh_export(events) -> bool:
    """True only when *every* document is a Wazuh alert.

    Requiring the whole file keeps a mixed or non-Wazuh export on the original
    offline path instead of silently analyzing it with the Wazuh rules.
    """
    if not events:
        return False
    return count_wazuh_alerts(events) == len(events)


def write_pdf(md_text, pdf_path, title, enabled=True):
    """Render the PDF artifact when possible; report why it was skipped instead."""
    if not enabled:
        return None
    if build_pdf is None:
        logger.warning("fpdf2 is not installed, so no PDF was produced. "
                       "Install it with: python -m pip install -r requirements.txt")
        return None
    try:
        quiet_loggers = [logging.getLogger(name) for name in ("fpdf", "fontTools")]
        previous_levels = [log.level for log in quiet_loggers]
        for log in quiet_loggers:
            log.setLevel(logging.WARNING)
        try:
            build_pdf(md_text, pdf_path, title=title)
        finally:
            for log, level in zip(quiet_loggers, previous_levels):
                log.setLevel(level)
        return pdf_path
    except Exception as exc:  # noqa: BLE001 - a PDF must never lose the report
        logger.warning("PDF generation failed: %s", exc)
        return None


def main() -> None:
    global AUDIT_TRAIL
    parser = argparse.ArgumentParser(
        description="Evidence-first SOC investigation pipeline: raw telemetry -> evidence -> "
                    "detection -> correlation -> IOC enrichment -> verified ATT&CK -> confidence "
                    "-> severity -> AI explanation -> report (JSON/Markdown/PDF).")
    parser.add_argument("--input", default=None,
                        help="Input alert file (.jsonl or .json). Required unless --wazuh is used.")
    parser.add_argument("--input-type", choices=["pcap", "splunk", "json", "jsonl"], default="jsonl",
                        help="Input format hint. 'pcap' is not implemented in this repository.")
    parser.add_argument("--wazuh", action="store_true",
                        help="Ingest live alerts from a Wazuh Indexer (wazuh-alerts-*) instead "
                             "of a file. Credentials come from the environment only.")
    parser.add_argument("--agent-id", default=None,
                        help="Wazuh agent id to fetch (e.g. 001). All agents when omitted.")
    parser.add_argument("--minutes", type=int, default=60,
                        help="Wazuh look-back window in minutes (default 60, max 10080).")
    parser.add_argument("--event-id", type=int, default=None,
                        help="Wazuh filter: a single Windows event id (e.g. 4625, 4688).")
    parser.add_argument("--level", type=int, default=None,
                        help="Wazuh filter: minimum rule.level.")
    parser.add_argument("--corr-window", type=int, default=30,
                        help="Wazuh: how many minutes back from a successful logon the failed "
                             "logons may fall and still count as one sequence (default 30).")
    parser.add_argument("--min-failures", type=int, default=3,
                        help="Wazuh: how many failed logons are required before a 4625->4624 "
                             "sequence is reported (default 3).")
    parser.add_argument("--dry-run", action="store_true",
                        help="With --wazuh: connect, fetch, normalize and analyse, print counts, "
                             "and stop without generating a report.")
    parser.add_argument("--overwrite-raw", action="store_true",
                        help="Wazuh: replace today's raw alert file instead of appending.")
    parser.add_argument("--skip-enrich", action="store_true",
                        help="Skip threat-intelligence enrichment (IOC analysis runs offline).")
    parser.add_argument("--offline", action="store_true",
                        help="Never call the LLM; use the deterministic explanation fallback.")
    parser.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "llama3"),
                        help="Ollama model for the AI explanation block.")
    parser.add_argument("--providers", default="abuseipdb,virustotal",
                        help="Comma-separated TI providers: abuseipdb, virustotal.")
    parser.add_argument("--cache", default=None, help="ATT&CK STIX cache path (optional, for names).")
    parser.add_argument("--attack-data", default=None, help="Path to enterprise-attack.json (optional).")
    parser.add_argument("--cache-ttl", type=float, default=2592000.0,
                        help="TTL seconds for the TI lookup cache (default 30 days).")
    parser.add_argument("--output-dir", default=str(ROOT / "output"), help="Pipeline output directory.")
    parser.add_argument("--audit-file", default=str(AUDIT_TRAIL), help="Audit trail file.")
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF generation.")
    parser.add_argument("--no-wazuh-replay", action="store_true",
                        help="Force the generic offline path even when --input holds Wazuh alerts.")
    args = parser.parse_args()

    AUDIT_TRAIL = Path(args.audit_file)

    if args.wazuh:
        if args.input:
            raise SystemExit("Use either --wazuh or --input, not both.")
        run_wazuh(args)
        return
    if not args.input:
        raise SystemExit("--input is required unless --wazuh is used.")
    if not os.path.isfile(args.input):
        raise SystemExit(f"Input file not found: {args.input}")
    if args.input_type == "pcap":
        raise SystemExit(
            "pcap ingestion is not implemented in this repository (ingestion/pcap_parser.py "
            "does not exist). Provide a .jsonl/.json alert export (e.g. Splunk) instead.")

    ts = Path(args.input).stem
    run_id = f"{ts}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    output_dir = Path(os.path.abspath(args.output_dir))
    output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 1. Load input & preserve raw evidence (never modify)
    # ------------------------------------------------------------------
    raw_events = load_input(args.input)
    if not raw_events:
        raise SystemExit("No events found in input file.")

    # A captured Wazuh export is replayed through the Wazuh stages instead of the
    # generic offline path, so a saved export is analyzed exactly as a live run.
    if not args.no_wazuh_replay and looks_like_wazuh_export(raw_events):
        logger.info("Detected %d Wazuh alert(s) in %s - replaying the Wazuh stages "
                    "(no Indexer connection needed).", count_wazuh_alerts(raw_events), args.input)
        replay_wazuh_export(args, raw_events, Path(os.path.abspath(args.input)))
        return

    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_preserved = raw_dir / f"{ts}_raw.jsonl"
    write_jsonl(raw_events, raw_preserved)
    raw_copy = raw_dir / f"{ts}_ORIGINAL{Path(args.input).suffix}"
    try:
        shutil.copy2(args.input, raw_copy)
    except OSError:
        pass
    audit({"run_id": run_id, "stage": "preserve_raw", "status": "ok", "output": str(raw_preserved), "at": now_iso()})

    # ------------------------------------------------------------------
    # 2. Normalize events
    # ------------------------------------------------------------------
    normalized = normalize_bundle(raw_events)
    norm_dir = output_dir / "normalized"
    norm_dir.mkdir(parents=True, exist_ok=True)
    norm_path = norm_dir / f"{ts}_normalized.jsonl"
    write_jsonl([n.as_dict() for n in normalized], norm_path)
    audit({"run_id": run_id, "stage": "normalize", "status": "ok", "output": str(norm_path), "at": now_iso()})

    # ------------------------------------------------------------------
    # 3. Evidence extraction
    # ------------------------------------------------------------------
    store = EvidenceStore()
    for nev in normalized:
        store.add(evidence_from_normalized(nev))
    evidence_path = output_dir / f"{ts}_evidence.jsonl"
    store.save(evidence_path)
    audit({"run_id": run_id, "stage": "evidence", "status": "ok", "count": len(store),
           "output": str(evidence_path), "at": now_iso()})

    # ------------------------------------------------------------------
    # 4. Detections
    # ------------------------------------------------------------------
    detections = DetectionEngine().run(store)
    det_path = output_dir / f"{ts}_detections.jsonl"
    write_jsonl([d.to_dict() for d in detections], det_path)

    # ------------------------------------------------------------------
    # 5. Correlation
    # ------------------------------------------------------------------
    correlations = CorrelationEngine().run(store, detections)
    corr_path = output_dir / f"{ts}_correlations.jsonl"
    write_jsonl([c.to_dict() for c in correlations], corr_path)

    # ------------------------------------------------------------------
    # 6. IOC extraction + threat-intelligence enrichment
    # ------------------------------------------------------------------
    enriched_events = list(raw_events)
    if not args.skip_enrich:
        cache = Cache(os.path.join(output_dir, ".enrich_cache"), ttl=args.cache_ttl)
        providers = make_providers([p.strip().lower() for p in args.providers.split(",")], cache)
        enriched_events = run_enrichment(raw_events, providers,
                                         argparse.Namespace(delay=0.0, providers=args.providers),
                                         cache, annotate=True)
        enriched_path = output_dir / f"{ts}_enriched.jsonl"
        write_jsonl(enriched_events, enriched_path)
        audit({"run_id": run_id, "stage": "enrichment", "status": "ok", "output": str(enriched_path), "at": now_iso()})

    ioc_analyses = build_ioc_report(store.items(), enriched_events)
    ioc_path = output_dir / f"{ts}_iocs.jsonl"
    write_jsonl([i.to_dict() for i in ioc_analyses], ioc_path)

    # ------------------------------------------------------------------
    # 7. Verified ATT&CK mapping
    # ------------------------------------------------------------------
    mapping = build_verified_mappings(store, detections, correlations)
    techniques = [t.to_dict() for t in mapping.techniques]
    unmapped = [t.to_dict() for t in mapping.not_confidently_mapped]

    # ------------------------------------------------------------------
    # 8/9. Confidence (per correlation / major conclusion) + overall
    # ------------------------------------------------------------------
    confidence_rows = []
    for c in correlations:
        a = assess_correlation_confidence(c, store, ioc_analyses, detections)
        row = a.to_dict()
        row["target"] = f"{c.correlation_id} {c.correlation_name}"
        row["correlation_id"] = c.correlation_id
        confidence_rows.append(row)

    overall_confidence = "LOW"
    if confidence_rows:
        rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
        overall_confidence = max(confidence_rows, key=lambda r: rank.get(r.get("confidence"), 1)).get("confidence")

    # ------------------------------------------------------------------
    # 10. Deterministic severity
    # ------------------------------------------------------------------
    sev_factors = build_severity_factors(detections, correlations, overall_confidence, store)
    severity = assess_severity(sev_factors, confidence=overall_confidence)

    # ------------------------------------------------------------------
    # 11. Unknowns
    # ------------------------------------------------------------------
    unknowns = _collect_unknowns(store, correlations, confidence_rows)

    # ------------------------------------------------------------------
    # 12. AI explanation
    # ------------------------------------------------------------------
    incident = apply_simulation_to_incident({
        "run_id": run_id,
        "input_file": args.input,
        "status": "DETECTED",
        "title": f"Alert triage: {ts}",
        "reported_at": now_iso(),
    }, raw_events)
    bundle = ReportBundle(
        incident=incident,
        evidence=[e.as_dict() for e in store.items()],
        detections=[d.to_dict() for d in detections],
        correlations=[c.to_dict() for c in correlations],
        iocs=[i.to_dict() for i in ioc_analyses],
        attack_techniques=techniques,
        not_confidently_mapped=unmapped,
        confidence=confidence_rows,
        severity=severity.to_dict(),
        analyst_review=default_analyst_review(),
        unknowns=unknowns,
        simulation=incident.get("simulation") or {},
        raw_input_path=args.input,
    )

    ollama_online = detect_ollama()
    if args.offline or not ollama_online:
        if not ollama_online and not args.offline:
            logger.info("Ollama not reachable at %s - using deterministic explanation.", OLLAMA_BASE_URL)
        bundle.ai_explanation = generate_ai_explanation(ai_input(bundle), model=args.model, offline=True)
    else:
        bundle.ai_explanation = generate_ai_explanation(ai_input(bundle), model=args.model, offline=False)

    # ------------------------------------------------------------------
    # 13. Report assembly (JSON)
    # ------------------------------------------------------------------
    report = build_report(bundle)
    report_path = output_dir / f"{ts}_report.json"
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)

    analyst_path = output_dir / f"{ts}_analyst_review.json"
    with open(analyst_path, "w", encoding="utf-8") as fh:
        json.dump(bundle.analyst_review, fh, indent=2, default=str)

    # ------------------------------------------------------------------
    # 14/15. Markdown + PDF
    # ------------------------------------------------------------------
    enrichment_map = _flatten_enrichment(enriched_events)
    md_text = build_markdown(report, enrichment_map)
    md_path = output_dir / f"{ts}_report.md"
    md_path.write_text(md_text, encoding="utf-8")

    pdf_title = f"AI SOC Lab Incident Report - {ts}"
    if incident.get("data_provenance") == SIMULATED_PROVENANCE:
        pdf_title = f"[SIMULATED] {pdf_title}"
    pdf_path = write_pdf(md_text, output_dir / f"{ts}_report.pdf",
                         pdf_title, enabled=not args.no_pdf)
    if pdf_path is not None:
        pdf_path = str(pdf_path)

    audit({"run_id": run_id, "stage": "pipeline", "status": "complete",
           "files": {
               "raw": str(raw_preserved),
               "normalized": str(norm_path),
               "evidence": str(evidence_path),
               "detections": str(det_path),
               "correlations": str(corr_path),
               "iocs": str(ioc_path),
               "report": str(report_path),
               "markdown": str(md_path),
               "pdf": str(pdf_path),
           }, "at": now_iso()})

    # ------------------------------------------------------------------
    # Concise execution summary
    # ------------------------------------------------------------------
    print("\n" + "=" * 72)
    print(f"EVIDENCE-FIRST SOC PIPELINE COMPLETE  |  run_id={run_id}")
    print("=" * 72)
    provenance = incident.get("data_provenance")
    if provenance:
        suffix = (" (fabricated test events - not real telemetry)"
                  if provenance == SIMULATED_PROVENANCE else "")
        print(f"  data provenance     : {provenance}{suffix}")
    print(f"  evidence items      : {len(store)}")
    print(f"  detections          : {len(detections)}")
    for d in detections:
        print(f"    - {d.detection_id} {d.detection_name} [{d.confidence}] {d.evidence_ids}")
    print(f"  correlations        : {len(correlations)}")
    for c in correlations:
        print(f"    - {c.correlation_id} {c.correlation_name} [{c.confidence}] {c.evidence_ids}")
    print(f"  iocs analyzed       : {len(ioc_analyses)} "
          f"({sum(1 for i in ioc_analyses if i.ti_malicious)} flagged by threat intel)")
    print(f"  attack techniques   : {len(techniques)} mapped, {len(unmapped)} not confidently mapped")
    print(f"  overall confidence  : {overall_confidence}")
    print(f"  severity            : {severity.severity} (score={severity.score:.1f})")
    print(f"  incident status     : DETECTED (human analyst review required)")
    print("-" * 72)
    print(f"  raw         : {raw_preserved}")
    print(f"  normalized  : {norm_path}")
    print(f"  evidence    : {evidence_path}")
    print(f"  report json : {report_path}")
    print(f"  markdown    : {md_path}")
    print(f"  pdf         : {pdf_path}")
    print(f"  audit       : {AUDIT_TRAIL}")
    print("=" * 72)


def run_wazuh(args) -> None:
    """Live Wazuh run: the same pipeline stages, sourced from the Wazuh Indexer.

    Nothing about the offline path changes.  A dry run stops after detection and
    correlation and reports counts only - it never writes a report.
    """
    from wazuh_pipeline import WazuhRunConfig, run_wazuh_stages, summarize

    output_dir = Path(os.path.abspath(args.output_dir))
    output_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"wazuh-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    ts = run_id

    config = WazuhRunConfig(
        minutes=args.minutes,
        agent_id=args.agent_id,
        event_id=args.event_id,
        level=args.level,
        dry_run=args.dry_run,
        overwrite_raw=args.overwrite_raw,
        correlation_window_minutes=args.corr_window,
        min_failures=args.min_failures,
    )
    try:
        config.raw_dir = str(output_dir / "raw")
        result = run_wazuh_stages(config)
    except WazuhError as exc:
        raise SystemExit(f"Wazuh ingestion failed: {exc}")
    except RuntimeError as exc:
        raise SystemExit(str(exc))
    result.run_id = run_id
    store = result.store
    detections = result.detections
    correlations = result.correlations

    audit({"run_id": run_id, "stage": "wazuh_fetch", "status": "ok",
           "alerts": len(result.documents), "raw": result.raw_path, "at": now_iso()})

    if args.dry_run:
        print(summarize(result))
        print("  dry run            : no report, markdown or PDF was generated")
        print("=" * 72)
        return

    report_wazuh_result(
        args, result, run_id, ts, output_dir,
        incident={
            "run_id": run_id,
            "input_file": "wazuh-indexer",
            "status": "DETECTED",
            "title": f"Wazuh alert triage: {ts}",
            "reported_at": now_iso(),
            "source": "wazuh",
            "wazuh_agent": result.agent,
            "window_start": result.window_start,
            "window_end": result.window_end,
        },
        source="wazuh", raw_input_path=result.raw_path)


def report_wazuh_result(args, result, run_id: str, ts: str, output_dir: Path,
                        incident: dict, source: str, raw_input_path: Optional[str]) -> None:
    """Reporting tail shared by a live Wazuh run and a replayed Wazuh export.

    Both paths deliberately share this code so a replayed export produces exactly
    the same report shape, grounding and artifacts as a live run.
    """
    store = result.store
    detections = result.detections
    correlations = result.correlations
    raw_events = list(result.documents)
    incident = apply_simulation_to_incident(incident, raw_events)

    # --- artifacts that the offline path already produces -------------------
    norm_dir = output_dir / "normalized"
    norm_dir.mkdir(parents=True, exist_ok=True)
    norm_path = norm_dir / f"{ts}_normalized.jsonl"
    write_jsonl([n.as_dict() for n in result.normalized], norm_path)
    evidence_path = output_dir / f"{ts}_evidence.jsonl"
    store.save(evidence_path)
    det_path = output_dir / f"{ts}_detections.jsonl"
    write_jsonl([d.to_dict() for d in detections], det_path)
    corr_path = output_dir / f"{ts}_correlations.jsonl"
    write_jsonl([c.to_dict() for c in correlations], corr_path)
    audit({"run_id": run_id, "stage": "evidence", "status": "ok", "count": len(store),
           "output": str(evidence_path), "at": now_iso()})

    # --- enrichment sees an IOC-only view; internal context never leaves ---
    enriched_events: list = []
    if not args.skip_enrich:
        ioc_view = build_ioc_only_view(raw_events)
        cache = Cache(os.path.join(output_dir, ".enrich_cache"), ttl=args.cache_ttl)
        providers = make_providers([p.strip().lower() for p in args.providers.split(",")], cache)
        enriched_events = run_enrichment(ioc_view, providers,
                                         argparse.Namespace(delay=0.0, providers=args.providers),
                                         cache, annotate=True)
        enriched_path = output_dir / f"{ts}_enriched.jsonl"
        write_jsonl(enriched_events, enriched_path)
        audit({"run_id": run_id, "stage": "enrichment", "status": "ok",
               "output": str(enriched_path), "at": now_iso()})

    ioc_analyses = build_ioc_report(store.items(), enriched_events)
    ioc_path = output_dir / f"{ts}_iocs.jsonl"
    write_jsonl([i.to_dict() for i in ioc_analyses], ioc_path)

    # --- verified ATT&CK, confidence, severity -----------------------------
    mapping = build_verified_mappings(store, detections, correlations)
    techniques = [t.to_dict() for t in mapping.techniques]
    unmapped = [t.to_dict() for t in mapping.not_confidently_mapped]

    confidence_rows = []
    for c in correlations:
        a = assess_correlation_confidence(c, store, ioc_analyses, detections)
        row = a.to_dict()
        row["target"] = f"{c.correlation_id} {c.correlation_name}"
        row["correlation_id"] = c.correlation_id
        confidence_rows.append(row)

    rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    overall_confidence = "LOW"
    if confidence_rows:
        overall_confidence = max(confidence_rows,
                                 key=lambda r: rank.get(r.get("confidence"), 1)).get("confidence")

    sev_factors = build_severity_factors(detections, correlations, overall_confidence, store)
    severity = assess_severity(sev_factors, confidence=overall_confidence)
    unknowns = _collect_unknowns(store, correlations, confidence_rows)

    bundle = ReportBundle(
        incident=incident,
        evidence=[e.as_dict() for e in store.items()],
        detections=[d.to_dict() for d in detections],
        correlations=[c.to_dict() for c in correlations],
        iocs=[i.to_dict() for i in ioc_analyses],
        attack_techniques=techniques,
        not_confidently_mapped=unmapped,
        confidence=confidence_rows,
        severity=severity.to_dict(),
        analyst_review=default_analyst_review(),
        unknowns=unknowns,
        simulation=incident.get("simulation") or {},
        raw_input_path=raw_input_path,
    )

    ollama_online = detect_ollama()
    if args.offline or not ollama_online:
        if not ollama_online and not args.offline:
            logger.info("Ollama not reachable at %s - using deterministic explanation.", OLLAMA_BASE_URL)
        bundle.ai_explanation = generate_ai_explanation(ai_input(bundle), model=args.model, offline=True)
    else:
        bundle.ai_explanation = generate_ai_explanation(ai_input(bundle), model=args.model, offline=False)

    report = build_report(bundle)
    report_path = output_dir / f"{ts}_report.json"
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)

    analyst_path = output_dir / f"{ts}_analyst_review.json"
    with open(analyst_path, "w", encoding="utf-8") as fh:
        json.dump(bundle.analyst_review, fh, indent=2, default=str)

    md_text = build_markdown(report, _flatten_enrichment(enriched_events))
    md_path = output_dir / f"{ts}_report.md"
    md_path.write_text(md_text, encoding="utf-8")

    pdf_title = f"AI SOC Lab Wazuh Report - {ts}"
    if incident.get("data_provenance") == SIMULATED_PROVENANCE:
        pdf_title = f"[SIMULATED] {pdf_title}"
    pdf_path = write_pdf(md_text, output_dir / f"{ts}_report.pdf",
                         pdf_title, enabled=not args.no_pdf)
    if pdf_path is not None:
        pdf_path = str(pdf_path)

    audit({"run_id": run_id, "stage": "pipeline", "status": "complete", "source": source,
           "files": {"raw": raw_input_path, "normalized": str(norm_path),
                     "evidence": str(evidence_path), "detections": str(det_path),
                     "correlations": str(corr_path), "iocs": str(ioc_path),
                     "report": str(report_path), "markdown": str(md_path),
                     "pdf": str(pdf_path)}, "at": now_iso()})

    from wazuh_pipeline import summarize
    print(summarize(result))
    provenance = incident.get("data_provenance")
    if provenance:
        suffix = (" (fabricated test events - not real telemetry)"
                  if provenance == SIMULATED_PROVENANCE else "")
        print(f"  data provenance     : {provenance}{suffix}")
    print(f"  iocs analyzed       : {len(ioc_analyses)} "
          f"({sum(1 for i in ioc_analyses if i.ti_malicious)} flagged by threat intel)")
    print(f"  attack techniques   : {len(techniques)} mapped, {len(unmapped)} not confidently mapped")
    print(f"  overall confidence  : {overall_confidence}")
    print(f"  severity            : {severity.severity} (score={severity.score:.1f})")
    print("  incident status     : DETECTED (human analyst review required)")
    print("-" * 72)
    print(f"  normalized  : {norm_path}")
    print(f"  evidence    : {evidence_path}")
    print(f"  report json : {report_path}")
    print(f"  markdown    : {md_path}")
    print(f"  pdf         : {pdf_path}")
    print(f"  audit       : {AUDIT_TRAIL}")
    print("=" * 72)


def replay_wazuh_export(args, documents: list, input_path: Path) -> None:
    """Analyze a captured Wazuh export already on disk - no Indexer, no credentials.

    A JSONL export taken from a Wazuh server (or from ``data/raw/wazuh/``) can be
    replayed through exactly the Wazuh evidence, detection, correlation and
    reporting stages, which makes the pipeline reproducible without a deployment.
    """
    from wazuh_pipeline import WazuhRunConfig, analyze_wazuh_documents

    run_id = f"wazuh-replay-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    ts = run_id
    config = WazuhRunConfig(minutes=args.minutes, agent_id=args.agent_id,
                            event_id=args.event_id, level=args.level,
                            dry_run=args.dry_run,
                            correlation_window_minutes=args.corr_window,
                            min_failures=args.min_failures)
    result = analyze_wazuh_documents(documents, run_id=run_id, config=config)
    result.raw_path = str(input_path)

    # Report the window the export actually covers, not the current clock.
    stamps = sorted(t for t in (n.timestamp for n in result.normalized) if t)
    if stamps:
        result.window_start, result.window_end = stamps[0], stamps[-1]

    agents = {(d.get("agent") or {}).get("name") for d in documents if d.get("agent")}
    agents.discard(None)
    result.agent = ({"name": agents.pop()} if len(agents) == 1 else
                    {"name": "multiple agents" if agents else "unknown", "id": None})

    audit({"run_id": run_id, "stage": "wazuh_replay", "status": "ok",
           "alerts": len(documents), "raw": str(input_path), "at": now_iso()})

    if args.dry_run:
        from wazuh_pipeline import summarize
        print(summarize(result))
        print("  dry run            : no report, markdown or PDF was generated")
        print("=" * 72)
        return

    output_dir = Path(os.path.abspath(args.output_dir))
    output_dir.mkdir(parents=True, exist_ok=True)
    report_wazuh_result(
        args, result, run_id, ts, output_dir,
        incident={
            "run_id": run_id,
            "input_file": str(input_path),
            "status": "DETECTED",
            "title": f"Wazuh export replay: {input_path.name}",
            "reported_at": now_iso(),
            "source": "wazuh-replay",
            "wazuh_agent": result.agent,
            "window_start": result.window_start,
            "window_end": result.window_end,
        },
        source="wazuh-replay", raw_input_path=str(input_path))


def _collect_unknowns(store, correlations, confidence_rows) -> list[str]:
    unknowns: list[str] = []
    if not any(e.timestamp for e in store):
        unknowns.append("precise timestamps are not present in the telemetry; the timeline is "
                        "ordered by narrative sequence, not clock time")
    for c in correlations:
        for u in c.metadata.get("unknowns", []):
            item = f"{c.correlation_id}: {u}"
            if item not in unknowns:
                unknowns.append(item)
    missing_process = [e.evidence_id for e in store if not e.process and not e.command_line]
    if missing_process:
        unknowns.append(f"no process/command-line attribution for evidence {', '.join(missing_process)}")
    return sorted(set(unknowns))


def _flatten_enrichment(enriched_events) -> dict:
    merged = {"abuseipdb": {}, "virustotal": {}}
    for ev in enriched_events:
        enc = ev.get("enrichment") or {}
        for provider in ("abuseipdb", "virustotal"):
            payloads = enc.get(provider) or {}
            if isinstance(payloads, dict):
                for value, payload in payloads.items():
                    merged[provider][value] = payload
    return merged


if __name__ == "__main__":
    sys.exit(main())

import argparse
import json
import re
from datetime import datetime
from pathlib import Path

MITRE_TECHNIQUE_URL = "https://attack.mitre.org/techniques/{}/"
MITRE_TACTIC_URL = "https://attack.mitre.org/tactics/{}/"
ABUSEIPDB_URL = "https://www.abuseipdb.com/check/{}"
VT_IP_URL = "https://www.virustotal.com/gui/ip-address/{}"
VT_DOMAIN_URL = "https://www.virustotal.com/gui/domain/{}"

TECH_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
EBAD_RE = re.compile(r"\bE\d{3}\b")


def clean_value(value):
    return re.split(r"\s*\(", str(value), maxsplit=1)[0].strip()


def md_link(text, url):
    return f"[{text}]({url})"


def mitre_link(tid):
    return md_link(tid, MITRE_TECHNIQUE_URL.format(tid))


def render_mitre_text(text):
    return TECH_ID_RE.sub(lambda m: mitre_link(m.group(0)), text)


def load_enrichment(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    return json.loads(line).get("enrichment", {})
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    return {}


def _svc(v):
    """Render a severity/badge string."""
    return str(v or "Unknown").upper()


def _h2(lines, title):
    lines += ["", f"## {title}", ""]


# ---------------------------------------------------------------------------
# New structured renderers
# ---------------------------------------------------------------------------
def _render_severity(lines, sev):
    _h2(lines, "3. Severity")
    lines.append(f"**{_svc(sev.get('severity'))}**")
    lines.append(f"- Score: `{sev.get('score', '?')}`  (deterministic, not AI-selected)")
    confidence = sev.get("confidence_applied")
    confidence_value = confidence if confidence in {"LOW", "MEDIUM", "HIGH"} else "Not available"
    lines.append(f"- Confidence applied: `{confidence_value}` (deterministic assessment)")
    factors = sev.get("factors") or []
    counted = [f for f in factors if f.get("counted")]
    if counted:
        lines += ["", "**Responsible factors:**"]
        for f in counted:
            lines.append(f"- {f.get('label')} (+{f.get('weight', 0)})")
    lines.append("")


def _render_assets(lines, assets, enrichment):
    _h2(lines, "4. Affected Assets")
    ips = assets.get("IPs", [])
    users = assets.get("users", [])
    hosts = assets.get("hosts", [])
    domains = assets.get("domains", [])
    if ips:
        abuse = enrichment.get("abuseipdb", {})
        vt = enrichment.get("virustotal", {})
        lines.append("| Type | Value | AbuseIPDB | VirusTotal | Notes |")
        lines.append("|------|-------|-----------|------------|-------|")
        for ip in ips:
            a = abuse.get(ip, {})
            v = vt.get(ip, {})
            if a or v:
                abuse_score = a.get("abuseConfidenceScore", "?")
                abuse_link = md_link(str(abuse_score) + "%", ABUSEIPDB_URL.format(ip))
                vt_mal = v.get("stats", {}).get("malicious", "?")
                vt_link = md_link(str(vt_mal) + " engines", VT_IP_URL.format(ip))
                notes = ", ".join(filter(None, [a.get("countryCode"), "TOR Exit" if a.get("isTor") else "", a.get("isp")]))
                lines.append(f"| IP | `{ip}` | {abuse_link} | {vt_link} | {notes or '-'} |")
            else:
                lines.append(f"| IP | `{ip}` | - | - | - |")
        lines.append("")
    if hosts:
        lines.append(f"**Hosts:** " + ", ".join(f"`{h}`" for h in hosts))
        lines.append("")
    if users:
        lines.append(f"**Users:** " + ", ".join(f"`{u}`" for u in users))
        lines.append("")
    if domains:
        lines.append(f"**Domains:** " + ", ".join(
            f"{md_link(clean_value(d), VT_DOMAIN_URL.format(clean_value(d)))}" for d in domains))
        lines.append("")
    lines.append("*Assets above are derived from evidence only.*")
    lines.append("")


def _render_evidence_summary(lines, summary):
    _h2(lines, "5. Evidence Summary")
    if not summary:
        lines.append("No evidence recorded.")
        lines.append("")
        return
    lines.append("| ID | Timestamp | Event Type | Log Source | Source | Destination | User | Process |")
    lines.append("|----|-----------|------------|------------|--------|-------------|------|---------|")
    for row in summary:
        lines.append(
            f"| `{row.get('evidence_id')}` | {row.get('timestamp') or '-'} | {row.get('event_type') or '-'} "
            f"| {row.get('log_source') or '-'} | {row.get('source_ip') or '-'} | {row.get('destination_ip') or '-'} "
            f"| {row.get('username') or '-'} | {row.get('process') or '-'} |"
        )
    lines.append("")


def _render_detections(lines, detections):
    _h2(lines, "6. Detection Findings")
    if not detections:
        lines.append("No detections were triggered.")
        lines.append("")
        return
    for d in detections:
        ev = ", ".join(f"`{e}`" for e in d.get("evidence_ids", []))
        lines.append(f"**{d.get('detection_id')} — {d.get('detection_name')}** "
                     f"[{_svc(d.get('status'))} | conf `{d.get('confidence')}` | sev-candidate `{d.get('severity_candidate')}`]")
        lines.append(f"- Evidence: {ev}")
        lines.append(f"- Explanation: {d.get('explanation')}")
        lines.append("")


def _render_correlations(lines, correlations):
    _h2(lines, "7. Correlation Findings")
    if not correlations:
        lines.append("No correlations were produced.")
        lines.append("")
        return
    for c in correlations:
        ev = ", ".join(f"`{e}`" for e in c.get("evidence_ids", []))
        dets = ", ".join(f"`{d}`" for d in c.get("related_detections", []))
        lines.append(f"**{c.get('correlation_id')} — {c.get('correlation_name')}** [conf `{c.get('confidence')}`]")
        lines.append(f"- Evidence: {ev}")
        lines.append(f"- Related detections: {dets}")
        lines.append(f"- Conclusion: {c.get('conclusion')}")
        lines.append(f"- Reasoning: {c.get('reasoning')}")
        lines.append("")


def _render_timeline(lines, timeline):
    _h2(lines, "8. Attack Timeline")
    if not timeline:
        lines.append("No timeline available (no evidence timestamps in telemetry).")
        lines.append("")
        return
    lines.append("| Timestamp | Event | Evidence ID | Log Source | Interpretation | Confidence |")
    lines.append("|-----------|-------|-------------|------------|----------------|------------|")
    for t in timeline:
        ts = t.get("timestamp") or "Not available in telemetry"
        ev = str(t.get("event") or "")
        lines.append(f"| {ts} | {ev} | `{t.get('evidence_id')}` | {t.get('log_source') or '-'} "
                     f"| {t.get('interpretation') or '-'} | {t.get('confidence') or '-'} |")
    lines.append("")


def _ti_verdict(ioc: dict) -> str:
    """Render the TI verdict without turning "no data" into "clean".

    ``ti_malicious`` is only meaningful once a provider actually answered. When
    none did, the honest rendering is ``NOT_AVAILABLE``; printing ``no`` there
    would claim an all-clear that was never established.
    """
    if ioc.get("ti_malicious"):
        return "YES"
    if ioc.get("ti_available"):
        return "no"
    return "NOT_AVAILABLE"


def _render_iocs(lines, iocs):
    _h2(lines, "9. IOC Analysis")
    if not iocs:
        lines.append("No IOCs extracted from telemetry.")
        lines.append("")
        return
    lines.append("| ID | Classification | Type | Value | TI Malicious | Internal Evidence | Status |")
    lines.append("|----|----------------|------|-------|--------------|-------------------|--------|")
    for i in iocs:
        ev = ", ".join(f"`{e}`" for e in i.get("internal_evidence", []))
        classification = i.get("classification", "threat_indicator")
        label = "Observed entity" if classification != "threat_indicator" else "Threat indicator"
        lines.append(f"| `{i.get('ioc_id')}` | {label} | {i.get('ioc_type')} | `{i.get('value')}` "
                     f"| {_ti_verdict(i)} | {ev} | {i.get('status')} |")
    lines.append("")
    if any(i.get("status") == "internal_observed_no_ti" for i in iocs):
        lines.append("`NOT_AVAILABLE` means no threat-intelligence provider was "
                     "configured or reachable, so no reputation verdict was "
                     "obtained. Absence of a verdict is **not** a clean verdict: "
                     "these indicators are neither confirmed benign nor confirmed "
                     "malicious.")
        lines.append("")
    for i in iocs:
        classification = i.get("classification", "threat_indicator")
        label = "Observed entity" if classification != "threat_indicator" else "Threat indicator"
        lines.append(f"- **{i.get('value')}** ({label}; {i.get('ioc_type')}): {i.get('note')}")
        lines.append(f"  - Recommendation: {i.get('recommendation')}")
    lines.append("")


def _render_threat_intel(lines, ti):
    _h2(lines, "10. Threat Intelligence")
    if not isinstance(ti, dict):
        return
    lines.append(f"- IOCs flagged in threat intelligence: **{ti.get('flagged_in_threat_intel', 0)}**")
    lines.append(f"- IOCs observed internally: **{ti.get('observed_internal', 0)}**")
    lines.append("")
    lines.append(ti.get("statement", ""))
    lines.append("")


def _render_mitre(lines, mitre):
    _h2(lines, "11. MITRE ATT&CK Mapping")
    techniques = mitre.get("techniques", [])
    if techniques:
        lines.append("| Technique ID | Technique | Tactic | Confidence | Evidence | Reason |")
        lines.append("|--------------|-----------|--------|------------|----------|--------|")
        for t in techniques:
            ev = ", ".join(f"`{e}`" for e in t.get("evidence_ids", []))
            lines.append(f"| {mitre_link(t.get('technique_id', ''))} | {t.get('technique_name')} "
                         f"| {t.get('tactic')} | {t.get('confidence')} | {ev} | {t.get('mapping_reason', '')[:70]} |")
        lines.append("")
    else:
        lines.append("No techniques confidently mapped.")
        lines.append("")
    unmapped = mitre.get("not_confidently_mapped", [])
    if unmapped:
        lines.append("**Considered but NOT confidently mapped (insufficient evidence):**")
        for t in unmapped:
            lines.append(f"- {mitre_link(t.get('technique_id', ''))} — {t.get('technique_name')}: {t.get('mapping_reason')}")
        lines.append("")
    lines.append(mitre.get("note", ""))
    lines.append("")


def _render_confidence(lines, confidence):
    _h2(lines, "12. Confidence Assessment")
    if not confidence:
        lines.append("Confidence assessment: Not available. The deterministic pipeline did not produce a confidence value.")
        lines.append("")
        return
    for c in confidence:
        target = c.get("target", c.get("correlation_id", "overall"))
        lines.append(f"**{target}** → `{c.get('confidence')}` (score {c.get('score')})")
        for r in c.get("reasons", []):
            lines.append(f"- {r}")
        if c.get("unknowns"):
            lines.append(f"  - _Unknown: {'; '.join(c['unknowns'])}_")
        lines.append("")


def _render_impact(lines, impact):
    _h2(lines, "13. Impact Assessment")
    lines.append(str(impact.get("explanation", impact.get("status", "Not available in telemetry."))))
    lines.append("")


def _render_recommended_actions(lines, actions):
    _h2(lines, "14. Recommended Actions")
    if not isinstance(actions, dict):
        return
    for category, items in actions.items():
        if category.startswith("."):
            continue
        title = category.replace("_", " ").title()
        if not items:
            continue
        lines.append(f"### {title}")
        lines.append("")
        for item in items:
            lines.append(f"- {item}")
        lines.append("")


def _render_unknowns(lines, unknowns):
    _h2(lines, "15. Unknowns / Limitations")
    if not unknowns:
        lines.append("No explicit unknowns recorded.")
        lines.append("")
        return
    for u in unknowns:
        lines.append(f"- {u}")
    lines.append("")


def _render_analyst_review(lines, review):
    _h2(lines, "16. Analyst Review")
    if not isinstance(review, dict):
        review = {}
    lines.append(f"- **Analyst required:** {'YES' if review.get('analyst_required', True) else 'no'}")
    lines.append(f"- **Review status:** `{review.get('review_status', 'PENDING')}`")
    lines.append(f"- **Analyst notes:** {review.get('analyst_notes') or '_(pending)_'}")
    lines.append(f"- **Final disposition:** {review.get('final_disposition') or '_(pending)_'}")
    instr = review.get("instructions")
    if instr:
        lines.append("")
        lines.append(f"> {instr}")
    lines.append("")


# ---------------------------------------------------------------------------
# Main builder (new structure first, legacy fallback when absent)
# ---------------------------------------------------------------------------
def build_markdown(report, enrichment=None):
    enrichment = enrichment or {}
    lines = []
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sev = (report.get("severity") or {}).get("severity", "Unknown")
    status = report.get("incident_status", "DETECTED")

    lines.append("# AI SOC Lab — Incident Report")
    lines.append("")
    simulation = report.get("simulation") or {}
    provenance = report.get("data_provenance")
    if simulation.get("all_simulated") or provenance == "SIMULATED":
        scenarios = ", ".join(
            f"{s.get('scenario_id')}: {s.get('scenario_name')}"
            for s in simulation.get("scenarios", []) if s.get("scenario_id")
        )
        lines.append("> **SIMULATED DATASET — NOT REAL TELEMETRY.** Every event in this "
                     "report was fabricated for pipeline validation. It does not describe "
                     "an actual security incident.")
        if scenarios:
            lines.append(f"> Scenarios: {scenarios}.")
        if simulation.get("disclaimer"):
            lines.append(f"> {simulation['disclaimer']}")
        lines.append("")
    elif provenance == "MIXED_SIMULATED_AND_REAL":
        lines.append("> **MIXED PROVENANCE.** This report combines simulated events with "
                     "non-simulated input. Synthetic events are marked in the evidence metadata.")
        lines.append("")
    elif provenance == "REAL_WAZUH_TELEMETRY":
        lines.append("> **Data provenance: REAL WAZUH TELEMETRY.** The events come from a "
                     "captured Wazuh alert export analyzed without modification.")
        lines.append("")
    lines.append(f"> **Severity:** `{_svc(sev)}` | **Status:** `{_svc(status)}` | **Generated:** {generated}")
    if provenance:
        lines.append(f"> **Data provenance:** `{provenance}`")
    lines.append("")
    lines.append("---")
    lines.append("")

    # 1. Executive summary
    _h2(lines, "1. Executive Summary")
    lines.append(str(report.get("executive_summary") or report.get("incident_overview", {}).get("summary", "")))
    lines.append("")

    # 2. Incident status
    _h2(lines, "2. Incident Status")
    incident = report.get("incident", {})
    lines.append(f"`{status if status not in (None, '') else incident.get('status', 'DETECTED')}`")
    if incident:
        lines.append(f"- Reported at: {incident.get('reported_at', '-')}")
        lines.append(f"- Title: {incident.get('title', '-')}")
    lines.append(
        "**The pipeline does not auto-confirm incidents. A human analyst must set the final disposition.**"
    )
    lines.append("")

    # Structured sections -------------------------------------------------
    if "severity" in report and isinstance(report.get("severity"), dict):
        _render_severity(lines, report["severity"])
    if "affected_assets" in report:
        _render_assets(lines, report["affected_assets"], enrichment)
    if "evidence_summary" in report:
        _render_evidence_summary(lines, report["evidence_summary"])
    if "detection_findings" in report:
        _render_detections(lines, report["detection_findings"])
    if "correlation_findings" in report:
        _render_correlations(lines, report["correlation_findings"])
    if "attack_timeline" in report:
        _render_timeline(lines, report["attack_timeline"])
    if "ioc_analysis" in report:
        _render_iocs(lines, report["ioc_analysis"])
    if "threat_intelligence" in report:
        _render_threat_intel(lines, report["threat_intelligence"])
    if "mitre_attack" in report:
        _render_mitre(lines, report["mitre_attack"])
    if "confidence_assessment" in report:
        _render_confidence(lines, report["confidence_assessment"])
    if "impact_assessment" in report:
        _render_impact(lines, report["impact_assessment"])
    if "recommended_actions" in report:
        _render_recommended_actions(lines, report["recommended_actions"])
    if "unknowns_limitations" in report:
        _render_unknowns(lines, report["unknowns_limitations"])
    if "ai_explanation" in report and report["ai_explanation"].get("summary"):
        _h2(lines, "AI Explanation (advisory)")
        ai = report["ai_explanation"]
        lines.append(str(ai.get("summary")))
        lines.append("")
        if ai.get("key_points"):
            lines.append("**Key points:**")
            for kp in ai["key_points"]:
                lines.append(f"- {kp}")
            lines.append("")
        lines.append(f"*Mode: {ai.get('status', '?')} | AI text is explanatory only and never adds facts.*")
        lines.append("")
    if "analyst_review" in report:
        _render_analyst_review(lines, report["analyst_review"])

    # ---- legacy fallback for pre-existing report formats ------------------
    if not any(k in report for k in ("evidence_summary", "detection_findings")):
        _render_legacy(lines, report, enrichment)

    lines.append("---")
    lines.append("")
    lines.append("*Report generated by AI SOC Lab — Evidence-First Incident Response Pipeline*")
    lines.append("")
    return "\n".join(lines)


def _render_legacy(lines, report, enrichment):
    """Best-effort rendering of the original AI report layout."""
    overview = report.get("incident_overview")
    if overview:
        _h2(lines, "Incident Overview")
        lines.append(str(overview.get("summary", overview)))
        lines.append("")

    assets = report.get("affected_assets")
    if assets:
        _h2(lines, "Affected Assets")
        ips = assets.get("IPs", assets.get("ips", []))
        users = assets.get("users", [])
        domains = assets.get("domains", [])
        if ips:
            lines.append("| Type | Value | AbuseIPDB | VirusTotal | Notes |")
            lines.append("|------|-------|-----------|------------|-------|")
            abuse = enrichment.get("abuseipdb", {})
            vt = enrichment.get("virustotal", {})
            for raw_ip in ips:
                ip = clean_value(raw_ip)
                a = abuse.get(ip, {})
                v = vt.get(ip, {})
                abuse_score = a.get("abuseConfidenceScore", "?")
                vt_mal = v.get("stats", {}).get("malicious", "?")
                lines.append(
                    f"| IP | `{ip}` | {md_link(str(abuse_score)+'%', ABUSEIPDB_URL.format(ip))} "
                    f"| {md_link(str(vt_mal)+' engines', VT_IP_URL.format(ip))} | - |")
            lines.append("")
        if users:
            lines.append("**Users:** " + ", ".join(f"`{u}`" for u in users))
            lines.append("")
        if domains:
            lines.append("**Domains:** " + ", ".join(
                f"{md_link(clean_value(d), VT_DOMAIN_URL.format(clean_value(d)))}" for d in domains))
            lines.append("")

    timeline = report.get("timeline")
    if timeline:
        _h2(lines, "Attack Timeline")
        events = timeline.get("events", []) if isinstance(timeline, dict) else timeline or []
        for i, ev in enumerate(events, 1):
            if isinstance(ev, dict):
                t = ev.get("time", ev.get("Time", ""))
                d = ev.get("description", ev.get("event", ev.get("event_type", str(ev))))
            else:
                t, d = "", str(ev)
            lines.append(f"**Step {i}:** {d}")
            lines.append("")

    threat = report.get("threat_analysis")
    if threat:
        _h2(lines, "Threat Analysis")
        iocs = threat.get("indicators_of_compromise") or threat.get("IOCs") or threat.get("iocs") or []
        for ioc in iocs:
            if isinstance(ioc, dict):
                val = ioc.get("IP", ioc.get("domain", ioc.get("hash", ioc.get("value", ""))))
                desc = ioc.get("description", "")
                val = clean_value(val)
            else:
                val = clean_value(ioc)
                desc = ""
            link = ""
            if re.match(r"\d+\.\d+\.\d+\.\d+", val):
                link = md_link("AbuseIPDB", ABUSEIPDB_URL.format(val))
            elif val and "." in val and not val.startswith("http"):
                link = md_link("VirusTotal", VT_DOMAIN_URL.format(val))
            lines.append("- " + " — ".join(filter(None, [f"`{val}`", link, f"({desc})" if desc else ""])))
        lines.append("")
        techs = threat.get("attack_techniques", threat.get("Attack Techniques", []))
        for t in techs:
            if isinstance(t, dict):
                tid = t.get("mitre_id", t.get("technique_id", ""))
                name = t.get("name", t.get("technique_name", ""))
            else:
                m = TECH_ID_RE.search(str(t))
                tid = m.group(0) if m else ""
                name = clean_value(TECH_ID_RE.sub("", str(t)).strip(" -:"))
            if tid:
                lines.append(f"- {mitre_link(tid)} {name}")
        lines.append("")

    risk = report.get("risk_assessment")
    if risk:
        _h2(lines, "Risk Assessment")
        sev = risk.get("severity", risk.get("Severity", "Unknown"))
        lines.append(f"**{_svc(sev)}**")
        lines.append("")

    actions = report.get("recommended_actions")
    if actions:
        _h2(lines, "Recommended Actions")
        if isinstance(actions, dict):
            for category, items in actions.items():
                if category.startswith("."):
                    continue
                lines.append(f"### {category.replace('_', ' ').title()}")
                for item in items or []:
                    lines.append(f"- {item}")
                lines.append("")
        elif isinstance(actions, list):
            for item in actions:
                lines.append(f"- {item}")
            lines.append("")


def main():
    parser = argparse.ArgumentParser(
        description="Convert AI SOC incident report JSON to clean Markdown.")
    parser.add_argument("--input", required=True,
                        help="Path to the incident report JSON.")
    parser.add_argument("--enrichment", default=None,
                        help="Optional path to enriched JSONL for IOC intel links.")
    parser.add_argument("--output", required=True,
                        help="Path to write the Markdown output.")
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Input file not found: {input_path}")
        return 2

    try:
        with open(input_path, "r", encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Failed to read JSON report: {exc}")
        return 2

    if not isinstance(report, dict):
        print("Report JSON must contain a single JSON object.")
        return 2

    enrichment = {}
    if args.enrichment:
        enrichment = load_enrichment(args.enrichment)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        md = build_markdown(report, enrichment)
        output_path.write_text(md, encoding="utf-8")
    except Exception as exc:
        print(f"Failed to generate Markdown: {exc}")
        return 1

    print(f"Markdown saved: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

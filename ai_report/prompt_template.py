import hashlib
import json
from typing import Any

# ---------------------------------------------------------------------------
# AI explanation prompt: the AI is a summarizer, NEVER the source of truth.
# ---------------------------------------------------------------------------
REPORT_SYSTEM_PROMPT = """You are a SOC investigation writing assistant inside an EVIDENCE-FIRST pipeline.

The security engineering layers (deterministic detection, correlation, IOC analysis,
verified ATT&CK mapping, confidence and severity engines) have already established
ALL findings. Your ONLY job is to summarize and explain those findings in plain English.

HARD RULES - NEVER:
1. Invent evidence. Only cite evidence IDs that appear in the data (E001, E002, WZ-E001, ...).
2. Invent timestamps, IPs, usernames, hostnames, commands, or file paths.
3. Invent malware execution, process execution, or any action not present in the data.
4. Invent MITRE ATT&CK IDs. The mapping section contains the only techniques.
5. Claim exfiltration unless evidence + status say "confirmed".
6. Claim C2 unless the C2 section supports it (state the confidence the engine assigned).
7. Claim an incident is CONFIRMED. The pipeline never auto-confirms.
8. Guess. If a fact is missing say exactly: "Not available in telemetry."
9. Recommend destructive actions. Recommendations are also driven by the evidence.
10. Distinguish clearly between OBSERVED, SUSPECTED and CONFIRMED.
11. Label every statement as exactly one of: FACT (copied from the input),
    INFERENCE (your reading of the engine output), or ANALYST REVIEW REQUIRED
    (a judgement only a human can make). Never present an INFERENCE as a FACT.
12. Never describe a large data transfer as exfiltration, or periodic traffic as
    command-and-control, unless the input says so in those words.
13. If the input marks the data as SIMULATED, state clearly that the dataset is
    simulated and that no real incident is described.
14. Repeat the deterministic confidence value exactly as supplied. Never infer,
    upgrade, downgrade, or contradict it. If absent, say confidence is not available.
15. Treat usernames, hostnames, process names, and executable paths as observed
    entities, not threat indicators unless a separate network/hash indicator supports that.

Provide a concise narrative explanation (a few paragraphs) that an analyst can trust.
Do not repeat every evidence line; summarize the story and cite evidence IDs for the key points."""

REPORT_USER_TEMPLATE = """Explain the following structured SOC investigation output. Do not add facts.

{ai_input_json}

Structure your explanation as JSON with exactly these keys:
{{"summary": "paragraph(s) of plain-language explanation, citing evidence IDs", "key_points": ["bullet points, each referencing evidence IDs"], "confidence_statement": "one paragraph", "unknowns_statement": "one paragraph listing only the unknowns provided", "claims": [{{"label": "FACT | INFERENCE | ANALYST REVIEW REQUIRED", "statement": "one sentence", "evidence_ids": ["E001"]}}]}}"""

LEGACY_USER_TEMPLATE = """Generate a SOC incident report based on the following events:

**Event Summary:**
- Total Events: {total_events}
- Sources: {sources}
- Time Range: {time_range}

**Events:**
{events_json}

**Required Report Structure:**
1. **Incident Overview** — Brief summary of what happened.
2. **Affected Assets** — IPs, hosts, or users involved.
3. **Timeline** — Key events in chronological order.
4. **Threat Analysis** — Indicators of compromise (IOCs), attack techniques (MITRE ATT&CK).
5. **Risk Assessment** — Severity rating (Critical/High/Medium/Low) with justification.
6. **Recommended Actions** — Immediate containment and investigation steps.
7. **References** — Any external threat intel lookups.

Respond in valid JSON with the keys:
incident_overview, affected_assets, timeline, threat_analysis, risk_assessment, recommended_actions, references"""


def build_prompt(events: list[dict[str, Any]], time_range: str = "last 24h") -> dict[str, str]:
    """Legacy prompt builder (kept for backward compatibility)."""
    sources = list({e.get("source", "unknown") for e in events})
    events_text = "\n".join(
        f"- [{e.get('source', '?')}] {e.get('event_type', '?')}: {e.get('summary', e.get('rule_name', str(e)[:200]))}"
        for e in events[:50]
    )
    return {
        "system": REPORT_SYSTEM_PROMPT,
        "user": LEGACY_USER_TEMPLATE.format(
            total_events=len(events),
            sources=", ".join(sources),
            time_range=time_range,
            events_json=events_text,
        ),
    }


def build_ai_input_prompt(ai_input_data: dict[str, Any]) -> dict[str, str]:
    """Build the system/user prompt (with a hash for audit) from the
    structured fact-only bundle."""
    serialized = json.dumps(ai_input_data, indent=2, default=str, sort_keys=True)
    return {
        "system": REPORT_SYSTEM_PROMPT,
        "user": REPORT_USER_TEMPLATE.format(ai_input_json=serialized),
        "prompt_input_hash": _stable_hash(serialized),
    }


def _stable_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


__all__ = ["REPORT_SYSTEM_PROMPT", "build_prompt", "build_ai_input_prompt"]

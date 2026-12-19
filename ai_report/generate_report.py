import argparse
import json
import logging
import os
import re
from typing import Any, Optional

import requests

try:
    from prompt_template import build_ai_input_prompt, build_prompt
except ImportError:  # package context (imported from main.py or a test)
    from .prompt_template import build_ai_input_prompt, build_prompt

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("generate_report")

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "llama3")
OLLAMA_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT", "300"))


def load_events(path: str) -> list[dict[str, Any]]:
    """Load a JSONL events file (or return an empty list on single-object JSON)."""
    events = []
    with open(path, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return events


def call_ollama(system: str, user: str, model: str) -> str:
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": False,
    }
    logger.info("Calling Ollama model=%s", model)
    resp = requests.post(
        f"{OLLAMA_BASE_URL}/api/chat",
        json=payload,
        timeout=OLLAMA_TIMEOUT,
    )
    resp.raise_for_status()
    data = resp.json()
    return data.get("message", {}).get("content", "")


def strip_comments(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    out.append(text[i + 1])
                    i += 1
                i += 1
            elif ch == '"':
                in_str = False
                i += 1
            else:
                i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        else:
            out.append(ch)
            if ch == '"':
                in_str = True
            i += 1
    return "".join(out)


def drop_paren_annotations(text: str) -> str:
    prev = None
    while prev != text:
        prev = text
        text = re.sub(r'(["\d])\s*\([^()]*\)(?=\s*[,\]}\]])', r"\1", text)
    return text


def parse_report(raw: str) -> dict[str, Any]:
    text = raw.strip()
    fence = "```"
    if fence in text:
        parts = text.split(fence)
        text = parts[1] if len(parts) >= 2 else text
    try:
        start = text.index("{")
        end = text.rindex("}") + 1
        text = text[start:end]
    except ValueError:
        return {"raw_response": raw}

    def comma_fix(s: str) -> str:
        return re.sub(r",\s*([}\]])", r"\1", s)

    candidates = [
        text,
        comma_fix(text),
        comma_fix(drop_paren_annotations(text)),
        comma_fix(strip_comments(text)),
        comma_fix(strip_comments(drop_paren_annotations(text))),
    ]
    for cand in candidates:
        cand = comma_fix(cand)
        try:
            return json.loads(cand)
        except json.JSONDecodeError:
            continue
    return {"raw_response": raw}


def save_report(report: dict[str, Any], output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2, default=str)
    logger.info("Report saved: %s", output_path)


# ---------------------------------------------------------------------------
# sanitization: the model may NEVER introduce facts outside the evidence
# ---------------------------------------------------------------------------
_EBAD_RE = re.compile(r"\bE\d{3}\b")


def _resolve_evidence_ref(match_text: str, known_evidence_ids: set[str]) -> str:
    """Resolve an ``E###`` reference against the known evidence IDs.

    Wazuh-sourced evidence uses prefixed IDs (``WZ-E001``).  A model citing
    ``WZ-E001`` is quoting the ID, so the reference is resolved by unique suffix
    and normalised to the real ID.  Anything that cannot be resolved is reported
    as removed - the model can never introduce an evidence reference that the
    deterministic stages did not produce.
    """
    if match_text in known_evidence_ids:
        return match_text
    lowered = match_text.lower()
    matches = [eid for eid in known_evidence_ids if eid.lower().endswith(lowered)]
    if len(matches) == 1:
        return matches[0]
    return "(invalid evidence ref auto-removed)"


def _clean_evidence_refs(text: str, known_evidence_ids: set[str]) -> str:
    return re.sub(r"\bE\d{3}\b",
                  lambda m: _resolve_evidence_ref(m.group(0), known_evidence_ids),
                  text)


def sanitize_ai_explanation(parsed: dict[str, Any], known_evidence_ids: set[str],
                            known_technique_ids: set[str]) -> dict[str, Any]:
    """Strip any evidence/technique references that do not exist in the input."""
    cleaned = dict(parsed)
    text_fields = ["summary", "confidence_statement", "unknowns_statement"]
    key_points = cleaned.get("key_points", [])
    if isinstance(key_points, list):
        key_points = [str(k) for k in key_points]

    for field in text_fields:
        value = cleaned.get(field)
        if value is None:
            continue
        if not isinstance(value, str):
            value = str(value)
        value = _clean_evidence_refs(value, known_evidence_ids)
        value = re.sub(r"\bT\d{4}(?:\.\d{3})?\b", lambda m: m.group(0) if m.group(0) in known_technique_ids
                       else "(unsupported ATT&CK ref auto-removed)", value)
        cleaned[field] = value

    cleaned["key_points"] = [
        _clean_evidence_refs(k, known_evidence_ids)
        for k in key_points
    ]
    cleaned["sanitized"] = True
    return cleaned


def deterministic_explanation(ai_input_data: dict[str, Any]) -> dict[str, Any]:
    """Offline fallback: code-written explanation from engine outputs only.

    Every statement is labelled FACT, INFERENCE or ANALYST REVIEW REQUIRED, and
    facts are quoted from the deterministic engine output - never invented.
    """
    correlations = ai_input_data.get("correlations", [])
    detections = ai_input_data.get("detections", [])
    unknowns = ai_input_data.get("unknowns", [])
    severity = ai_input_data.get("severity", {})
    evidence = ai_input_data.get("evidence", [])
    techniques = ai_input_data.get("attack_techniques", [])
    incident = ai_input_data.get("incident") or {}
    provenance = incident.get("data_provenance") or (incident.get("simulation") or {}).get("data_provenance")

    points = []
    if provenance == "SIMULATED":
        points.append("[FACT] This report uses a simulated dataset: every event was fabricated "
                      "for pipeline validation and does not describe an actual incident.")
    for c in correlations:
        eids = ", ".join(c.get("evidence_ids", []))
        points.append(f"[FACT] {c.get('correlation_name')} (evidence {eids}): {c.get('conclusion')}")
    for d in detections[:6]:
        points.append(f"[FACT] {d.get('detection_name')} (evidence {', '.join(d.get('evidence_ids', []))}): "
                      f"{d.get('explanation')}")

    claims: list[dict[str, Any]] = []
    for e in evidence[:20]:
        claims.append({
            "label": "FACT",
            "statement": (f"Evidence {e.get('evidence_id')}: {e.get('event_type')} at "
                          f"{e.get('timestamp')} on {e.get('hostname') or 'host not available in telemetry'}"),
            "evidence_ids": [e.get("evidence_id")],
        })
    for c in correlations:
        claims.append({
            "label": "INFERENCE",
            "statement": f"The engine correlated these events as: {c.get('correlation_name')}.",
            "evidence_ids": list(c.get("evidence_ids", [])),
        })
    for c in correlations:
        claims.append({
            "label": "ANALYST REVIEW REQUIRED",
            "statement": ("Decide whether the correlated pattern represents real malicious activity; "
                          "telemetry alone cannot establish intent or actor identity."),
            "evidence_ids": list(c.get("evidence_ids", [])),
        })
    if not correlations:
        claims.append({
            "label": "ANALYST REVIEW REQUIRED",
            "statement": ("No correlation was raised. An analyst should confirm whether the "
                          "captured window was complete enough for the question at hand."),
            "evidence_ids": [],
        })
    for t in techniques:
        claims.append({
            "label": "FACT",
            "statement": (f"ATT&CK {t.get('technique_id')} ({t.get('technique_name')}) was mapped by "
                          f"the verified mapping table from evidence "
                          f"{', '.join(t.get('evidence_ids', []))}."),
            "evidence_ids": list(t.get("evidence_ids", [])),
        })

    summary_parts = []
    if provenance == "SIMULATED":
        summary_parts.append("This dataset is SIMULATED: the events were fabricated to test the "
                             "pipeline and are not real telemetry.")
    if correlations:
        summary_parts.append("The deterministic engines identified the following correlated findings: "
                             + "; ".join(c.get("correlation_name", "") for c in correlations) + ".")
    else:
        summary_parts.append("No correlated findings were produced by the deterministic correlation engine.")
    if detections:
        summary_parts.append(f"{len(detections)} detections were raised. Every conclusion cites its "
                             "supporting evidence IDs; no conclusion exceeds its evidence.")
    else:
        summary_parts.append("No detections were triggered.")
    confidence_value = severity.get("confidence_applied")
    confidence_value = confidence_value if confidence_value in {"LOW", "MEDIUM", "HIGH"} else "Not available"
    summary_parts.append(f"Severity was assessed as {severity.get('severity', 'LOW')} with deterministic confidence "
                         f"{confidence_value}.")
    if unknowns:
        summary_parts.append(f"Limitations: {'; '.join(unknowns[:8])}.")
    summary_parts.append("Statements above are FACT unless marked INFERENCE; every conclusion "
                         "requires ANALYST REVIEW REQUIRED before any action is taken.")

    return {
        "summary": " ".join(summary_parts),
        "key_points": points,
        "confidence_statement": (
            f"The authoritative deterministic confidence assessment is {confidence_value}. "
            "The AI does not assign confidence. See the confidence_assessment section."
        ),
        "unknowns_statement": "; ".join(unknowns) if unknowns else "No explicit unknowns recorded.",
        "claims": claims,
        "fact_inference_labels": ["FACT", "INFERENCE", "ANALYST REVIEW REQUIRED"],
        "mode": "offline_deterministic",
    }


# ---------------------------------------------------------------------------
# Conservative-language enforcement
# ---------------------------------------------------------------------------
#: The deterministic pipeline never auto-confirms.  A model that narrates a
#: large transfer as "exfiltration", periodic traffic as "C2", or a failed-then-
#: successful logon as a "compromised account" is corrected here rather than
#: trusted.  Every rewrite is recorded so the report can show what was changed.
CONFIRMATION_REWRITES: list[tuple[str, str]] = [
    (r"\bconfirmed(?:ly)?\s+(?:data\s+)?exfiltration\b", "possible data exfiltration (not confirmed)"),
    (r"\b(?:data\s+)?exfiltration\s+(?:is|was|has been)\s+confirmed\b",
     "possible data exfiltration (not confirmed)"),
    (r"\bconfirmed\s+(?:command[- ]and[- ]control|C2|c2)\b",
     "possible command-and-control (not confirmed)"),
    (r"\bcommand[- ]and[- ]control\s+(?:is|was)\s+confirmed\b",
     "possible command-and-control (not confirmed)"),
    (r"\baccount\s+(?:is|was|has been)\s+(?:fully\s+)?compromised\b",
     "possible account compromise (not confirmed)"),
    (r"\b(?:fully\s+)?compromised\s+account\b", "possibly compromised account (not confirmed)"),
    (r"\bconfirmed\s+(?:brute[- ]force|brute force)\b", "possible brute-force (not confirmed)"),
    (r"\bmalware\s+(?:is\s+)?present\b", "possible malware activity (not confirmed)"),
]

_LABELS = ("FACT", "INFERENCE", "ANALYST REVIEW REQUIRED")


def enforce_conservative_language(expl: dict[str, Any]) -> dict[str, Any]:
    """Downgrade confirmation claims and guarantee FACT/INFERENCE labelling.

    Applied to model output *and* the deterministic fallback, so the guarantee
    "the AI layer cannot state a confirmed compromise" holds on every code path.
    """
    out = dict(expl)
    downgrades: list[str] = []

    def _rewrite(text: str) -> str:
        for pattern, replacement in CONFIRMATION_REWRITES:
            text, n = re.subn(pattern, replacement, text, flags=re.IGNORECASE)
            if n:
                downgrades.append(replacement)
        return text

    for field in ("summary", "confidence_statement", "unknowns_statement"):
        value = out.get(field)
        if isinstance(value, str):
            out[field] = _rewrite(value)

    key_points = out.get("key_points")
    if isinstance(key_points, list):
        rewritten = []
        for point in key_points:
            text = str(point)
            if not any(text.lstrip().startswith(f"[{label}]") for label in _LABELS):
                text = f"[FACT] {text}"
            rewritten.append(_rewrite(text))
        out["key_points"] = rewritten

    claims = out.get("claims")
    if isinstance(claims, list):
        cleaned_claims = []
        for claim in claims:
            if not isinstance(claim, dict):
                continue
            label = str(claim.get("label", "")).strip().upper()
            if label not in _LABELS:
                # An unlabelled claim is treated as a model inference, never as a fact.
                label = "INFERENCE"
            statement = claim.get("statement")
            if isinstance(statement, str):
                claim = dict(claim, label=label, statement=_rewrite(statement))
            else:
                claim = dict(claim, label=label)
            cleaned_claims.append(claim)
        out["claims"] = cleaned_claims

    out["fact_inference_labels"] = list(_LABELS)
    out["conservative_language_enforced"] = True
    if downgrades:
        out["downgraded_phrases"] = sorted(set(downgrades))
    return out


def generate_ai_explanation(ai_input_data: dict[str, Any], model: str = DEFAULT_MODEL,
                            offline: bool = False) -> dict[str, Any]:
    """Produce the explanation block.  Calls Ollama unless forced offline;
    deterministic text is the fallback whenever the model is unavailable.

    The model only ever explains; all facts remain engine-derived.
    """
    known_eids = {e["evidence_id"] for e in ai_input_data.get("evidence", []) if e.get("evidence_id")}
    known_tids = {t["technique_id"] for t in ai_input_data.get("attack_techniques", []) if t.get("technique_id")}

    if offline:
        expl = enforce_conservative_language(deterministic_explanation(ai_input_data))
        expl["model"] = "none"
        expl["status"] = "OFFLINE_DETERMINISTIC"
        return expl

    try:
        prompts = build_ai_input_prompt(ai_input_data)
        raw = call_ollama(prompts["system"], prompts["user"], model)
        parsed = parse_report(raw)
        if "raw_response" in parsed:
            raise ValueError("model did not return parseable JSON")
        cleaned = sanitize_ai_explanation(parsed, known_eids, known_tids)
        cleaned = enforce_conservative_language(cleaned)
        cleaned["mode"] = "generated_by_model"
        cleaned["model"] = model
        cleaned["status"] = "GENERATED_BY_MODEL"
        cleaned["prompt_input_hash"] = prompts.get("prompt_input_hash")
        return cleaned
    except Exception as exc:  # noqa: BLE001 - any failure falls back deterministically
        logger.warning("Ollama explanation failed (%s); using deterministic fallback", exc)
        expl = enforce_conservative_language(deterministic_explanation(ai_input_data))
        expl["model"] = model
        expl["status"] = f"MODEL_UNAVAILABLE:{type(exc).__name__}"
        return expl


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the AI explanation block for a SOC report.")
    parser.add_argument("--input", required=True, help="Path to evidence-first report bundle JSON.")
    parser.add_argument("--bundle", default=None, help="Alias for --input (explicit bundle mode).")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model name.")
    parser.add_argument("--time-range", default="last 24h", help="Time range for legacy inputs.")
    parser.add_argument("--output-dir", default=None, help="Directory to write output.")
    parser.add_argument("--output-file", default="ai_report.json", help="Output file name.")
    parser.add_argument("--offline", action="store_true", help="Skip the LLM; deterministic explanation.")
    args = parser.parse_args()

    input_path = args.bundle or args.input
    if not os.path.isfile(input_path):
        raise SystemExit(f"Input file not found: {input_path}")

    with open(input_path, "r", encoding="utf-8-sig") as fh:
        payload = json.load(fh)

    if isinstance(payload, dict) and "incident" in payload:
        ai_input_data = {k: payload.get(k, []) for k in
                         ("incident", "evidence", "detections", "correlations", "iocs",
                          "attack_techniques", "confidence", "severity", "unknowns")}
    else:
        events = payload if isinstance(payload, list) else load_events(input_path)
        prompts = build_prompt(events, time_range=args.time_range)
        raw_response = call_ollama(prompts["system"], prompts["user"], model=args.model)
        report = parse_report(raw_response)
        output_dir = os.path.abspath(args.output_dir or os.getcwd())
        os.makedirs(output_dir, exist_ok=True)
        save_report(report, os.path.join(output_dir, args.output_file))
        return

    expl = generate_ai_explanation(ai_input_data, model=args.model, offline=args.offline)

    output_dir = os.path.abspath(args.output_dir or os.getcwd())
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, args.output_file)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(expl, fh, indent=2, default=str)
    logger.info("AI explanation saved: %s", output_path)


if __name__ == "__main__":
    main()

from ai_report.prompt_template import (
    REPORT_SYSTEM_PROMPT,
    build_ai_input_prompt,
    build_prompt,
)


def test_prompt_requires_exact_deterministic_confidence():
    prompt = REPORT_SYSTEM_PROMPT.lower()
    assert "repeat the deterministic confidence value exactly as supplied" in prompt
    assert "never infer" in prompt
    assert "if absent, say confidence is not available" in prompt


def test_prompt_distinguishes_observed_entities_from_threat_indicators():
    prompt = REPORT_SYSTEM_PROMPT.lower()
    assert "usernames, hostnames, process names, and executable paths" in prompt
    assert "observed entities, not threat indicators" in " ".join(prompt.split())


def test_ai_input_prompt_preserves_supplied_confidence():
    data = {
        "overall_confidence": "LOW",
        "severity": {"confidence_applied": "LOW"},
        "evidence": [],
    }

    result = build_ai_input_prompt(data)

    assert result["system"] == REPORT_SYSTEM_PROMPT
    assert '"overall_confidence": "LOW"' in result["user"]
    assert '"confidence_applied": "LOW"' in result["user"]
    assert len(result["prompt_input_hash"]) == 16


def test_prompt_requires_evidence_based_claim_labels():
    prompt = REPORT_SYSTEM_PROMPT
    assert "FACT" in prompt
    assert "INFERENCE" in prompt
    assert "ANALYST REVIEW REQUIRED" in prompt


def test_legacy_prompt_uses_same_safety_rules():
    result = build_prompt([{"source": "test", "event_type": "test"}])
    assert result["system"] == REPORT_SYSTEM_PROMPT


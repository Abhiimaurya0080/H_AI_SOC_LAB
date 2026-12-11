import re

import pytest

from ai_report.generate_report import generate_ai_explanation
from ai_report.json_to_markdown import build_markdown
from reporting import ai_input, build_report

REPORT_SECTIONS = [
    "1. Executive Summary",
    "2. Incident Status",
    "3. Severity",
    "4. Affected Assets",
    "5. Evidence Summary",
    "6. Detection Findings",
    "7. Correlation Findings",
    "8. Attack Timeline",
    "9. IOC Analysis",
    "10. Threat Intelligence",
    "11. MITRE ATT&CK Mapping",
    "12. Confidence Assessment",
    "13. Impact Assessment",
    "14. Recommended Actions",
    "15. Unknowns / Limitations",
    "16. Analyst Review",
]

REQUIRED_KEYS = (
    "report_schema", "executive_summary", "incident_status", "incident", "severity",
    "affected_assets", "evidence_summary", "evidence", "detection_findings",
    "correlation_findings", "attack_timeline", "ioc_analysis", "threat_intelligence",
    "mitre_attack", "confidence_assessment", "impact_assessment", "recommended_actions",
    "unknowns_limitations", "analyst_review", "ai_explanation", "artifacts",
)


def test_report_has_all_new_sections(sample_bundle):
    report = build_report(sample_bundle)
    for key in REQUIRED_KEYS:
        assert key in report, f"missing report key: {key}"


def test_report_serializes_without_circular_references(sample_bundle):
    import json
    report = build_report(sample_bundle)
    serialized = json.dumps(report, default=str)  # raises ValueError on a cycle
    assert len(serialized) > 200


def test_incident_status_is_detected_not_confirmed(sample_bundle):
    report = build_report(sample_bundle)
    assert report["incident_status"] == "DETECTED"
    assert report["incident"]["status"] == "DETECTED"


def test_legacy_keys_present(sample_bundle):
    report = build_report(sample_bundle)
    for key in ("incident_overview", "affected_assets_legacy", "timeline",
                "threat_analysis", "risk_assessment", "references"):
        assert key in report
    assert ".legacy" in report["recommended_actions"]
    assert report["references"] == []


def test_analyst_review_defaults(sample_bundle):
    review = build_report(sample_bundle)["analyst_review"]
    assert review["analyst_required"] is True
    assert review["review_status"] == "PENDING"
    assert "human analyst" in review["instructions"].lower()


def test_ai_explanation_offline_deterministic(sample_bundle):
    expl = generate_ai_explanation(ai_input(sample_bundle), model="none", offline=True)
    assert expl["status"] == "OFFLINE_DETERMINISTIC"
    assert expl["summary"]
    assert isinstance(expl["key_points"], list)
    # deterministic text must not invent evidence IDs
    assert not re.search(r"\bE9\d{2}\b", expl["summary"])
    assert not re.search(r"\bT1204\b", expl["summary"])


def test_markdown_renders_all_sections(sample_bundle):
    report = build_report(sample_bundle)
    md = build_markdown(report)
    for heading in REPORT_SECTIONS:
        assert heading in md


def test_missing_threat_intelligence_is_never_rendered_as_a_clean_verdict(sample_bundle):
    """No TI provider must not be shown as "TI Malicious: no".

    Printing ``no`` for an indicator that was never looked up asserts an
    all-clear that was never established, so the offline state has to be
    visible in the report itself.
    """
    report = build_report(sample_bundle)
    iocs = report.get("ioc_analysis") or []
    offline = [i for i in iocs if not i.get("ti_available")]
    if not offline:
        pytest.skip("bundle carries no offline IOC to render")

    md = build_markdown(report)
    assert "NOT_AVAILABLE" in md
    assert "not** a clean verdict" in md or "not a clean verdict" in md
    # An offline indicator must not claim a malicious verdict either.
    for ioc in offline:
        assert ioc.get("ti_malicious") in (False, None)


def test_markdown_survives_pdf_roundtrip(sample_bundle, tmp_path):
    from ai_report.markdown_to_pdf import build_pdf
    report = build_report(sample_bundle)
    md = build_markdown(report)
    out = tmp_path / "report.pdf"
    build_pdf(md, out, title="test")
    assert out.is_file()
    assert out.stat().st_size > 0


def test_pdf_links_are_intact_single_line_labels(sample_bundle, tmp_path):
    from ai_report.markdown_to_pdf import build_pdf
    report = build_report(sample_bundle)
    md = build_markdown(report)
    out = tmp_path / "report.pdf"
    build_pdf(md, out, title="test")
    data = out.read_bytes()

    # Every markdown hyperlink in the report (MITRE technique IDs, AbuseIPDB
    # checks, VirusTotal lookups, ...) must survive into the PDF verbatim and
    # un-truncated, and its label must render as visible text.
    links = re.findall(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", md)
    assert links, "expected the report markdown to contain hyperlinks"
    for label, url in links:
        url_b = url.encode()
        assert url_b in data, f"broken/truncated URL for '{label}': {url!r}"
        assert label.encode() in data, f"visible label {label!r} missing from PDF"
        assert url.startswith("https://"), f"non-https URL: {url}"
    tactic_uri = b"https://attack.mitre.org/tactics/"
    technique_uri = b"https://attack.mitre.org/techniques/"
    for uri in (tactic_uri, technique_uri):
        for m in re.finditer(re.escape(uri) + rb"[A-Za-z0-9./]+", data):
            assert m.group(0).endswith((b"/", b"M", b"S", b"E")), \
                f"truncated MITRE URI: {m.group(0)!r}"


def test_pdf_link_annotations_match_markdown_urls(sample_bundle, tmp_path):
    pymupdf = pytest.importorskip("pymupdf")
    from ai_report.markdown_to_pdf import build_pdf
    report = build_report(sample_bundle)
    md = build_markdown(report)
    out = tmp_path / "report.pdf"
    build_pdf(md, out, title="test")

    expected_urls = {url for _, url in re.findall(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", md)}
    assert expected_urls, "report markdown must contain hyperlinks"

    doc = pymupdf.open(out)
    try:
        uri_ann = [l["uri"] for page in doc for l in page.get_links() if "uri" in l]
        text = "".join(page.get_text() for page in doc)
        assert set(uri_ann) == expected_urls, "PDF link annotations differ from markdown URLs"
        zero = [l for page in doc for l in page.get_links()
                if "uri" in l and (l.get("rect", page.rect).width <= 0
                                   or l.get("rect", page.rect).height <= 0)]
        assert not zero, "some link annotations have zero-sized clickable area"
        for label, _ in re.findall(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", md):
            assert label in text, f"label {label!r} missing from rendered PDF text"
    finally:
        doc.close()


def test_timeline_marks_missing_timestamps(sample_bundle):
    report = build_report(sample_bundle)
    rows = report["attack_timeline"]
    assert rows
    assert all(r["timestamp"] == "Not available in telemetry" for r in rows)


def test_executive_summary_awaits_analyst(sample_bundle):
    report = build_report(sample_bundle)
    summary = report["executive_summary"]
    assert "human analyst is required" in summary.lower()
    assert "severity" in summary.lower()


def test_non_string_ai_summary_does_not_break_report(sample_bundle):
    from ai_report.generate_report import sanitize_ai_explanation

    sample_bundle.ai_explanation = {"summary": 123}
    report = build_report(sample_bundle)
    assert "123" in report["executive_summary"]
    assert sanitize_ai_explanation({"summary": 123}, set(), set())["summary"] == "123"


def test_executive_summary_does_not_truncate_ai_explanation(sample_bundle):
    from reporting import build_report

    ending = "complete ending marker"
    sample_bundle.ai_explanation = {"summary": "x" * 700 + ending}
    report = build_report(sample_bundle)
    assert report["executive_summary"].endswith(ending)


def test_markdown_does_not_truncate_timeline_events(sample_bundle):
    from reporting import build_report

    from ai_report.json_to_markdown import build_markdown

    report = build_report(sample_bundle)
    long_event = "event detail " * 12 + "final marker"
    report["attack_timeline"] = [{
        "timestamp": "2026-01-01T00:00:00Z", "event": long_event,
        "evidence_id": "E001", "log_source": "test",
        "interpretation": "observed", "confidence": "HIGH",
    }]
    assert long_event in build_markdown(report)

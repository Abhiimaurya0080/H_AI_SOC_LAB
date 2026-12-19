"""Deterministic detection rules.

Each rule inspects *evidence* (never the AI) and returns a match carrying the
evidence IDs that support it, a severity candidate, an evidence-based
confidence, and a written explanation.

Design notes
------------
- A rule NEVER upgrades a reference to a confirmed action.  e.g. seeing the
  string ``mimikatz.exe`` in telemetry yields a "reference-only" finding until
  separate execution evidence exists.
- Confidence is deliberately conservative; threat intelligence is combined
  later (correlation / confidence engines), not in the base rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from evidence import EvidenceItem

THRESHOLD_BRUTE_FORCE_ATTEMPTS = 5
THRESHOLD_LARGE_OUTBOUND_GB = 0.02  # 20 MiB
ENCODED_PS_RE = re.compile(r"(?:-enc(?:oded)?command\b|-[e]\s+\w+|encodedcommand|base64)", re.IGNORECASE)

CRED_TOOL_RE = re.compile(
    r"mimikatz|sekurlsa|procdump|comsvcs\.dll|ntds\.dit|sam\.hiv|lsass(?:\.exe|-e)|\bwce\b|cachedump|nvault\."
    r"dll|vaultcmd|wordlist|dumpit", re.IGNORECASE)
_CREDENTIAL_EXEC_TOOL_RE = re.compile(
    r"\b(?:mimikatz(?:\.exe)?|sekurlsa|procdump(?:64)?(?:\.exe)?|comsvcs\.dll|"
    r"dumpit(?:\.exe)?|cachedump(?:\.exe)?|wce(?:\.exe)?)\b", re.IGNORECASE)
_CREDENTIAL_EXEC_IMAGE_RE = re.compile(
    r"^(?:mimikatz|procdump(?:64)?|dumpit|cachedump|wce)(?:\.exe)?$", re.IGNORECASE)
LSASS_TARGET_RE = re.compile(r"\blsass(?:\.exe)?\b", re.IGNORECASE)


def trustworthy_credential_execution(item: EvidenceItem) -> bool:
    """Require structured process creation evidence for a credential-tool run.

    The raw ``execution_confirmed`` metadata flag is intentionally ignored: it
    may have originated in an untrusted alert payload.  The canonical event
    type, known Windows process-creation event ID, source, process/command, and
    LSASS target must all agree.
    """
    if item.event_type not in {"process_execution", "process_creation", "process_start"}:
        return False
    try:
        event_id = int(item.event_id)
    except (TypeError, ValueError):
        return False
    source = str(item.log_source or "").strip().lower()
    if event_id == 4688:
        if source == "wazuh":
            channel = str((item.metadata or {}).get("windows_channel") or "").strip().lower()
            source_ok = channel in {"security", "microsoft-windows-security-auditing"}
        else:
            source_ok = "security" in source or source == "windows"
    elif event_id == 1:
        source_ok = "sysmon" in source or (
            source == "wazuh"
            and "sysmon" in str((item.metadata or {}).get("windows_channel") or "").lower()
        )
    else:
        return False
    process_text = " ".join((str(item.process or ""), str(item.command_line or "")))
    image = str(item.process or "").replace("/", "\\").rsplit("\\", 1)[-1]
    direct_tool = bool(_CREDENTIAL_EXEC_IMAGE_RE.fullmatch(image))
    comsvcs_invocation = (
        image.lower() == "rundll32.exe"
        and "comsvcs.dll" in str(item.command_line or "").lower()
        and re.search(r"\bminidump\b", str(item.command_line or ""), re.IGNORECASE)
    )
    return bool(source_ok and (direct_tool or comsvcs_invocation)
                and _CREDENTIAL_EXEC_TOOL_RE.search(process_text)
                and LSASS_TARGET_RE.search(process_text))

SUSPICIOUS_PROCESSES = {
    "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
    "certutil.exe", "bitsadmin.exe", "wmic.exe", "schtasks.exe", "reg.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe",
}
SUSPICIOUS_PROCESS_RE = re.compile(
    r"downloadstring|invoke-expression|iex \(|webclient|(?:new-)?net\.webclient|"
    r"start-process|downloadfile|bypass|hidden|encoded", re.IGNORECASE)

UNUSUAL_PORTS = {21, 22, 23, 445, 1433, 1434, 4444, 4500, 5353, 5555, 6667, 9001, 9002, 4444, 1337}


@dataclass
class DetectionMatch:
    rule_id: str
    detection_name: str
    evidence_ids: list[str] = field(default_factory=list)
    severity_candidate: str = "LOW"
    confidence: str = "LOW"
    explanation: str = ""
    status: str = "DETECTED"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionResult:
    detection_id: str
    detection_name: str
    evidence_ids: list[str]
    severity_candidate: str
    confidence: str
    explanation: str
    status: str
    rule_id: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detection_id": self.detection_id,
            "rule_id": self.rule_id,
            "detection_name": self.detection_name,
            "evidence_ids": list(self.evidence_ids),
            "severity_candidate": self.severity_candidate,
            "confidence": self.confidence,
            "explanation": self.explanation,
            "status": self.status,
            "metadata": dict(self.metadata),
        }


Rule = Callable[[list[EvidenceItem]], Optional[DetectionMatch]]


def is_public_ip(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.version == 4 and not addr.is_private and not addr.is_reserved and not addr.is_multicast \
        and not addr.is_loopback and not addr.is_link_local


# ---------------------------------------------------------------------------
# 1. Brute-force authentication
# ---------------------------------------------------------------------------
def rule_brute_force(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    bursts = [e for e in evidences if e.event_type == "failed_authentication_burst"]
    has_hist = 0
    for e in bursts:
        has_hist += int(e.metadata.get("failed_attempts") or 0)

    # count granular failed-auth events too (same src+user)
    fails = [e for e in evidences
             if re.search(r"fail(?:ed|ure)|4625", e.event_type, re.IGNORECASE)
             or (e.event_id == 4625)]
    if not bursts and not fails:
        return None

    threshold = THRESHOLD_BRUTE_FORCE_ATTEMPTS
    count = max(has_hist, len(fails))
    if count < threshold:
        return None

    eids = list(dict.fromkeys(e.evidence_id for e in bursts + fails))
    users = sorted({e.username for e in bursts + fails if e.username})
    srcs = sorted({e.source_ip for e in bursts + fails if e.source_ip})
    return DetectionMatch(
        rule_id="BRUTE_FORCE_AUTH",
        detection_name="Possible brute-force authentication",
        evidence_ids=eids,
        severity_candidate="MEDIUM",
        confidence="HIGH" if count >= 20 else "MEDIUM",
        explanation=(
            f"{count} failed authentication attempts observed"
            + (f" against account(s): {', '.join(users)}" if users else "")
            + (f" from source(s): {', '.join(srcs)}" if srcs else "")
            + ". Repeated failures are consistent with brute-force activity, not proof of compromise."
        ),
        status="DETECTED",
        metadata={"failed_attempts_total": count, "users": users, "sources": srcs},
    )


# ---------------------------------------------------------------------------
# 2. Successful login after repeated failures
# ---------------------------------------------------------------------------
def rule_success_after_failures(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    successes = [e for e in evidences if e.event_type == "successful_login"]
    if not successes:
        return None
    failures = [e for e in evidences
                if e.event_type == "failed_authentication_burst"
                or re.search(r"fail", e.event_type, re.IGNORECASE)
                or e.event_id == 4625]
    if not failures:
        return None

    matched: list[EvidenceItem] = []
    for s in successes:
        related = [f for f in failures
                   if (s.username and f.username and s.username.lower() == f.username.lower())
                   or (s.source_ip and f.source_ip and s.source_ip == f.source_ip)]
        if related:
            matched.append(s)
            matched.extend(related)
    if not matched:
        return None

    eids = sorted({e.evidence_id for e in matched})
    users = sorted({e.username for e in successes if e.username})
    return DetectionMatch(
        rule_id="SUCCESS_AFTER_FAILURES",
        detection_name="Successful login after repeated failures",
        evidence_ids=eids,
        severity_candidate="HIGH",
        confidence="HIGH",
        explanation=(
            "A successful login was observed following repeated authentication failures"
            + (f" for account(s): {', '.join(users)}" if users else "")
            + ". This pattern indicates possible account compromise; a human review of the "
            "successful authentication is required before confirming."
        ),
        status="SUSPECTED",
        metadata={"accounts": users},
    )


# ---------------------------------------------------------------------------
# 3. Suspicious / encoded PowerShell
# ---------------------------------------------------------------------------
def rule_encoded_powershell(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    hits = []
    for e in evidences:
        is_ps = "powershell" in (e.process or "").lower() or e.event_type == "encoded_powershell"
        if not is_ps:
            continue
        if e.event_type == "encoded_powershell" or ENCODED_PS_RE.search(e.command_line or ""):
            hits.append(e)
    if not hits:
        return None
    eids = [e.evidence_id for e in hits]
    decoded = any(e.metadata.get("decoded") for e in hits)
    confidence = "MEDIUM"
    note = "Encoded PowerShell detected."
    if decoded and any(e.metadata.get("decoded_content_inspected") for e in hits):
        confidence = "HIGH"
        note = "Encoded PowerShell detected and decoded content reviewed."
    return DetectionMatch(
        rule_id="ENCODED_POWERSHELL",
        detection_name="Suspicious / encoded PowerShell",
        evidence_ids=eids,
        severity_candidate="MEDIUM",
        confidence=confidence,
        explanation=note + " Encoded command content is not decodable from the available telemetry; "
                           "this alone does NOT establish credential dumping or malware execution.",
        status="DETECTED",
        metadata={"encoded": True},
    )


# ---------------------------------------------------------------------------
# 4. Credential-dumping indicators (reference vs execution)
# ---------------------------------------------------------------------------
def rule_credential_dump(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    refs = [e for e in evidences if e.event_type == "credential_dump_reference"]
    lsass = [e for e in evidences if e.event_type == "lsass_memory_access"]
    cmdline = [e for e in evidences if CRED_TOOL_RE.search(e.command_line or "") or
               CRED_TOOL_RE.search(e.process or "")]
    if not refs and not lsass and not cmdline:
        return None

    execution_ids: list[str] = []
    reference_ids: list[str] = []
    for e in refs + lsass + cmdline:
        eids = e.evidence_id
        if trustworthy_credential_execution(e):
            execution_ids.append(eids)
        else:
            reference_ids.append(eids)

    if execution_ids:
        name = "Credential-dumping process execution observed"
        confidence = "HIGH"
        # The process creation and LSASS target arguments are directly observed,
        # but this telemetry alone does not prove LSASS access or extraction.
        # Keep the evidence confidence HIGH while limiting severity to MEDIUM.
        sev = "MEDIUM"
        expl = ("Process-creation telemetry confirms credential-dumping tooling was launched "
                "with LSASS as a target. Successful memory access or credential extraction "
                "is not established; analyst review is required.")
        status = "SUSPECTED"
    else:
        name = "Potential credential-dumping activity / tool reference"
        confidence = "MEDIUM"
        sev = "MEDIUM"
        expl = ("Credential-dumping tooling (e.g. mimikatz.exe) is referenced in telemetry, "
                "but execution was NOT confirmed. Treat as a suspicious indicator to investigate.")
        status = "DETECTED"
    eids = sorted(set(execution_ids) | set(reference_ids))
    if not eids:
        return None
    return DetectionMatch(
        rule_id="CREDENTIAL_DUMP",
        detection_name=name,
        evidence_ids=eids,
        severity_candidate=sev,
        confidence=confidence,
        explanation=expl,
        status=status,
        metadata={
            "execution_confirmed": bool(execution_ids),
            "process_execution_observed": bool(execution_ids),
            "lsass_memory_access_confirmed": False,
            "credential_extraction_confirmed": False,
            "reference_only": bool(reference_ids),
        },
    )


# ---------------------------------------------------------------------------
# 5. Suspicious process execution
# ---------------------------------------------------------------------------
def rule_suspicious_process(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    hits: list[tuple[EvidenceItem, str]] = []
    for e in evidences:
        proc = (e.process or "").lower()
        base = proc.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        cmd = e.command_line or ""
        if e.event_type == "process_execution" or e.event_type.startswith("process_"):
            if base in SUSPICIOUS_PROCESSES and SUSPICIOUS_PROCESS_RE.search(cmd):
                hits.append((e, "known-scripting binary with suspicious arguments"))
            elif base in {"mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe", "regsvr32.exe"}:
                hits.append((e, f"suspicious scripting binary {base} executed"))
            elif CRED_TOOL_RE.search(cmd):
                hits.append((e, "credential-dumping command in process arguments"))
    if not hits:
        return None
    eids = [e.evidence_id for e, _ in hits]
    reasons = "; ".join(r for _, r in hits)
    processes = sorted({(e.process or "").rsplit("\\", 1)[-1] for e, _ in hits if e.process})
    return DetectionMatch(
        rule_id="SUSPICIOUS_PROCESS",
        detection_name="Suspicious process execution",
        evidence_ids=eids,
        severity_candidate="MEDIUM",
        confidence="MEDIUM",
        explanation="Suspicious process execution observed: " + reasons +
                    ". Process execution alone does not establish malware activity.",
        status="DETECTED",
        metadata={"processes": processes},
    )


# ---------------------------------------------------------------------------
# 5a. Spearphishing attachment -> user opens -> process execution
# ---------------------------------------------------------------------------
def rule_spearphishing(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    attach = [e for e in evidences if e.event_type == "spearphishing_attachment"]
    execs = [e for e in evidences
             if e.event_type == "malicious_document_execution"
             and e.metadata.get("user_interaction") and e.metadata.get("execution_confirmed")]
    if not attach or not execs:
        return None
    eids = sorted({e.evidence_id for e in attach + execs})
    names = sorted({str(e.metadata["attachment_name"]) for e in attach
                    if e.metadata.get("attachment_name")})
    procs = sorted({(e.process or "").rsplit("\\", 1)[-1] for e in execs if e.process})
    return DetectionMatch(
        rule_id="SPEARPHISHING",
        detection_name="Spearphishing attachment leading to process execution",
        evidence_ids=eids,
        severity_candidate="HIGH",
        confidence="MEDIUM",
        explanation=(
            "A spearphishing email with a malicious attachment was delivered, the user opened the "
            "attachment, and a process executed."
            + (f" Attachment: {', '.join(names)}." if names else "")
            + (f" Execution process: {', '.join(procs)}." if procs else "")
            + " Spearphishing is an initial-access indicator; combined with observed execution it is "
              "a high-priority finding warranting human review."
        ),
        status="SUSPECTED",
        metadata={"attachment_names": names, "processes": procs,
                  "user_interaction": True, "execution_confirmed": True},
    )


# ---------------------------------------------------------------------------
# 6. Possible C2 beaconing
# ---------------------------------------------------------------------------
def rule_possible_c2(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    beacons = [e for e in evidences if e.event_type == "outbound_beacon"
               or e.metadata.get("beacon_interval_seconds")]
    if not beacons:
        return None
    eids = [e.evidence_id for e in beacons]
    intervals = [int(e.metadata.get("beacon_interval_seconds") or 0) for e in beacons if e.metadata.get("beacon_interval_seconds")]
    dests = sorted({e.metadata.get("destination_domain") or e.destination_ip for e in beacons if e.metadata.get("destination_domain") or e.destination_ip})
    factors = []
    if intervals:
        factors.append(f"periodic outbound connections (interval ~{min(intervals)}s)" if len(set(intervals)) <= 2
                       else "periodic outbound connections with varying interval")
    else:
        factors.append("repeated outbound connections without observed periodicity")
    if dests:
        factors.append(f"destination(s): {', '.join(dests)}")
    http_tls = any(e.metadata.get("tls_sni") or e.metadata.get("http_host") for e in beacons)
    return DetectionMatch(
        rule_id="POSSIBLE_C2",
        detection_name="Possible C2 beaconing",
        evidence_ids=eids,
        severity_candidate="HIGH",
        confidence="MEDIUM",
        explanation="Periodic outbound traffic observed. This is a C2 CANDIDATE only; "
                    "C2 is not confirmed without additional evidence (destination reputation, "
                    "process origin, TLS/DNS metadata, or packet content).",
        status="SUSPECTED",
        metadata={"intervals": intervals, "destinations": dests, "factors": factors,
                  "tls_or_http_metadata": http_tls},
    )


# ---------------------------------------------------------------------------
# 7. Large outbound data transfer
# ---------------------------------------------------------------------------
def rule_large_outbound(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    transfers = [e for e in evidences
                 if e.event_type == "large_outbound_transfer" or e.metadata.get("bytes_sent")]
    hits = []
    for e in transfers:
        try:
            b = int(e.metadata.get("bytes_sent") or 0)
        except (TypeError, ValueError):
            continue
        if b >= THRESHOLD_LARGE_OUTBOUND_GB * 1024 ** 3:
            hits.append((e, b))
    if not hits:
        return None
    eids = [e.evidence_id for e, _ in hits]
    sizes = [f"{b / 1024**3:.2f} GiB" for _, b in hits]
    sev = "HIGH" if any(b >= 5 * 1024 ** 3 for _, b in hits) else "MEDIUM"
    expl = ("Large outbound data transfer observed: " + ", ".join(sizes) +
            ". This is a large data-transfer observation; data exfiltration is NOT confirmed "
            "without destination context, process/user attribution, or data classification.")
    return DetectionMatch(
        rule_id="LARGE_OUTBOUND",
        detection_name="Large outbound data transfer",
        evidence_ids=eids,
        severity_candidate=sev,
        confidence="MEDIUM",
        explanation=expl,
        status="DETECTED",
        metadata={"sizes_bytes": [b for _, b in hits], "destinations": [e.destination_ip for e, _ in hits]},
    )


# ---------------------------------------------------------------------------
# 8. Suspicious external destination
# ---------------------------------------------------------------------------
def rule_suspicious_external_dest(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    hits: list[EvidenceItem] = []
    for e in evidences:
        dst = e.destination_ip or e.metadata.get("destination_ip") or ""
        if not is_public_ip(dst):
            continue
        port = e.destination_port
        proto = str(e.metadata.get("protocol", "")).upper()
        if port in UNUSUAL_PORTS or proto in {"FTP", "RDP", "TELNET"}:
            hits.append(e)
    if not hits:
        return None
    return DetectionMatch(
        rule_id="SUSPICIOUS_EXTERNAL_DEST",
        detection_name="Communication with suspicious external destination",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="MEDIUM",
        confidence="MEDIUM",
        explanation="Internal hosts communicated with public destinations over uncommon "
                    "ports/protocols. Destination reputation was not used at detection time; "
                    "threat-intelligence enrichment is required before labelling this malicious.",
        status="DETECTED",
        metadata={"destinations": sorted({e.destination_ip for e in hits})},
    )


# ---------------------------------------------------------------------------
# C2 confidence assessment (Phase 10) - evidence + optional threat intel
# ---------------------------------------------------------------------------
@dataclass
class C2Assessment:
    possible: bool
    confidence: str
    reasons: list[str]
    unknowns: list[str]


def assess_c2(evidences: list[EvidenceItem], ti_by_ioc: Optional[dict[str, dict[str, Any]]] = None) -> C2Assessment:
    """Evaluate how strongly evidence supports a C2 hypothesis.

    Factors evaluated only when the corresponding evidence is actually present:
    periodicity, destination reputation, destination rarity, first-seen
    destination, connection frequency, originating process, bytes ratio,
    connection duration, DNS info, and HTTP/TLS metadata.
    """
    ti_by_ioc = ti_by_ioc or {}
    beacons = [e for e in evidences
               if e.event_type == "outbound_beacon" or e.metadata.get("beacon_interval_seconds")]
    if not beacons:
        return C2Assessment(possible=False, confidence="LOW", reasons=[], unknowns=["no beacon evidence"])

    score = 0
    reasons: list[str] = []
    unknowns: list[str] = []

    intervals = [int(e.metadata.get("beacon_interval_seconds") or 0) for e in beacons if e.metadata.get("beacon_interval_seconds")]
    if intervals:
        short = [i for i in intervals if 5 <= i <= 600]
        if short and len(set(intervals)) <= 2:
            score += 2
            reasons.append("repeated periodic connections at a consistent interval")
        else:
            score += 0
            reasons.append("periodic connections present but interval inconsistent/unspecified")
    else:
        score += 1
        reasons.append("repeated outbound connections observed (periodicity not confirmed)")
        unknowns.append("connection periodicity")

    dests: set[str] = set()
    for e in beacons:
        d = e.metadata.get("destination_domain") or e.destination_ip
        if d:
            dests.add(str(d))
    malicious_ti = 0
    for d in dests:
        ti = ti_by_ioc.get(d)
        if not ti:
            continue
        abuse = ti.get("abuse_confidence_score") or (ti.get("abuseipdb") or {}).get("abuseConfidenceScore")
        vt_mal = (ti.get("virustotal") or {}).get("stats", {}).get("malicious")
        if (isinstance(abuse, (int, float)) and abuse >= 50) or (isinstance(vt_mal, int) and vt_mal >= 3):
            malicious_ti += 1
    if malicious_ti:
        score += 2
        reasons.append(f"threat intelligence flags destination {', '.join(sorted(dests))}")
    else:
        score += 0
        reasons.append("threat-intelligence reputation for the destination is unavailable at detection stage")
        unknowns.append("destination reputation")

    domains = [str(e.metadata.get("destination_domain")) for e in beacons if e.metadata.get("destination_domain")]
    if domains and any(d.count(".") >= 3 or len(d) > 30 for d in domains):
        score += 1
        reasons.append("destination uses an unusual/rare domain name pattern")
    elif domains:
        unknowns.append("destination rarity baseline")

    procs = {str((e.process or "").rsplit("\\", 1)[-1]).lower() for e in beacons if e.process}
    if procs & {"powershell.exe", "rundll32.exe", "mshta.exe", "wscript.exe", "cscript.exe"}:
        score += 2
        reasons.append(f"suspicious process initiates the connection ({', '.join(sorted(procs))})")
    elif procs:
        reasons.append(f"connection originating process: {', '.join(sorted(procs))}")
        unknowns.append("process legitimacy")
    else:
        unknowns.append("originating process")

    http_tls = [e.metadata.get("tls_sni") or e.metadata.get("http_host") for e in beacons if e.metadata.get("tls_sni") or e.metadata.get("http_host")]
    if http_tls:
        score += 1
        reasons.append("TLS/HTTP metadata available for the destination")
    else:
        unknowns.append("TLS/HTTP metadata")

    if score >= 6:
        conf = "HIGH"
    elif score >= 3:
        conf = "MEDIUM"
    else:
        conf = "LOW"

    if conf == "LOW":
        reasons.append("Possible periodic outbound traffic; C2 not confirmed.")

    return C2Assessment(
        possible=True,
        confidence=conf,
        reasons=reasons,
        unknowns=unknowns,
    )


ALL_RULES: list[Rule] = [
    rule_brute_force,
    rule_success_after_failures,
    rule_encoded_powershell,
    rule_credential_dump,
    rule_suspicious_process,
    rule_spearphishing,
    rule_possible_c2,
    rule_large_outbound,
    rule_suspicious_external_dest,
]

__all__ = [
    "DetectionMatch", "DetectionResult", "Rule", "ALL_RULES", "assess_c2", "C2Assessment",
    "is_public_ip", "rule_brute_force", "rule_success_after_failures", "rule_encoded_powershell",
    "rule_credential_dump", "rule_suspicious_process", "rule_spearphishing", "rule_possible_c2",
    "rule_large_outbound", "rule_suspicious_external_dest",
]

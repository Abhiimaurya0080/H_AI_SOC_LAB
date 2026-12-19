import argparse
import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional

import requests
from detection.rules import trustworthy_credential_execution

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("attack_map")

MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

TECHNIQUE_URL = "https://attack.mitre.org/techniques/{}/"
TACTIC_URL = "https://attack.mitre.org/tactics/{}/"

# ---------------------------------------------------------------------------
# Wazuh extension constants (kept local so the mapper keeps no hard dependency
# on the ingestion package).
# ---------------------------------------------------------------------------
#: Wazuh correlation name, matched case-insensitively.
WAZUH_AUTH_CORRELATION_NAME = "possible brute-force followed by successful authentication"

#: Failed-authentication count required before T1110 / its sub-techniques are
#: mapped.  Identical to the existing brute-force threshold in detection.rules.
THRESHOLD_BRUTE_FORCE_ATTEMPTS = 5

# ---------------------------------------------------------------------------
# Curated technique metadata (used when STIX data is unavailable)
# ---------------------------------------------------------------------------
CURATED_TECHNIQUE_INFO: dict[str, dict[str, str]] = {
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1110.001": {"name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
    "T1110.003": {"name": "Brute Force: Password Spraying", "tactic": "Credential Access"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion"},
    "T1078.002": {"name": "Valid Accounts: Domain Accounts", "tactic": "Defense Evasion"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1059.001": {"name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution"},
    "T1132": {"name": "Data Encoding", "tactic": "Command and Control"},
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion"},
    "T1140": {"name": "Deobfuscate/Decode Files or Information", "tactic": "Defense Evasion"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access"},
    "T1003.001": {"name": "OS Credential Dumping: LSASS Memory", "tactic": "Credential Access"},
    "T1055": {"name": "Process Injection", "tactic": "Defense Evasion"},
    "T1053.005": {"name": "Scheduled Task", "tactic": "Execution"},
    "T1070.001": {"name": "Indicator Removal: Clear Windows Event Logs", "tactic": "Defense Evasion"},
    "T1136.001": {"name": "Create Account: Local Account", "tactic": "Persistence"},
    "T1204": {"name": "User Execution", "tactic": "Execution"},
    "T1204.002": {"name": "User Execution: Malicious File", "tactic": "Execution"},
    "T1566": {"name": "Spearphishing Attachment", "tactic": "Initial Access"},
    "T1566.001": {"name": "Spearphishing Attachment", "tactic": "Initial Access"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1071.001": {"name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    "T1071.004": {"name": "Application Layer Protocol: DNS", "tactic": "Command and Control"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    "T1048.001": {"name": "Exfiltration Over Symmetric Encrypted Non-C2 Protocol", "tactic": "Exfiltration"},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    "T1567": {"name": "Exfiltration Over Web Service", "tactic": "Exfiltration"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement"},
    "T1021.002": {"name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
    "T1021.006": {"name": "Remote Services: Windows Remote Management", "tactic": "Lateral Movement"},
    "T1133": {"name": "External Remote Services", "tactic": "Initial Access"},
    "T1562.001": {"name": "Impair Defenses: Disable or Modify Tools", "tactic": "Defense Evasion"},
    "T1543.003": {"name": "Create or Modify System Process: Windows Service", "tactic": "Persistence"},
}


@dataclass
class AttackTechnique:
    technique_id: str
    technique_name: str
    tactic: str
    evidence_ids: list[str] = field(default_factory=list)
    mapping_reason: str = ""
    confidence: str = "LOW"
    status: str = "mapped"          # "mapped" | "not_confidently_mapped"
    source: str = ""                # which detection/correlation produced it

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "evidence_ids": list(self.evidence_ids),
            "mapping_reason": self.mapping_reason,
            "confidence": self.confidence,
            "status": self.status,
            "source": self.source,
        }


@dataclass
class AttackMappingReport:
    techniques: list[AttackTechnique] = field(default_factory=list)
    not_confidently_mapped: list[AttackTechnique] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "techniques": [t.to_dict() for t in self.techniques],
            "not_confidently_mapped": [t.to_dict() for t in self.not_confidently_mapped],
        }


# ---------------------------------------------------------------------------
# Verified mapping table: detection rule -> techniques
# ---------------------------------------------------------------------------
def map_detection_to_techniques(detection, credential_execution_confirmed: bool | None = None) -> list[dict[str, Any]]:
    """Deterministic, evidence-gated mapping for a single detection."""
    rule = detection.rule_id
    meta = detection.metadata or {}
    out: list[dict[str, Any]] = []

    if rule == "BRUTE_FORCE_AUTH":
        users = meta.get("users") or []
        if len(users) >= 2:
            out.append({
                "technique_id": "T1110.003", "reason": "failed authentication attempts against "
                "multiple accounts (password spraying indication)", "confidence": detection.confidence,
            })
        else:
            out.append({
                "technique_id": "T1110.001", "reason": "repeated failed authentication attempts "
                "against a single account (password guessing indication)", "confidence": detection.confidence,
            })
        out.append({
            "technique_id": "T1110", "reason": "repeated authentication failures consistent with "
            "brute-force activity", "confidence": detection.confidence,
        })
    elif rule == "SUCCESS_AFTER_FAILURES":
        out.append({
            "technique_id": "T1110", "reason": "successful logon following brute-force attempts",
            "confidence": detection.confidence,
        })
        out.append({
            "technique_id": "T1078", "reason": "successful login using an account after brute-force "
            "attempts; use of valid credentials", "confidence": detection.confidence,
        })
    elif rule == "ENCODED_POWERSHELL":
        out.append({
            "technique_id": "T1059.001", "reason": "PowerShell command executed (telemetry shows "
            "encoded PowerShell)", "confidence": detection.confidence,
        })
        out.append({
            "technique_id": "T1027", "reason": "PowerShell command delivered encoded rather than "
            "plain text", "confidence": detection.confidence,
        })
    elif rule == "CREDENTIAL_DUMP":
        execution_confirmed = bool(credential_execution_confirmed)
        if execution_confirmed:
            out.append({
                "technique_id": "T1003", "reason": "credential-dumping process creation with an LSASS target was observed; successful access or extraction is not established",
                "confidence": "MEDIUM",
            })
            out.append({
                "technique_id": "T1003.001", "reason": "process creation invoked a credential-dumping tool with LSASS as a target; successful memory access or extraction is not established",
                "confidence": "MEDIUM",
            })
        else:
            out.append({
                "technique_id": "T1003", "reason": "credential-dumping tool reference in telemetry; "
                "execution NOT confirmed", "confidence": "MEDIUM",
            })
            # T1003.001 does not meet the evidence bar for a confident mapping here.
    elif rule == "SUSPICIOUS_PROCESS":
        proc_names = {p.lower() for p in (meta.get("processes") or [])}
        if any("powershell" in p or "cmd" in p for p in proc_names):
            out.append({
                "technique_id": "T1059", "reason": "command/scripting interpreter executed",
                "confidence": detection.confidence,
            })
        explanation = getattr(detection, "explanation", "") or meta.get("explanation", "")
        if "download" in str(explanation).lower():
            out.append({
                "technique_id": "T1105", "reason": "agent behavior consistent with tool transfer",
                "confidence": "MEDIUM",
            })
        # T1204 is deliberately NOT mapped here: no user-interaction evidence is asserted.
    elif rule == "SPEARPHISHING":
        out.append({
            "technique_id": "T1566.001",
            "reason": "spearphishing email with a malicious attachment was delivered to a user",
            "confidence": detection.confidence,
        })
        if meta.get("user_interaction") and meta.get("execution_confirmed"):
            out.append({
                "technique_id": "T1204.002",
                "reason": "the user opened the attachment and a process executed (user execution)",
                "confidence": detection.confidence,
            })
    elif rule == "POSSIBLE_C2":
        meta_dests = meta.get("destinations") or []
        out.append({
            "technique_id": "T1071",
            "reason": "periodic outbound application-layer traffic to an external destination "
            "(C2 candidate, not confirmed)",
            "confidence": "LOW" if detection.confidence == "LOW" else "MEDIUM",
        })
        if meta.get("tls_or_http_metadata"):
            out.append({
                "technique_id": "T1071.001", "reason": "TLS/HTTP metadata present for the connection",
                "confidence": "MEDIUM",
            })
    elif rule == "LARGE_OUTBOUND":
        out.append({
            "technique_id": "T1048",
            "reason": "large outbound data transfer observed; exfiltration NOT confirmed - "
            "requires destination/process/data-classification evidence",
            "confidence": "LOW",
        })
    elif rule == "SUSPICIOUS_EXTERNAL_DEST":
        # External communication alone does not map to a specific ATT&CK technique.
        pass
    elif rule == "WZ_FAILED_LOGON":
        # Wazuh 4625/4771/4776 observations.  A single failed logon is not an
        # ATT&CK technique, so nothing is mapped below the brute-force bar.
        count = int(meta.get("failed_logon_events") or 0)
        if count >= THRESHOLD_BRUTE_FORCE_ATTEMPTS:
            users = meta.get("accounts") or []
            if len(users) >= 2:
                out.append({
                    "technique_id": "T1110.003", "reason": "repeated failed authentication "
                    "events against multiple accounts (password spraying indication)",
                    "confidence": detection.confidence,
                })
            else:
                out.append({
                    "technique_id": "T1110.001", "reason": "repeated failed authentication "
                    "events against a single account (password guessing indication)",
                    "confidence": detection.confidence,
                })
            out.append({
                "technique_id": "T1110", "reason": f"{count} Windows failed-logon events "
                "(4625/4771/4776) reported by Wazuh",
                "confidence": detection.confidence,
            })
        # Below the threshold: no technique.  T1110 is deliberately NOT mapped
        # for one or two failed logons.
    elif rule == "WZ_SUCCESSFUL_LOGON":
        # A successful logon is normal activity.  T1078 is only mapped when the
        # correlation engine has established that the logon followed failures.
        pass
    elif rule == "WZ_SERVICE_CONFIGURATION":
        # 7040/7045 is the event ATT&CK tracks under "Create or Modify System
        # Process: Windows Service".  Mapped at LOW confidence: the event proves
        # a service was configured, not that the change was hostile - Windows
        # records the same event during patching and product activation.
        out.append({
            "technique_id": "T1543.003", "reason": "a Windows service start type or installation "
            "was modified (7040/7045); this is the action ATT&CK tracks under Create or Modify "
            "System Process: Windows Service. The change is NOT confirmed to be malicious "
            "persistence - the event records no author, and routine patching and administration "
            "produce it too",
            "confidence": "LOW",
        })
    elif rule == "WZ_SCHEDULED_TASK":
        # 4698/4702 is the event ATT&CK tracks under "Scheduled Task/Job".  A
        # task that was merely registered has not run, so execution is not
        # claimed here.
        out.append({
            "technique_id": "T1053.005", "reason": "a scheduled task was created on the host "
            "(4698/4702), the scheduling mechanism ATT&CK tracks under Scheduled Task. The task "
            "is not shown to have executed and its action is not reported by the telemetry",
            "confidence": "LOW",
        })
    elif rule == "WZ_ACCOUNT_CREATION":
        # 4720 creates a *local* account, which is the T1136.001 sub-technique.
        # The account's later use is deliberately not claimed.
        out.append({
            "technique_id": "T1136.001", "reason": "a local user account was created (4720); the "
            "sub-technique is Local Account. The account is not shown to have been used for "
            "persistence, and account creation is routine administration",
            "confidence": "LOW",
        })
    elif rule == "WZ_GROUP_MODIFICATION":
        # T1098 (Account Manipulation) is deliberately NOT mapped: 4732 also
        # fires for ordinary group administration and an elevated-domain or
        # explicit-credentials membership, so the event alone does not show
        # the account was manipulated to retain access.
        pass
    elif rule == "WZ_ACCOUNT_LOCKOUT":
        # A lockout is the account protection control firing, not an ATT&CK
        # technique.  It is evidence about an authentication attempt, and the
        # attempt itself is already mapped by WZ_FAILED_LOGON / the correlator.
        pass
    elif rule == "WZ_AUDIT_LOG_CLEARED":
        # 1102/104 is the canonical indicator for clearing Windows event logs.
        # The event proves the log was cleared; it does not name who did it.
        out.append({
            "technique_id": "T1070.001", "reason": "the Security audit log was cleared "
            "(1102/104), removing the host's investigation record. The event does not record "
            "who cleared it, so no actor is asserted",
            "confidence": "MEDIUM",
        })
    elif rule == "WZ_POWERSHELL":
        # Reliable PowerShell evidence only (process image or PowerShell channel).
        out.append({
            "technique_id": "T1059.001", "reason": "PowerShell execution recorded by Wazuh "
            "telemetry (process creation or PowerShell event channel)",
            "confidence": detection.confidence,
        })
        if meta.get("encoded"):
            out.append({
                "technique_id": "T1027", "reason": "PowerShell arguments were encoded rather "
                "than written in plain text",
                "confidence": detection.confidence,
            })

    # Damage control: never emit fabricated technique names.
    for item in out:
        item["technique_name"] = CURATED_TECHNIQUE_INFO.get(
            item["technique_id"], {}).get("name", item["technique_id"])
        item["tactic"] = CURATED_TECHNIQUE_INFO.get(item["technique_id"], {}).get(
            "tactic", get_tactic(item["technique_id"]))
    return out


def map_correlation_to_techniques(correlation) -> list[dict[str, Any]]:
    """Additional technique mappings contributed solely by correlation structure."""
    name = correlation.correlation_name.lower()
    meta = correlation.metadata or {}
    out: list[dict[str, Any]] = []
    if name == WAZUH_AUTH_CORRELATION_NAME:
        # Repeated failed logons followed by a successful logon.  T1110 requires
        # the failure count the correlation engine actually observed.
        failures = int(meta.get("failed_logon_events") or 0)
        if failures >= THRESHOLD_BRUTE_FORCE_ATTEMPTS:
            accounts = meta.get("accounts") or []
            if len(accounts) >= 2:
                out.append({"technique_id": "T1110.003", "reason": "repeated failed logons "
                             "against multiple accounts (password spraying indication)",
                             "confidence": correlation.confidence})
            else:
                out.append({"technique_id": "T1110.001", "reason": "repeated failed logons "
                             "against a single account (password guessing indication)",
                             "confidence": correlation.confidence})
        out.append({
            "technique_id": "T1110", "reason": f"{failures} failed logon event(s) followed by "
            "a successful logon for the same account inside the configured window",
            "confidence": correlation.confidence,
        })
        out.append({
            "technique_id": "T1078", "reason": "an account authenticated successfully after "
            "repeated failures; the credential was valid at that point",
            "confidence": correlation.confidence,
        })
    elif "brute-force" in name and "account compromise" in name:
        out.append({"technique_id": "T1110", "reason": "brute force then successful logon",
                    "confidence": correlation.confidence})
        out.append({"technique_id": "T1078", "reason": "post-brute-force account use",
                    "confidence": correlation.confidence})
    elif "post-compromise" in name:
        out.append({"technique_id": "T1059.001", "reason": "encoded scripting before outbound activity",
                    "confidence": correlation.confidence})
    elif "c2" in name and "possible c2 beaconing" in name:
        out.append({"technique_id": "T1071", "reason": "periodic external connections from candidate C2",
                    "confidence": correlation.confidence})
    elif "data exfiltration" in name:
        out.append({"technique_id": "T1048", "reason": "large external transfer candidate",
                    "confidence": correlation.confidence})
    for item in out:
        item["technique_name"] = CURATED_TECHNIQUE_INFO.get(item["technique_id"], {}).get(
            "name", item["technique_id"])
        item["tactic"] = CURATED_TECHNIQUE_INFO.get(item["technique_id"], {}).get(
            "tactic", get_tactic(item["technique_id"]))
    return out


def build_verified_mappings(store, detections, correlations) -> AttackMappingReport:
    """Produce the evidence-driven ATT&CK report.

    The LLM is never consulted; every technique ID originates from this
    verified mapping table and is gated by evidence.
    """
    report = AttackMappingReport()
    merged: dict[str, AttackTechnique] = {}
    seen_keys: set[str] = set()

    def add(technique_id, name, tactic, eids, reason, confidence, source, status="mapped"):
        if technique_id in seen_keys:
            existing = merged[technique_id]
            existing.evidence_ids = sorted(set(existing.evidence_ids) | set(eids))
            existing.confidence = max_conf(existing.confidence, confidence)
            existing.mapping_reason = reason
            existing.source = source
            return existing
        seen_keys.add(technique_id)
        t = AttackTechnique(
            technique_id=technique_id,
            technique_name=name,
            tactic=tactic,
            evidence_ids=sorted(set(eids)),
            mapping_reason=reason,
            confidence=confidence,
            status=status,
            source=source,
        )
        merged[technique_id] = t
        report.techniques.append(t)
        return t

    for det in detections:
        credential_exec = None
        if det.rule_id == "CREDENTIAL_DUMP":
            linked = {e.evidence_id: e for e in store.items()}
            credential_exec = any(
                trustworthy_credential_execution(linked[eid])
                for eid in det.evidence_ids if eid in linked
            )
        for item in map_detection_to_techniques(det, credential_exec):
            add(item["technique_id"], item["technique_name"], item["tactic"],
                det.evidence_ids, item["reason"], item["confidence"], f"detection {det.detection_id}")

    for corr in correlations:
        for item in map_correlation_to_techniques(corr):
            add(item["technique_id"], item["technique_name"], item["tactic"],
                corr.evidence_ids, item["reason"], item["confidence"], f"correlation {corr.correlation_id}")

    # ------------------------------------------------------------------
    # Explicitly NOT confident mappings (insufficient evidence)
    # ------------------------------------------------------------------
    _register_unconfident(report, store, detections)

    return report


def _register_unconfident(report: AttackMappingReport, store, detections=()) -> None:
    """Add techniques that were considered but lack evidence (never guess).

    T1204 (User Execution) and T1055 (Process Injection) are never mapped
    automatically: they require explicit user-interaction / injection evidence.
    """
    all_text = _evidence_blob(store).lower()
    candidates: list[tuple[str, str]] = []

    if re.search(r"process\s*inject|dll\s*inject|virtualalloc|createremotethread", all_text):
        candidates.append(("T1055", "process-injection terminology observed but no injection evidence"))
    credential_refs = [e for e in store.items() if e.event_type == "credential_dump_reference"]
    by_id = {e.evidence_id: e for e in store.items()}
    credential_execution_confirmed = any(
        d.rule_id == "CREDENTIAL_DUMP" and any(
            trustworthy_credential_execution(by_id[eid])
            for eid in d.evidence_ids if eid in by_id
        )
        for d in detections
    )
    credential_leads = [d for d in detections if d.rule_id == "CREDENTIAL_DUMP"
                        and not any(trustworthy_credential_execution(by_id[eid])
                                    for eid in d.evidence_ids if eid in by_id)]
    if (credential_refs or credential_leads) and not credential_execution_confirmed:
        candidates.append(("T1003.001", "credential-dumping tool reference observed; this is a lead only, and LSASS memory access or credential dumping execution is not confirmed"))
    if any(e.event_type == "encoded_powershell" for e in store.items()):
        candidates.append(("T1140", "encoded PowerShell may require deobfuscation to analyze"))

    for tid, reason in candidates:
        info = CURATED_TECHNIQUE_INFO.get(tid, {})
        tech = AttackTechnique(
            technique_id=tid,
            technique_name=info.get("name", tid),
            tactic=info.get("tactic", "Unknown"),
            evidence_ids=(sorted({e.evidence_id for e in credential_refs}
                                 | {eid for d in credential_leads for eid in d.evidence_ids})
                          if tid == "T1003.001" else []),
            mapping_reason=reason,
            confidence="LOW",
            status="not_confidently_mapped",
            source="insufficient_evidence",
        )
        report.not_confidently_mapped.append(tech)


def _evidence_blob(store) -> str:
    parts = []
    for e in store.items():
        parts.append(json.dumps(e.as_dict(), default=str))
        if e.raw_event is not None:
            parts.append(json.dumps(e.raw_event, default=str))
    return "\n".join(parts)


def max_conf(a: str, b: str) -> str:
    rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    return {0: "LOW", 1: "MEDIUM", 2: "HIGH"}[max(rank.get(a, 0), rank.get(b, 0))]


# ---------------------------------------------------------------------------
# Legacy heuristic keyword matcher (kept for backward compatibility)
# ---------------------------------------------------------------------------
TECHNIQUE_KEYWORDS: dict[str, list[str]] = {
    "T1110": ["brute-force", "brute force", "password spray", "credential stuffing"],
    "T1110.001": ["brute force: password guessing"],
    "T1110.003": ["brute force: password spraying"],
    "T1059.001": ["powershell", "encoded powershell", "mimikatz"],
    "T1566.001": ["spearphishing attachment", "spearphishing email", "malicious attachment"],
    "T1204.002": ["user opened", "opened the attachment", "malicious file", "malicious document"],
    "T1055": ["process injection", "dll injection"],
    "T1053.005": ["scheduled task", "schtasks"],
    "T1071": ["application layer protocol", "c2 beacon", "beaconing", "c2"],
    "T1071.001": ["web protocol", "http c2"],
    "T1071.004": ["dns", "dns c2"],
    "T1041": ["exfiltration", "data exfiltration", "outbound data", "data transfer"],
    "T1048": ["exfiltration over alternative protocol"],
    "T1048.001": ["exfiltration over ftp"],
    "T1567": ["exfiltration over web service"],
    "T1078": ["valid accounts", "credential access"],
    "T1078.001": ["default accounts"],
    "T1078.002": ["domain accounts"],
    "T1078.004": ["cloud accounts"],
    "T1003": ["credential dumping", "lsass", "sam", "ntds"],
    "T1003.001": ["lsass memory", "credential dumping"],
    "T1555": ["credentials from password stores"],
    "T1133": ["external remote services"],
    "T1021": ["remote services"],
    "T1021.002": ["smb/windows admin shares"],
    "T1021.006": ["windows remote management"],
    "T1055.001": ["dynamic-link library injection"],
    "T1562.001": ["disable or modify tools"],
    "T1027": ["obfuscated files or information", "encoded"],
    "T1140": ["deobfuscate files or information"],
    "T1036": ["masquerading"],
    "T1059": ["command and scripting interpreter"],
    "T1547.001": ["registry run keys / startup folder"],
    "T1543": ["create or modify system process"],
    "T1547": ["boot or logon autostart execution"],
    "T1569": ["system services"],
    "T1562": ["impair defenses"],
    "T1027.001": ["binary padding"],
    "T1553": ["subvert trust controls"],
    "T1105": ["ingress tool transfer"],
    "T1190": ["exploit public-facing application"],
    "T1134": ["access token manipulation"],
    "T1087": ["account discovery"],
    "T1082": ["system information discovery"],
    "T1016": ["system network configuration discovery"],
    "T1049": ["system network connections discovery"],
    "T1033": ["system owner/user discovery"],
    "T1486": ["data encrypted for impact"],
    "T1489": ["service stop"],
    "T1484": ["domain policy modification"],
}

TACTIC_MAP: dict[str, str] = {
    "T1110": "Credential Access",
    "T1059": "Execution",
    "T1055": "Defense Evasion",
    "T1053": "Execution",
    "T1204": "Execution",
    "T1566": "Initial Access",
    "T1071": "Command and Control",
    "T1041": "Exfiltration",
    "T1048": "Exfiltration",
    "T1567": "Exfiltration",
    "T1078": "Persistence",
    "T1003": "Credential Access",
    "T1555": "Credential Access",
    "T1133": "Initial Access",
    "T1021": "Lateral Movement",
    "T1562": "Defense Evasion",
    "T1027": "Defense Evasion",
    "T1140": "Defense Evasion",
    "T1036": "Defense Evasion",
    "T1547": "Persistence",
    "T1543": "Persistence",
    "T1569": "Execution",
    "T1105": "Resource Development",
    "T1190": "Initial Access",
    "T1134": "Defense Evasion",
    "T1087": "Discovery",
    "T1082": "Discovery",
    "T1016": "Discovery",
    "T1049": "Discovery",
    "T1033": "Discovery",
    "T1486": "Impact",
    "T1489": "Impact",
    "T1484": "Impact",
}


def parse_attack_stix(path: str) -> dict[str, dict[str, str]]:
    with open(path, "r", encoding="utf-8") as fh:
        stix = json.load(fh)
    return build_technique_index(stix)


def download_attack(cache_path: str) -> dict[str, Any]:
    if os.path.isfile(cache_path):
        logger.info("Using cached ATT&CK data: %s", cache_path)
        with open(cache_path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    logger.info("Downloading MITRE ATT&CK enterprise data...")
    resp = requests.get(STIX_URL, timeout=120)
    resp.raise_for_status()
    data = resp.json()
    with open(cache_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    logger.info("ATT&CK data cached to %s (%d bytes)", cache_path, os.path.getsize(cache_path))
    return data


def build_technique_index(stix_data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for obj in stix_data.get("objects", []):
        if obj.get("type") == "attack-pattern" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tid = ref.get("external_id", "")
                    if tid:
                        index[tid] = {
                            "name": obj.get("name", ""),
                            "description": obj.get("description", ""),
                            "url": ref.get("url", TECHNIQUE_URL.format(tid)),
                        }
    return index


def match_event(event: dict[str, Any], technique_index: dict[str, dict[str, Any]]) -> list[str]:
    """Legacy keyword matcher (kept for backward compatibility)."""
    text = json.dumps(event, default=str).lower()
    matched = []
    for tid, keywords in TECHNIQUE_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            if tid in technique_index:
                matched.append(tid)
    base_tids = set()
    for tid in matched:
        parts = tid.split(".")
        if len(parts) > 1:
            base_tids.add(parts[0])
    return sorted(set(matched) - base_tids, key=lambda x: (x.split(".")[0], x))


def get_tactic(tid: str) -> str:
    base = tid.split(".")[0]
    return TACTIC_MAP.get(base, TACTIC_MAP.get(tid, "Unknown"))


# ---------------------------------------------------------------------------
# CLI (legacy heuristic pipeline, preserved)
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Map SOC events to MITRE ATT&CK techniques.")
    parser.add_argument("--input", required=True, help="Path to enriched events .jsonl.")
    parser.add_argument("--output-dir", default=None, help="Output directory.")
    parser.add_argument("--output-file", default="mapped.jsonl", help="Output file name.")
    parser.add_argument("--attack-data", default=None, help="Path to enterprise-attack.json.")
    parser.add_argument("--cache", default=None, help="Cache path for ATT&CK data.")
    parser.add_argument("--download", action="store_true", help="Download ATT&CK data if not cached.")
    args = parser.parse_args()

    output_dir = os.path.abspath(args.output_dir or os.getcwd())
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, args.output_file)

    cache = args.cache or os.path.join(output_dir, "enterprise-attack.json")
    if args.attack_data:
        stix_data = parse_attack_stix(args.attack_data)
    elif args.download:
        stix_data = download_attack(cache)
    else:
        raise SystemExit("No ATT&CK data provided. Use --attack-data or --download.")

    technique_index = build_technique_index(stix_data)
    logger.info("Loaded %d techniques from ATT&CK data", len(technique_index))

    mapped = 0
    with open(output_path, "w", encoding="utf-8") as out:
        with open(args.input, "r", encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                matched_tids = match_event(event, technique_index)
                techniques = []
                tactics = set()
                for tid in matched_tids:
                    info = technique_index.get(tid, {})
                    t_name = info.get("name", CURATED_TECHNIQUE_INFO.get(tid, {}).get("name", tid))
                    t_url = info.get("url", TECHNIQUE_URL.format(tid))
                    tactic = get_tactic(tid)
                    tactics.add(tactic)
                    techniques.append({
                        "technique_id": tid,
                        "technique_name": t_name,
                        "tactic": tactic,
                        "url": t_url,
                    })
                event["mitre_mapping"] = {
                    "techniques": techniques,
                    "tactics": sorted(tactics),
                    "tactic_urls": [TACTIC_URL.format(t.lower().replace(" ", "-")) for t in sorted(tactics)],
                }
                out.write(json.dumps(event, default=str) + "\n")
                mapped += 1
    logger.info("Mapped %d events to %s", mapped, output_path)


if __name__ == "__main__":
    main()

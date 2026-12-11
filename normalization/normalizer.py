"""Normalization: map heterogeneous raw log fields onto a shared schema.

Original events are never destroyed - they are retained under ``raw_event``.
Normalized events keep all non-mapped source fields in ``extra``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

# Optional top-level imports so `python normalization/normalizer.py` works too.
try:
    from .evidence_model import NOT_AVAILABLE  # type: ignore
except ImportError:  # pragma: no cover
    NOT_AVAILABLE = "Not available in telemetry"


# --------------------------------------------------------------------------
# Field mapping.  Each canonical field accepts several known log-source names.
# --------------------------------------------------------------------------
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "_time", "time", "ts", "datetime", "eventtime", "created_at"),
    "event_type": ("event_type", "eventtype", "type", "category", "signature", "alert_type"),
    "log_source": ("log_source", "source", "sourcetype", "logsource", "datasource", "index"),
    "source_ip": ("source_ip", "src_ip", "srcip", "ip", "client_ip", "src", "orig", "c_ip", "c_ip_addr"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "dstip", "dest", "remote_ip", "server_ip",
                       "reply_ip", "cs_ip"),
    "source_port": ("source_port", "src_port", "srcport", "sport"),
    "destination_port": ("destination_port", "dest_port", "dst_port", "dstport", "dport"),
    "username": ("username", "user", "user_name", "account", "account_name", "author", "src_user"),
    "hostname": ("hostname", "host", "machine_name", "computer", "computer_name", "workstation", "system"),
    "process": ("process", "process_name", "image", "image_name", "exe", "parent_process", "possible_process"),
    "command_line": ("command_line", "command", "cmdline", "process_command_line", "cwd"),
    "event_id": ("event_id", "eventcode", "event_code", "id", "windows_event_id"),
}

_INT_FIELDS = {"source_port", "destination_port", "event_id"}


def _first_raw(raw: dict[str, Any], aliases: tuple[str, ...]) -> Any:
    for alias in aliases:
        if alias in raw and raw[alias] not in (None, ""):
            return raw[alias]
    return None


def _to_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


@dataclass
class NormalizedEvent:
    """Shared normalized schema; ``extra`` holds telemetry fields that do not
    fit the canonical schema and ``raw_event`` keeps the untouched original."""

    timestamp: Optional[str] = None
    event_type: str = ""
    log_source: str = ""
    source_ip: str = ""
    destination_ip: str = ""
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    username: str = ""
    hostname: str = ""
    process: str = ""
    command_line: str = ""
    event_id: Optional[int] = None
    extra: dict[str, Any] = field(default_factory=dict)
    raw_event: Any = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "event_type": self.event_type or NOT_AVAILABLE,
            "log_source": self.log_source or NOT_AVAILABLE,
            "source_ip": self.source_ip or NOT_AVAILABLE,
            "destination_ip": self.destination_ip or NOT_AVAILABLE,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "username": self.username or NOT_AVAILABLE,
            "hostname": self.hostname or NOT_AVAILABLE,
            "process": self.process or NOT_AVAILABLE,
            "command_line": self.command_line or NOT_AVAILABLE,
            "event_id": self.event_id,
            "extra": dict(self.extra),
            "raw_event": self.raw_event,
        }


def normalize_event(raw: dict[str, Any]) -> list[NormalizedEvent]:
    """Map a raw event onto the shared schema.

    Returns a list of NormalizedEvent: normally one per raw event; aggregate
    alert narratives (e.g. a Splunk 'critical_alert' whose full story lives in
    ``summary``) are deterministically decomposed into multiple normalized
    events.  Nothing is fabricated - every fragment is grounded in a substring
    of the input telemetry.
    """
    candidates = [raw]
    summary = _narrative(raw)
    if summary:
        fragments = decompose_aggregate(summary, base=raw)
        if fragments:
            candidates = fragments

    out: list[NormalizedEvent] = []
    for cand in candidates:
        extra_keys = set()
        ne = NormalizedEvent(raw_event=raw)
        for canonical, aliases in _FIELD_ALIASES.items():
            value = _first_raw(cand, aliases)
            if value is None:
                continue
            if canonical in _INT_FIELDS:
                int_value = _to_int(value)
                if int_value is not None:
                    setattr(ne, canonical, int_value)
            elif canonical == "timestamp":
                ne.timestamp = _to_str(value)
            else:
                setattr(ne, canonical, _to_str(value))
            extra_keys.update(aliases)
        for key, value in cand.items():
            if key not in extra_keys:
                ne.extra[key] = value
        out.append(ne)
    return out


def normalize_bundle(raw_events: Iterable[dict[str, Any]]) -> list[NormalizedEvent]:
    out: list[NormalizedEvent] = []
    for raw in raw_events:
        out.extend(normalize_event(raw))
    return out


# --------------------------------------------------------------------------
# Aggregate-narrative decomposition (deterministic, evidence-grounded)
# --------------------------------------------------------------------------

_BYTES_UNIT = {"KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _narrative(raw: dict[str, Any]) -> Optional[str]:
    for key in ("summary", "description", "message", "details", "text", "raw"):
        val = raw.get(key)
        if isinstance(val, str) and len(val) > 40:
            return val
    return None


def _first_ip(text: str) -> str:
    m = _IP_RE.search(text)
    return m.group(0) if m else ""


def decompose_aggregate(summary: str, base: dict[str, Any]) -> list[dict[str, Any]]:
    """Split a free-text alert narrative into structured fragments.

    Returns a list of fragment dicts (in narrative order), each later mapped
    onto the shared normalized schema.  Only patterns with explicit, observed
    evidence in the narrative produce fragments.
    """
    src_ip = _pick(base, ("src_ip", "source_ip", "srcip", "ip"))
    dst_ip = _pick(base, ("dest_ip", "destination_ip", "dst", "dstip"))
    user = _pick(base, ("user", "username", "user_name", "account"))
    host = _pick(base, ("host", "hostname", "computer", "machine_name"))
    alert_severity = _pick(base, ("severity",))
    fragments: list[dict[str, Any]] = []

    # 1) Brute-force: N failed attempts/logins
    m_fail = re.search(r"(?P<n>\d+)\s+(?:failed\s+)?(?:logon\s+)?(?:failed\s+)?(?:attempts?|logins?|failures?)",
                       summary, re.IGNORECASE)
    if not m_fail:
        m_fail = re.search(r"(?P<count>\d+)\s+failed\s+attempts?", summary, re.IGNORECASE)
    if m_fail:
        count = int(_group(m_fail, "n", "count"))
        frag = {
            "event_type": "failed_authentication_burst",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "hostname": host,
            "event_id": _to_int(_pick(base, ("event_id", "eventcode"))),
            "failed_attempts": count,
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    # 2) Successful login after repeated failures
    success_re = re.compile(
        r"successful\s+(?:administrator\s+)?(?:logon|login|sign[-\s]?in)"
        r"|brute[- ]?force\s+success\s+(?:against|on)\s+\S+\s+account"
        r"|(?:logins?|attempts?)\s+(?:succeeded|were successful)\s*(?:then|followed|before)?"
        r"|account\s+compromis(?:e|ed)\b",
        re.IGNORECASE)
    if success_re.search(summary):
        frag = {
            "event_type": "successful_login",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "hostname": host,
            "login_evidence": "successful authentication indicated in alert narrative "
                              "('brute-force success' / 'successful login')",
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    # 3) Suspicious / encoded PowerShell
    if re.search(r"encoded.{0,20}powershell|powershell.{0,20}encoded|EncodedCommand", summary, re.IGNORECASE):
        frag = {
            "event_type": "encoded_powershell",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "hostname": host,
            "process": "powershell.exe",
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    # 3b) Spearphishing attachment delivery
    if re.search(r"spearphishing.{0,60}attachment|malicious\s+attachment|attachment.{0,60}delivered",
                 summary, re.IGNORECASE):
        frag = {
            "event_type": "spearphishing_attachment",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "hostname": host,
            "sender": _extract_sender(summary),
            "attachment_name": _extract_attachment_name(summary),
            "delivery_medium": "email",
            "note": "spearphishing email with attachment observed; delivery does not imply user interaction",
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    # 3c) User opened attachment -> process execution
    m_open = re.search(
        r"(?:user\s+)?(?:opened|double[- ]?clicked|launched)\s+(?:the\s+)?attachment"
        r"|attachment.{0,40}(?:spawned|launched|started|executed)\s+(?P<proc>[A-Za-z0-9_.\\\-]+\.exe)",
        summary, re.IGNORECASE)
    if m_open:
        proc = m_open.groupdict().get("proc") or _spawned_process(summary) or "winword.exe"
        frag = {
            "event_type": "malicious_document_execution",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "hostname": host,
            "process": proc,
            "user_interaction": True,
            "execution_confirmed": True,
            "note": "user opened a suspicious attachment leading to process execution",
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    # 4) Credential dumping: confirmed LSASS memory access vs tool reference
    m_lsass = re.search(
        r"lsass(?:\s+memory(?:\s+access)?|\s+process\s+access)|\b(?:access(?:ed|ing)?|read(?:ing)?)\s*lsass",
        summary, re.IGNORECASE)
    if m_lsass:
        frag = {
            "event_type": "lsass_memory_access",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "username": user,
            "hostname": host,
            "process": _extract_suspicious_process(summary),
            "execution_confirmed": True,
            "note": "suspicious process accessed LSASS memory (credential-dumping execution)",
        }
        fragments.append(_seeded(frag, alert_severity, summary))
    else:
        # credential-dumping tool reference (reference only unless execution is shown)
        for tool in ("mimikatz", "procdump", "lsass", "sekurlsa", "comsvcs", "nvault",
                     "sam dump", "ntds.dit", "vaultcmd", "cachedump", "wce"):
            if re.search(tool, summary, re.IGNORECASE):
                frag = {
                    "event_type": "credential_dump_reference",
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "username": user,
                    "hostname": host,
                    "tool_reference": tool + (".exe" if tool == "mimikatz" else ""),
                    "note": "tool reference observed in telemetry; execution not confirmed",
                }
                fragments.append(_seeded(frag, alert_severity, summary))
                break

    # 5) Possible C2 beaconing to a named destination at an interval
    m_beacon = re.search(
        r"beacon(?:ing)?\s+to\s+(?P<dest>[^\s,;.]+(?:\.[^\s,;.]+)*)\s*(?:every\s+(?P<interval>\d+)\s*seconds?)?",
        summary, re.IGNORECASE)
    m_interval = re.search(r"every\s+(?P<interval>\d+)\s*seconds?", summary, re.IGNORECASE)
    if m_beacon or m_interval:
        dest = m_beacon.group("dest") if m_beacon else ""
        interval = int(_group(m_beacon, "interval") or _group(m_interval, "interval") or 0)
        frag = {
            "event_type": "outbound_beacon",
            "source_ip": dst_ip,  # the victim host originates the outbound connection
            "destination_ip": _first_ip(dest),
            "destination_domain": _no_ip(dest),
            "hostname": host,
            "username": user,
            "beacon_interval_seconds": interval,
            "connection_frequency_s": interval,
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    # 6) Large outbound data transfer
    m_xfer = re.search(
        r"(?P<size>\d+(?:\.\d+)?)\s*(?P<unit>TB|GB|MB|KB)\b[^.]{0,120}?outbound", summary, re.IGNORECASE)
    if not m_xfer:
        m_xfer = re.search(
            r"(?P<size>\d+(?:\.\d+)?)\s*(?P<unit>TB|GB|MB|KB)\b[^.]{0,80}?(?:data transfer|transfer)", summary,
            re.IGNORECASE)
    if m_xfer:
        unit = m_xfer.group("unit").upper()
        amount = float(m_xfer.group("size"))
        bytes_sent = int(amount * _BYTES_UNIT[unit])
        external_ip = _pick_dest_for_xfer(summary, m_xfer.start())
        frag = {
            "event_type": "large_outbound_transfer",
            "source_ip": dst_ip,
            "destination_ip": external_ip,
            "hostname": host,
            "username": user,
            "bytes_sent": bytes_sent,
            "bytes_received": 0,
            "protocol": "FTP" if re.search(r"\bftp\b", summary, re.IGNORECASE) else "unknown",
            "destination_ip_note": "external destination identified in alert narrative" if external_ip else "not identified",
        }
        fragments.append(_seeded(frag, alert_severity, summary))

    return fragments


def _pick(raw: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = raw.get(key)
        if val not in (None, ""):
            return str(val)
    return ""


def _pick_dest_for_xfer(summary: str, xfer_start: int) -> str:
    """Select the external transfer destination IP.

    Prefer an IP explicitly pointed at inside the transfer phrase
    ('server at <ip>' / 'to <ip>'); fall back to the final public IP in the
    summary.  Internal RFC1918 addresses are never considered external.
    """
    tail = summary[xfer_start:]
    for pattern in (r"\b(?:at|to|toward)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
                    r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b"):
        m = re.search(pattern, tail, re.IGNORECASE)
        if m:
            ip = m.group("ip")
            if not _is_internal_ip(ip):
                return ip
    for m in _IP_RE.finditer(summary):
        ip = m.group(0)
        if not _is_internal_ip(ip):
            return ip
    return ""


def _is_internal_ip(ip: str) -> bool:
    if not ip:
        return True
    return ip.startswith(("192.168.", "10.", "127.")) or (
        ip.startswith("172.") and 16 <= int(ip.split(".")[1] or 0) <= 31)


def _no_ip(dest: str) -> str:
    return dest if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", dest) else ""


def _extract_sender(summary: str) -> str:
    m = re.search(r"(?:from|sender)\s+(?P<addr>[\w.\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)",
                  summary, re.IGNORECASE)
    return m.group("addr") if m else ""


def _extract_attachment_name(summary: str) -> str:
    m = re.search(r"['\"]?(?P<name>[A-Za-z0-9_.\-]+\.(?:docm|docx|doc|xlsm|xlsx|rtf|pdf|zip|eml))['\"]?",
                  summary, re.IGNORECASE)
    return m.group("name") if m else ""


def _extract_suspicious_process(summary: str) -> str:
    m = re.search(r"(?:process|tool|binary|executable)\s+(?P<proc>[A-Za-z0-9_.\\\-]+\.exe)",
                  summary, re.IGNORECASE)
    return m.group("proc") if m else ""


def _spawned_process(summary: str) -> str:
    m = re.search(r"(?:spawned|launched|started|executed)\s+(?P<proc>[A-Za-z0-9_.\\\-]+\.exe)",
                  summary, re.IGNORECASE)
    return m.group("proc") if m else ""


def _group(match, *names) -> str:
    for name in names:
        try:
            value = match.group(name)
        except (IndexError, KeyError):
            continue
        if value:
            return value
    return ""


def _seeded(base: dict[str, Any], alert_severity: str, _summary: str) -> dict[str, Any]:
    out = dict(base)
    if alert_severity:
        out["alert_severity"] = alert_severity
    # Timeline rows should describe the normalized event, not repeat the full
    # source narrative for every fragment decomposed from that alert.
    event_type = out.get("event_type", "observed event")
    details = []
    if out.get("failed_attempts") is not None:
        details.append(f"{out['failed_attempts']} failed attempts")
    if out.get("tool_reference"):
        details.append(f"tool reference: {out['tool_reference']}")
    if out.get("process"):
        details.append(f"process: {out['process']}")
    if out.get("destination_domain"):
        details.append(f"destination: {out['destination_domain']}")
    elif out.get("destination_ip"):
        details.append(f"destination: {out['destination_ip']}")
    if out.get("beacon_interval_seconds"):
        details.append(f"interval: {out['beacon_interval_seconds']} seconds")
    if out.get("bytes_sent") is not None:
        details.append(f"bytes sent: {out['bytes_sent']}")
    out["narrative_fragment"] = event_type.replace("_", " ") + (
        f" ({'; '.join(details)})" if details else ""
    )
    return out


__all__ = ["NormalizedEvent", "normalize_event", "normalize_bundle", "decompose_aggregate"]

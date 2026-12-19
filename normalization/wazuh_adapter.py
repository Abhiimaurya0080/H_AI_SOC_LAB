"""Wazuh -> normalized-schema adapter.

The existing :mod:`normalization.normalizer` is **not** modified.  This adapter
feeds it: every function returns the same
:class:`normalization.normalizer.NormalizedEvent` the rest of the pipeline
already consumes, so evidence extraction, detection, correlation, IOC analysis,
ATT&CK mapping, confidence and severity all work unchanged.

Grounding rules
---------------
1. ``raw_event`` always holds the untouched Wazuh document, so an analyst can
   trace ``Detection -> Evidence -> original Wazuh event``.
2. Nothing is invented.  A field Wazuh did not report is ``None``/``""`` and is
   rendered as *Not available in telemetry* by the existing report layer.
3. A Windows event is telemetry, not an attack.  ``event_type`` describes what
   the endpoint reported; maliciousness is decided by the deterministic engines.
4. PowerShell activity is only asserted when the document contains reliable
   PowerShell evidence (a PowerShell process image or a PowerShell event
   channel plus a PowerShell event id).
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

from ingestion.wazuh_client import parse_timestamp
from normalization.normalizer import NormalizedEvent
from simulation import REAL_WAZUH_PROVENANCE, simulation_metadata

# ---------------------------------------------------------------------------
# Windows event-id vocabulary (deterministic, no guessing)
# ---------------------------------------------------------------------------
FAILED_LOGON_EVENT_IDS = (4625, 4771, 4776)
SUCCESS_LOGON_EVENT_IDS = (4624,)
EXPLICIT_CREDENTIAL_LOGON_EVENT_IDS = (4648,)
PROCESS_CREATION_EVENT_IDS = (4688, 1)          # 1 = Sysmon event id 1
PROCESS_TERMINATION_EVENT_IDS = (4689, 5)
SERVICE_INSTALL_EVENT_IDS = (7045, 7040)
ACCOUNT_MANAGEMENT_EVENT_IDS = (4720, 4722, 4724, 4725, 4726, 4732, 4738, 4747, 4756)
USER_LOGON_AUDIT_EVENT_IDS = (4768, 4769, 4770)

# Windows Security-channel event ids that are typed on their own because the
# detection rules report them as distinct observations.  Additive: an event id
# already covered above keeps its existing type.
#   4698 / 4702 -> a scheduled task was created on the host
#   4740        -> an account was locked out by the lockout policy
#   1102 / 104  -> the audit log / event log was cleared
SCHEDULED_TASK_EVENT_IDS = (4698, 4702)
ACCOUNT_LOCKOUT_EVENT_IDS = (4740,)
AUDIT_LOG_CLEARED_EVENT_IDS = (1102, 104)

LOGON_TYPE_NAMES = {
    2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock",
    8: "NetworkCleartext", 9: "NewCredentials", 10: "RemoteInteractive",
    11: "CachedInteractive",
}

POWERSHELL_BINARIES = {"powershell.exe", "powershell_ise.exe", "pwsh.exe", "pwsh", "powershell"}
POWERSHELL_CHANNELS = {
    "microsoft-windows-powershell/operational",
    "windows powershell",
    "microsoft-windows-powershell",
}
POWERSHELL_EVENT_IDS = {400, 403, 600, 800, 4100, 4103, 4104, 4105, 4106}

ENCODED_PS_RE = re.compile(
    r"-enc(?:odedcommand)?\b|encodedcommand|frombase64string|-e\s+[A-Za-z0-9+/=]{16,}|base64",
    re.IGNORECASE,
)

SYSMON_CHANNELS = {"microsoft-windows-sysmon/operational", "sysmon"}

# Ordered candidate keys.  Only these names are trusted for network fields, so
# a value is never inferred from free text.
_SOURCE_IP_KEYS = ("SourceIp", "SourceIP", "src_ip", "source_ip", "ClientAddress",
                   "IpAddress", "ip_address", "WorkstationName")
_DEST_IP_KEYS = ("DestinationIp", "DestinationIP", "dst_ip", "destination_ip",
                 "DestIp", "dest_ip")
_SOURCE_PORT_KEYS = ("SourcePort", "SourcePortNumber", "source_port", "src_port")
_DEST_PORT_KEYS = ("DestinationPort", "DestinationPortNumber", "destination_port", "dst_port")
_USER_KEYS = ("TargetUserName", "SubjectUserName", "AccountName", "Account", "user",
              "username", "User")
_PROCESS_KEYS = ("NewProcessName", "ProcessName", "Image", "image", "ProcessPath",
                 "SourceImage", "CurrentDirectory")
_COMMAND_KEYS = ("CommandLine", "ProcessCommandLine", "command_line", "CommandLineText",
                 "HostApplication", "ScriptBlockText", "Payload", "ParentCommandLine")
_PARENT_PROCESS_KEYS = ("ParentProcessName", "ParentImage", "parent_image", "ParentProcess")
_PARENT_COMMAND_KEYS = ("ParentCommandLine", "parent_command_line")
_WORKSTATION_KEYS = ("WorkstationName", "Workstation", "SourceWorkstation")

_URL_KEYS = ("url", "url_full", "url_full_no_query", "SourceUrl", "DestinationUrl",
             "RequestUrl", "uri", "Uri")
# Only explicit network destination/DNS-query names are eligible. Generic
# domain fields often carry a Windows/Active Directory identity domain.
_DOMAIN_KEYS = ("question", "DestinationHostname")
_HASH_KEYS = ("hash", "Hash", "file_hash", "Hashes", "sha256", "md5", "SHA256", "MD5")

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
URL_RE = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)
#: Suffixes that look like a domain to a regex but are really file names.
_NON_DOMAIN_SUFFIXES = {
    "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "scr", "cpl", "lnk",
    "msi", "txt", "log", "tmp", "dat", "inf", "json", "xml", "pdb", "drv",
}


# ---------------------------------------------------------------------------
# Low-level Wazuh field access (all tolerant, never raising)
# ---------------------------------------------------------------------------
def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _get(container: Any, key: str) -> Any:
    if isinstance(container, dict):
        return container.get(key)
    return None


def _scalar(value: Any) -> Any:
    """Unwrap a field Wazuh reported as an object instead of a scalar.

    Some decoders emit ``{"ip": "1.2.3.4", "source_name": "..."}`` where a
    string was expected.  The value is unwrapped, never inferred: only the
    address-like sub-keys are accepted, so no field is invented.
    """
    if isinstance(value, dict):
        for key in ("ip", "address", "value", "source_name", "hostname", "name"):
            nested = value.get(key)
            if isinstance(nested, (str, int)) and str(nested).strip():
                return nested
        return None
    return value


def _ci_get(container: Any, key: str) -> Any:
    """Exact key lookup, then a case-insensitive retry.

    Windows event data field names have one canonical spelling
    (``TargetUserName``), but decoders differ in convention: Sysmon-style
    layouts use PascalCase while the Wazuh 4.x ``windows_eventchannel`` decoder
    emits camelCase (``targetUserName``).  Matching case-insensitively reads the
    *same* field either way; it never introduces a field the document lacks.
    """
    if not isinstance(container, dict):
        return None
    if key in container:
        return container[key]
    lowered = key.lower()
    for candidate, value in container.items():
        if isinstance(candidate, str) and candidate.lower() == lowered:
            return value
    return None


def _first(container: Any, keys: Iterable[str]) -> Any:
    """First usable, non-placeholder value among ``keys``.

    Values of ``"-"/"null"/""`` mean "not reported", so they are skipped rather
    than accepted as data.
    """
    if not isinstance(container, dict):
        return None
    for key in keys:
        value = _scalar(_ci_get(container, key))
        if value not in (None, "", "-", "null"):
            return value
    return None


def _as_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool) or value == "":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _as_text(value: Any) -> str:
    if value is None or isinstance(value, (dict, list, tuple)):
        return ""
    return str(value).strip()


def _clean_text(value: Any) -> Optional[str]:
    text = _as_text(value)
    return text or None


# ---------------------------------------------------------------------------
# Wazuh document accessors
# ---------------------------------------------------------------------------
def wazuh_agent(doc: dict[str, Any]) -> dict[str, Any]:
    agent = _as_dict(doc.get("agent"))
    return {
        "id": _clean_text(agent.get("id")),
        "name": _clean_text(agent.get("name")),
        "ip": _clean_text(agent.get("ip")),
        "version": _clean_text(agent.get("version")),
        "os": _clean_text(_as_dict(agent.get("os")).get("full")),
    }


def _reported_mitre(metadata: dict[str, Any], rule: dict[str, Any]) -> Any:
    """Wazuh's own ATT&CK annotation, kept verbatim for analyst reference.

    Real alerts carry it as an object (``{"technique": [...], "id": ["T1078"]}``)
    while some exports use a plain string, so the value is preserved as-is
    rather than coerced - coercing would drop the very thing it exists to record.

    It is deliberately *not* a mapping input: ATT&CK techniques are only ever
    produced by the verified mapping table, so a vendor annotation can never
    become a finding on its own.
    """
    for candidate in (metadata.get("rule_mitre"), rule.get("mitre"),
                      rule.get("rule_mitre")):
        if isinstance(candidate, (dict, list)):
            return candidate or None
        text = _clean_text(candidate)
        if text:
            return text
    return None


def wazuh_rule(doc: dict[str, Any]) -> dict[str, Any]:
    rule = _as_dict(doc.get("rule"))
    metadata = _as_dict(rule.get("metadata"))
    return {
        "id": _clean_text(rule.get("id")),
        "level": _as_int(rule.get("level")),
        "description": _clean_text(rule.get("description")),
        "groups": [str(g) for g in rule["groups"]] if isinstance(rule.get("groups"), list) else None,
        "firedtimes": _as_int(rule.get("firedtimes")),
        "decoder": _clean_text(rule.get("decoder")),
        "location": _clean_text(rule.get("location")),
        "metadata": metadata or None,
        # Recorded for reference only.  ATT&CK mapping is produced by the
        # verified mapping table, never copied from the source product.
        "wazuh_reported_mitre": _reported_mitre(metadata, rule),
    }


def wazuh_decoder(doc: dict[str, Any]) -> dict[str, Any]:
    decoder = _as_dict(doc.get("decoder"))
    return {
        "name": _clean_text(decoder.get("name")),
        "parent": _clean_text(decoder.get("parent")),
    }


def wazuh_manager(doc: dict[str, Any]) -> dict[str, Any]:
    manager = _as_dict(doc.get("manager"))
    return {
        "name": _clean_text(manager.get("name")),
        "version": _clean_text(manager.get("version")),
    }


def winlog_block(doc: dict[str, Any]) -> dict[str, Any]:
    """The Windows event record, in any of the shapes Wazuh ships.

    Three decoder layouts are supported:

    * ``windows_eventchannel`` JSON -> ``data.winlog`` (``event_id``,
      ``channel``, ``eventdata`` ...)
    * ``windows_eventchannel`` XML  -> ``data.win.system`` plus the
      event-specific fields under ``data.win_eventchannel``
    * Wazuh 4.9 ``windows_eventchannel`` -> ``data.win`` with
      ``data.win.system`` (**camelCase**: ``eventID``, ``channel``,
      ``providerName``, ``computer``) and ``data.win.eventdata``.

    The 4.9 layout is the one the live Indexer actually stores, so its
    ``eventdata`` block is merged in like the older layouts; otherwise every
    Windows alert loses ``logonType``/``targetUserName``/``processName`` and
    silently degrades to an untyped record.
    """
    data = _as_dict(doc.get("data"))
    winlog = _as_dict(data.get("winlog")) or _as_dict(doc.get("winlog"))
    if not winlog:
        win = _as_dict(data.get("win"))
        if win:
            system = _as_dict(win.get("system"))
            system_id = system.get("eventID", system.get("event_id"))
            # Real layouts differ only in spelling: `event_data` (XML decoder),
            # `eventdata` (4.9 JSON/XML event channel), `eventData` (some
            # exports). Merge every spelling that is actually present so no
            # event-data key is lost to a naming convention.
            event_data: dict[str, Any] = {}
            for container in (win, system):
                for key in ("event_data", "eventdata", "eventData"):
                    event_data.update(_as_dict(container.get(key)))
            flat = _as_dict(data.get("win_eventchannel"))
            if flat:
                event_data.update(flat)
            winlog = {
                "event_id": system_id,
                "event_id_system": system_id,
                "channel": system.get("channel") or win.get("channel"),
                # 4.9 reports `computer`; older decoders used `computer_name`.
                "computer_name": (system.get("computer_name") or system.get("computer")
                                  or win.get("computer_name") or win.get("computer")),
                # 4.9 reports `providerName`; older decoders used `provider_name`.
                "provider_name": (system.get("provider_name") or system.get("providerName")
                                  or win.get("provider_name") or win.get("providerName")),
                "event_data": event_data,
            }
    if not winlog:
        return {}
    system = _as_dict(winlog.get("system"))
    event_data = _as_dict(winlog.get("eventdata")) or _as_dict(winlog.get("event_data"))
    # The event ID normally sits at the winlog level (JSON decoder) or in
    # data.win.system.eventID (XML decoder), but some layouts only carry it
    # inside the event data. Falling back keeps those events detectable instead
    # of silently degrading to a generic type with no detection.
    event_id = _as_int(winlog.get("event_id"))
    if event_id is None:
        event_id = _as_int(_first(event_data, ("event_id", "eventID", "EventID", "Id")))
    if event_id is None:
        event_id = _as_int(system.get("event_id", system.get("eventID")))
    return {
        "event_id": event_id,
        "event_id_system": _as_int(system.get("event_id", system.get("eventID"))),
        "channel": _clean_text(winlog.get("channel")),
        "computer_name": _clean_text(winlog.get("computer_name")),
        "provider_name": _clean_text(winlog.get("provider_name")),
        "event_data": event_data,
    }


def sysmon_block(doc: dict[str, Any]) -> dict[str, Any]:
    data = _as_dict(doc.get("data"))
    sysmon = _as_dict(data.get("sysmon")) or _as_dict(doc.get("sysmon"))
    if not sysmon:
        return {}
    return {
        "event_id": _as_int(sysmon.get("event_id")),
        "image": _clean_text(sysmon.get("image")),
        "command_line": _clean_text(sysmon.get("command_line")),
        "parent_image": _clean_text(sysmon.get("parent_image")),
        "parent_command_line": _clean_text(sysmon.get("parent_command_line")),
        "user": _clean_text(sysmon.get("user")),
        "destination_ip": _clean_text(sysmon.get("destination_ip")),
        "destination_port": _as_int(sysmon.get("destination_port")),
        "destination_port_name": _clean_text(sysmon.get("destination_port_name")),
        "source_ip": _clean_text(sysmon.get("source_ip")),
        "source_port": _as_int(sysmon.get("source_port")),
        "parent_pid": _as_int(sysmon.get("parent_pid")),
    }


def windows_event_id(doc: dict[str, Any]) -> Optional[int]:
    """Resolve the Windows event id from wherever the document carries it."""
    candidates = [
        _as_dict(doc.get("rule")).get("eventid"),
        _as_dict(doc.get("rule")).get("event_id"),
        winlog_block(doc).get("event_id"),
        winlog_block(doc).get("event_id_system"),
        sysmon_block(doc).get("event_id"),
        doc.get("event_id"),
    ]
    for candidate in candidates:
        value = _as_int(candidate)
        if value is not None:
            return value
    return None


def windows_channel(doc: dict[str, Any]) -> Optional[str]:
    channel = winlog_block(doc).get("channel")
    if channel:
        return channel
    decoder = (wazuh_decoder(doc).get("name") or "").lower()
    if decoder in SYSMON_CHANNELS:
        return "Microsoft-Windows-Sysmon/Operational"
    return None


def is_windows_event(doc: dict[str, Any], event_id: Optional[int] = None) -> bool:
    """True when the document is a Windows/Sysmon event record."""
    if event_id is None:
        event_id = windows_event_id(doc)
    if event_id is not None and not isinstance(event_id, bool):
        return True
    channel = (windows_channel(doc) or "").lower()
    return bool(channel and ("windows" in channel or "security" in channel))


# ---------------------------------------------------------------------------
# Process / PowerShell extraction
# ---------------------------------------------------------------------------
def _base_name(path: str) -> str:
    return str(path).rsplit("\\", 1)[-1].rsplit("/", 1)[-1].strip().lower()


def powershell_evidence(doc: dict[str, Any], event_id: Optional[int] = None) -> Optional[dict[str, Any]]:
    """Return PowerShell evidence **only** when the document really shows it.

    Two reliable sources are accepted:
      * a PowerShell process image reported by a process-creation event, and
      * a PowerShell event channel combined with a PowerShell event id.
    Anything weaker (a rule name or description that merely mentions
    PowerShell) is not accepted.
    """
    event_id = windows_event_id(doc) if event_id is None else event_id
    event_data = winlog_block(doc).get("event_data") or {}
    sysmon = sysmon_block(doc)
    channel = (windows_channel(doc) or "").strip()
    channel_key = channel.lower()

    image = _clean_text(_first(event_data, _PROCESS_KEYS)) or sysmon.get("image")
    command_line = (_clean_text(_first(event_data, _COMMAND_KEYS))
                    or sysmon.get("command_line")) or None

    image_name = _base_name(image) if image else ""
    if image_name in POWERSHELL_BINARIES:
        kind = "process_image"
    elif channel_key in POWERSHELL_CHANNELS and event_id in POWERSHELL_EVENT_IDS:
        kind = "event_channel"
    elif event_id in POWERSHELL_EVENT_IDS and channel_key and "powershell" in channel_key:
        kind = "event_channel"
    else:
        return None

    artifact = None
    if event_id in (4104, 4105, 4106, 4103) or kind == "event_channel":
        artifact = "script_block" if event_data.get("ScriptBlockText") is not None else "event"
    return {
        "reliable": True,
        "evidence_kind": kind,
        "image": image,
        "image_name": image_name or None,
        "command_line": command_line,
        "event_id": event_id,
        "channel": channel or None,
        "artifact": artifact,
        "encoded": bool(command_line and ENCODED_PS_RE.search(command_line)),
    }


def process_fields(doc: dict[str, Any]) -> dict[str, Optional[str]]:
    """Process image / arguments / parent, when the document reports them."""
    event_data = winlog_block(doc).get("event_data") or {}
    sysmon = sysmon_block(doc)
    return {
        "process": (_clean_text(_first(event_data, ("NewProcessName", "ProcessName", "Image")))
                    or sysmon.get("image")),
        "command_line": (_clean_text(_first(event_data, ("CommandLine", "ProcessCommandLine")))
                         or sysmon.get("command_line")),
        "parent_process": (_clean_text(_first(event_data, ("ParentProcessName", "ParentImage")))
                           or sysmon.get("parent_image")),
        "parent_command_line": (_clean_text(_first(event_data, ("ParentCommandLine",)))
                                or sysmon.get("parent_command_line")),
    }


def network_fields(doc: dict[str, Any]) -> dict[str, Any]:
    """Source/destination address and port, from explicitly named fields only."""
    event_data = winlog_block(doc).get("event_data") or {}
    sysmon = sysmon_block(doc)
    source_ip = _first(event_data, _SOURCE_IP_KEYS) or sysmon.get("source_ip")
    dest_ip = _first(event_data, _DEST_IP_KEYS) or sysmon.get("destination_ip")
    source_port = _as_int(_first(event_data, _SOURCE_PORT_KEYS)) or sysmon.get("source_port")
    dest_port = _as_int(_first(event_data, _DEST_PORT_KEYS)) or sysmon.get("destination_port")
    return {
        "source_ip": _clean_text(source_ip) if IPV4_RE.match(_as_text(source_ip)) else None,
        "destination_ip": _clean_text(dest_ip) if IPV4_RE.match(_as_text(dest_ip)) else None,
        "source_port": source_port,
        "destination_port": dest_port,
        "protocol": _clean_text(_ci_get(event_data, "Protocol")),
    }


def user_fields(doc: dict[str, Any]) -> dict[str, Optional[str]]:
    """Target account (the account authenticated to) and the acting subject."""
    event_data = winlog_block(doc).get("event_data") or {}
    sysmon = sysmon_block(doc)
    target = _clean_text(_first(event_data, ("TargetUserName", "AccountName", "Account", "User")))
    target_domain = _clean_text(_first(event_data, ("TargetDomainName", "DomainName")))
    if target and target_domain and "\\" not in target:
        target = f"{target_domain}\\{target}"
    subject = _clean_text(_first(event_data, ("SubjectUserName",)))
    subject_domain = _clean_text(_first(event_data, ("SubjectDomainName",)))
    if subject and subject_domain and "\\" not in subject:
        subject = f"{subject_domain}\\{subject}"
    return {
        "username": target or _clean_text(_first(event_data, _USER_KEYS)) or sysmon.get("user"),
        "source_user": subject,
        "destination_user": target,
        "source_workstation": _clean_text(_first(event_data, _WORKSTATION_KEYS)),
    }


# ---------------------------------------------------------------------------
# Event typing
# ---------------------------------------------------------------------------
def event_type_for(doc: dict[str, Any], event_id: Optional[int] = None) -> str:
    """Deterministic event type from Windows event id / PowerShell evidence.

    The value describes what the endpoint reported.  Nothing here implies
    maliciousness: a successful logon is a successful logon.
    """
    event_id = windows_event_id(doc) if event_id is None else event_id
    if event_id in FAILED_LOGON_EVENT_IDS:
        return "failed_authentication"
    if event_id in SUCCESS_LOGON_EVENT_IDS:
        return "successful_logon"
    if event_id in EXPLICIT_CREDENTIAL_LOGON_EVENT_IDS:
        return "explicit_credential_logon"
    if event_id in PROCESS_CREATION_EVENT_IDS:
        return "process_execution"
    if event_id in PROCESS_TERMINATION_EVENT_IDS:
        return "process_termination"
    if event_id in SERVICE_INSTALL_EVENT_IDS:
        return "service_installed"
    if event_id in ACCOUNT_MANAGEMENT_EVENT_IDS:
        return "account_management"
    if event_id in SCHEDULED_TASK_EVENT_IDS:
        return "scheduled_task_creation"
    if event_id in ACCOUNT_LOCKOUT_EVENT_IDS:
        return "account_lockout"
    if event_id in AUDIT_LOG_CLEARED_EVENT_IDS:
        return "audit_log_cleared"
    if event_id in USER_LOGON_AUDIT_EVENT_IDS:
        return "kerberos_authentication"
    if powershell_evidence(doc, event_id):
        return "powershell_execution"
    return "wazuh_alert"


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------
def wazuh_alert_id(doc: dict[str, Any]) -> Optional[str]:
    """The Wazuh alert identifier (``id``, or the indexer document id)."""
    for key in ("id", "_id", "eventID", "event_id_document"):
        value = _clean_text(doc.get(key))
        if value:
            return value
    rule = wazuh_rule(doc)
    return rule["id"]


def wazuh_timestamp(doc: dict[str, Any]) -> Optional[str]:
    """The alert time.  Wazuh writes ``timestamp``; some pipelines only index ``@timestamp``."""
    return _clean_text(doc.get("timestamp")) or _clean_text(doc.get("@timestamp"))


def wazuh_metadata(doc: dict[str, Any], event_id: Optional[int] = None) -> dict[str, Any]:
    """Full traceability metadata.  Every key is present; missing values are None."""
    event_id = windows_event_id(doc) if event_id is None else event_id
    agent = wazuh_agent(doc)
    rule = wazuh_rule(doc)
    decoder = wazuh_decoder(doc)
    manager = wazuh_manager(doc)
    winlog = winlog_block(doc)
    sysmon = sysmon_block(doc)
    event_data = winlog.get("event_data") or {}
    network = network_fields(doc)
    users = user_fields(doc)
    processes = process_fields(doc)
    powershell = powershell_evidence(doc, event_id)
    logon_type = _as_int(_ci_get(event_data, "LogonType"))
    parsed_timestamp = parse_timestamp(wazuh_timestamp(doc))
    simulation = simulation_metadata(doc)

    return {
        # provenance ---------------------------------------------------------
        "source": "wazuh",
        "simulated": bool(simulation),
        "data_provenance": simulation.get("data_provenance", REAL_WAZUH_PROVENANCE),
        "simulation_scenario_id": simulation.get("simulation_scenario_id"),
        "simulation_scenario_name": simulation.get("simulation_scenario_name"),
        "simulation_dataset": simulation.get("simulation_dataset"),
        "wazuh_alert_id": wazuh_alert_id(doc),
        "wazuh_timestamp": wazuh_timestamp(doc),
        "wazuh_event_time_utc": parsed_timestamp.isoformat() if parsed_timestamp else None,
        "wazuh_index": _clean_text(doc.get("_index")),
        "wazuh_agent_id": agent["id"],
        "wazuh_agent_name": agent["name"],
        "wazuh_agent_ip": agent["ip"],
        "wazuh_agent_version": agent["version"],
        "wazuh_agent_os": agent["os"],
        "wazuh_manager_name": manager["name"],
        "wazuh_manager_version": manager["version"],
        # rule ---------------------------------------------------------------
        "wazuh_rule_id": rule["id"],
        "wazuh_rule_level": rule["level"],
        "wazuh_rule_description": rule["description"],
        "wazuh_rule_groups": rule["groups"],
        "wazuh_rule_firedtimes": rule["firedtimes"],
        "wazuh_rule_decoder": rule["decoder"],
        "wazuh_rule_metadata": rule["metadata"],
        "wazuh_reported_mitre": rule["wazuh_reported_mitre"],
        "wazuh_decoder": decoder["name"],
        "wazuh_decoder_parent": decoder["parent"],
        "wazuh_location": _clean_text(doc.get("location")) or rule["location"],
        # windows ------------------------------------------------------------
        "windows_event_id": event_id,
        "windows_channel": winlog.get("channel"),
        "windows_computer_name": winlog.get("computer_name"),
        "windows_provider_name": winlog.get("provider_name"),
        "windows_event_data": event_data or None,
        "windows_logon_type": logon_type,
        "windows_logon_type_name": LOGON_TYPE_NAMES.get(logon_type) if logon_type else None,
        "windows_status": _clean_text(_ci_get(event_data, "Status")),
        "windows_sub_status": _clean_text(_ci_get(event_data, "SubStatus")),
        "windows_failure_reason": _clean_text(_ci_get(event_data, "FailureReason")),
        "windows_is_windows_event": is_windows_event(doc, event_id),
        "wazuh_event_source": ("sysmon" if sysmon else ("winlog" if winlog else None)),
        # principals / network ----------------------------------------------
        "source_user": users["source_user"],
        "destination_user": users["destination_user"],
        "source_workstation": users["source_workstation"],
        "source_ip": network["source_ip"],
        "destination_ip": network["destination_ip"],
        "source_port": network["source_port"],
        "destination_port": network["destination_port"],
        "protocol": network["protocol"],
        # process ------------------------------------------------------------
        "process": processes["process"],
        "command_line": processes["command_line"],
        "parent_process": processes["parent_process"],
        "parent_command_line": processes["parent_command_line"],
        # powershell ---------------------------------------------------------
        "wazuh_powershell_reliable": bool(powershell),
        "wazuh_powershell_evidence_kind": (powershell or {}).get("evidence_kind"),
        "wazuh_powershell_artifact": (powershell or {}).get("artifact"),
        "wazuh_powershell_encoded": bool(powershell and powershell.get("encoded")),
        "wazuh_powershell_note": (
            "PowerShell evidence taken from a process image or PowerShell event channel"
            if powershell else None
        ),
    }


# ---------------------------------------------------------------------------
# IOC projection (only real IOC fields, never agent/host/user context)
# ---------------------------------------------------------------------------
def _is_domain(value: str) -> bool:
    if not value or " " in value or not DOMAIN_RE.match(value):
        return False
    if value.rsplit(".", 1)[-1].lower() in _NON_DOMAIN_SUFFIXES:
        return False
    return True


def _is_hash(value: str) -> bool:
    return bool(HASH_RE.match(value))


def _is_url(value: str) -> bool:
    return bool(URL_RE.match(value))


def _is_public_ip(value: str) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


def wazuh_ioc_fields(doc: dict[str, Any]) -> dict[str, list[str]]:
    """Project the network/host indicators that a TI provider may legitimately look up.

    Deliberately excluded: ``agent.ip`` (the monitored host), hostnames, Windows
    account names, process names and file paths.  A private address is an
    internal asset, not an internet reputation target.
    """
    network = network_fields(doc)
    event_data = winlog_block(doc).get("event_data") or {}
    data = _as_dict(doc.get("data"))

    # A public-looking suffix can still be an organization's AD domain. Keep
    # those identity values out of the network-domain IOC projection, including
    # subdomains that appear as DNS questions or destination hostnames.
    identity_domain_keys = {
        "domain", "targetdomainname", "subjectdomainname", "accountdomain",
        "userdomain", "logondomain", "machinedomain", "ad_domain", "dns_domain",
    }
    identity_domains: set[str] = set()

    def collect_identity_domains(value: Any) -> None:
        if isinstance(value, dict):
            for key, nested in value.items():
                if str(key).lower() in identity_domain_keys:
                    text = _as_text(nested).lower().rstrip(".")
                    if text:
                        identity_domains.add(text)
                if isinstance(nested, (dict, list)):
                    collect_identity_domains(nested)
        elif isinstance(value, list):
            for nested in value:
                collect_identity_domains(nested)

    collect_identity_domains(data)
    collect_identity_domains(event_data)

    ips: list[str] = []
    for value in (network["source_ip"], network["destination_ip"]):
        if value and _is_public_ip(value) and value not in ips:
            ips.append(value)

    domains: list[str] = []
    for key in _DOMAIN_KEYS:
        value = _as_text(data.get(key) if key in data else event_data.get(key))
        normalized_domain = value.lower().rstrip(".")
        matches_identity_domain = any(
            normalized_domain == identity
            or normalized_domain.endswith("." + identity)
            for identity in identity_domains
        )
        if _is_domain(value) and not matches_identity_domain and value not in domains:
            domains.append(value)

    urls: list[str] = []
    for key in _URL_KEYS:
        value = _as_text(data.get(key) if key in data else event_data.get(key))
        if _is_url(value) and value not in urls:
            urls.append(value)

    hashes: list[str] = []
    for key in _HASH_KEYS:
        value = _as_text(data.get(key) if key in data else event_data.get(key))
        if _is_hash(value) and value not in hashes:
            hashes.append(value)

    return {"ipv4": ips, "domain": domains, "url": urls, "hash": hashes}


def has_enrichable_iocs(doc: dict[str, Any]) -> bool:
    return any(wazuh_ioc_fields(doc).values())


# ---------------------------------------------------------------------------
# Adapter entry points
# ---------------------------------------------------------------------------
def normalize_wazuh_event(doc: dict[str, Any]) -> NormalizedEvent:
    """Convert one Wazuh alert into the pipeline's normalized schema (1:1).

    Unlike the narrative decomposer in :mod:`normalization.normalizer`, a Wazuh
    alert is already an atomic event and is never split.
    """
    if not isinstance(doc, dict):
        raise TypeError(f"Wazuh alert must be a JSON object, got {type(doc).__name__}")

    event_id = windows_event_id(doc)
    processes = process_fields(doc)
    network = network_fields(doc)
    users = user_fields(doc)

    return NormalizedEvent(
        timestamp=wazuh_timestamp(doc),
        event_type=event_type_for(doc, event_id),
        log_source="wazuh",
        source_ip=network["source_ip"] or "",
        destination_ip=network["destination_ip"] or "",
        source_port=network["source_port"],
        destination_port=network["destination_port"],
        username=users["username"] or "",
        hostname=(wazuh_agent(doc)["name"] or winlog_block(doc).get("computer_name") or ""),
        process=processes["process"] or "",
        command_line=processes["command_line"] or "",
        event_id=event_id,
        extra=wazuh_metadata(doc, event_id),
        raw_event=doc,
    )


def normalize_wazuh_alerts(docs: Iterable[dict[str, Any]]) -> list[NormalizedEvent]:
    """Normalize a batch of Wazuh alerts, skipping non-object entries."""
    out: list[NormalizedEvent] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        out.append(normalize_wazuh_event(doc))
    return out


def is_wazuh_alert(doc: Any) -> bool:
    """Heuristic used to route a JSONL file: does it look like Wazuh telemetry?"""
    if not isinstance(doc, dict):
        return False
    if doc.get("rule") is not None and doc.get("agent") is not None:
        return True
    return "winlog" in doc or "sysmon" in doc or "wazuh" in str(doc.get("log_source", "")).lower()


__all__ = [
    "normalize_wazuh_event",
    "normalize_wazuh_alerts",
    "wazuh_metadata",
    "wazuh_timestamp",
    "wazuh_ioc_fields",
    "wazuh_agent",
    "wazuh_rule",
    "wazuh_decoder",
    "wazuh_manager",
    "winlog_block",
    "sysmon_block",
    "windows_event_id",
    "windows_channel",
    "powershell_evidence",
    "process_fields",
    "network_fields",
    "user_fields",
    "event_type_for",
    "is_windows_event",
    "is_wazuh_alert",
    "has_enrichable_iocs",
    "FAILED_LOGON_EVENT_IDS",
    "SUCCESS_LOGON_EVENT_IDS",
    "PROCESS_CREATION_EVENT_IDS",
    "SERVICE_INSTALL_EVENT_IDS",
    "ACCOUNT_MANAGEMENT_EVENT_IDS",
    "SCHEDULED_TASK_EVENT_IDS",
    "ACCOUNT_LOCKOUT_EVENT_IDS",
    "AUDIT_LOG_CLEARED_EVENT_IDS",
    "POWERSHELL_BINARIES",
    "POWERSHELL_EVENT_IDS",
    "LOGON_TYPE_NAMES",
]

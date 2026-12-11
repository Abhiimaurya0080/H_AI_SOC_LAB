"""Wazuh-specific deterministic detection rules.

These rules **extend** :data:`detection.rules.ALL_RULES`; nothing in the
existing catalogue is modified or replaced (``ALL_RULES`` still holds exactly the
original nine rules).  They exist because Wazuh reports atomic Windows events,
whereas the original rules were written for aggregate alert narratives.

Grounding rules
---------------
* A Windows event is telemetry.  A 4624 is a successful logon, not an incident;
  a 4625 is an authentication failure, not an attack.  These rules therefore
  report *observations* at LOW severity, and reserve escalation for repetition.
* Every rule here is keyed to a **specific Windows event id**.  Nothing fires
  "just in case": if the telemetry carries no evidence for an event id, the
  corresponding rule returns ``None`` and no detection is produced.  That is why
  a run over a quiet agent legitimately reports zero detections instead of
  inventing findings.
* Repetition is only claimed for events that share an account **and** a source.
  Failures against different accounts are never pooled into one "repeated"
  count, and a single 4625 is never called brute force.
* PowerShell activity is only reported when the Wazuh document carried reliable
  PowerShell evidence (see :mod:`normalization.wazuh_adapter`).
* Suspicious process activity is **not** re-implemented here: the existing
  ``SUSPICIOUS_PROCESS`` rule already fires on 4688/Sysmon-1 evidence with
  ``event_type == "process_execution"``, and duplicating that logic would only
  produce two findings for one fact.  For the same reason there is no blanket
  "process creation observed" rule: plain process creation is not a finding, and
  4688 is already covered by ``SUSPICIOUS_PROCESS`` and ``WZ_POWERSHELL``.
* A 4624 produces exactly **one** aggregated detection.  Individual logons are
  never reported separately, and a 4624 is never split across several findings
  for the same host and window.

Event-id coverage
-----------------
The rules below are keyed to real Windows event ids, and the event data each
one needs is read from the verbatim ``windows_event_data`` block the adapter
preserves - so a field is used only when Wazuh actually reported it.

=============  ==============================================================
4624 / 4648    successful logon observed (aggregated)
4625 / 4771 /  failed logon observed; repeated failures for one account+source
4776           are named as repeated authentication failures
4688 / Sysmon1 process creation - covered by the existing SUSPICIOUS_PROCESS
               and WZ_POWERSHELL rules, deliberately not duplicated here
4698 / 4702    scheduled task creation observed
4720           user account creation observed
4732           local security group membership modification observed
4740           account lockout observed
7040 / 7045    Windows service configuration change observed
1102 / 104     Security audit log cleared
=============  ==============================================================
"""

from __future__ import annotations

from typing import Any, Optional

from detection.rules import ALL_RULES, THRESHOLD_BRUTE_FORCE_ATTEMPTS, DetectionMatch
from evidence import EvidenceItem

WAZUH_SOURCE = "wazuh"
REPEATED_FAILURE_THRESHOLD = 3

FAILED_LOGON_EVENT_IDS = (4625, 4771, 4776)
SUCCESS_LOGON_EVENT_IDS = (4624,)
EXPLICIT_CREDENTIAL_LOGON_EVENT_IDS = (4648,)
SCHEDULED_TASK_EVENT_IDS = (4698, 4702)
ACCOUNT_CREATION_EVENT_IDS = (4720,)
GROUP_MODIFICATION_EVENT_IDS = (4732, 4728, 4756)
ACCOUNT_LOCKOUT_EVENT_IDS = (4740,)
SERVICE_CONFIGURATION_EVENT_IDS = (7040, 7045)
AUDIT_LOG_CLEARED_EVENT_IDS = (1102, 104)

#: Windows logon types that a human demonstrably presented, as opposed to the
#: machine starting one of its own services.
INTERACTIVE_LOGON_TYPES = {2, 7, 11}
#: Logon types that arrive over the network.
REMOTE_LOGON_TYPES = {3, 10}
#: Logon type 5 is a service starting under the machine account.
SERVICE_LOGON_TYPES = {4, 5}

#: Service start types that make a service run without anyone logging in.
AUTOMATIC_START_TYPES = ("auto start", "automatic", "boot start", "boot",
                         "system start", "system")


def is_wazuh(item: EvidenceItem) -> bool:
    return (item.metadata or {}).get("source") == WAZUH_SOURCE


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _failed_logons(evidences: list[EvidenceItem]) -> list[EvidenceItem]:
    return [e for e in evidences
            if e.event_type == "failed_authentication"
            or (e.event_id in FAILED_LOGON_EVENT_IDS)
            or (e.event_type == "failed_authentication_burst")]


def _successful_logons(evidences: list[EvidenceItem]) -> list[EvidenceItem]:
    return [e for e in evidences
            if e.event_type in ("successful_logon", "explicit_credential_logon")
            or (e.event_id in SUCCESS_LOGON_EVENT_IDS)
            or (e.event_id in EXPLICIT_CREDENTIAL_LOGON_EVENT_IDS)]


def _by_event_id(evidences: list[EvidenceItem], event_ids: tuple[int, ...]) -> list[EvidenceItem]:
    return [e for e in evidences if e.event_id in event_ids]


def _agents(items: list[EvidenceItem]) -> list[str]:
    return sorted({str((e.metadata or {}).get("wazuh_agent_name"))
                   for e in items if (e.metadata or {}).get("wazuh_agent_name")})


def _accounts(items: list[EvidenceItem]) -> list[str]:
    return sorted({e.username for e in items if e.username})


def _event_ids(items: list[EvidenceItem]) -> list[str]:
    return sorted({str(e.event_id) for e in items if e.event_id is not None})


def _sources(items: list[EvidenceItem]) -> list[str]:
    return sorted({e.source_ip for e in items if e.source_ip})


def _event_data(item: EvidenceItem) -> dict[str, Any]:
    """The verbatim Windows event-data block, as Wazuh reported it."""
    data = (item.metadata or {}).get("windows_event_data")
    return data if isinstance(data, dict) else {}


def _field(item: EvidenceItem, *keys: str) -> str:
    """First non-empty value among ``keys`` in the event data, or ``""``."""
    data = _event_data(item)
    for key in keys:
        value = data.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip() not in ("", "-", "null"):
            return str(value).strip()
    return ""


def _logon_type(item: EvidenceItem) -> Optional[int]:
    value = (item.metadata or {}).get("windows_logon_type")
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _logon_class(item: EvidenceItem) -> str:
    """Classify a 4624 by how the session was created.

    A machine starting its own service (``NT AUTHORITY\\SYSTEM`` / logon type 5)
    is a different fact from a person logging on, and the two must not be
    reported as if they were the same thing.
    """
    logon_type = _logon_type(item)
    if logon_type in REMOTE_LOGON_TYPES:
        return "remote"
    if logon_type in INTERACTIVE_LOGON_TYPES:
        return "interactive"
    if logon_type in SERVICE_LOGON_TYPES:
        return "service"
    return "not available in telemetry"


def _breakdown(items: list[EvidenceItem], attribute) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        key = str(attribute(item))
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# A. Windows failed logon (4625 / 4771 / 4776)
# ---------------------------------------------------------------------------
def rule_wazuh_failed_logon(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report observed Windows failed-logon events, escalating only on repetition.

    A single 4625 is reported as an observation and is *never* called brute
    force.  "Repeated Windows authentication failures" is reserved for a group
    of failures that share an account and a source address, so failures against
    unrelated accounts are never pooled into one repetition claim.
    """
    fails = [e for e in _failed_logons(evidences) if e.event_id in FAILED_LOGON_EVENT_IDS
             or e.event_type == "failed_authentication"]
    if not fails:
        return None

    # Group by account *and* source: repetition is a statement about one stream
    # of authentication attempts, not about a total across unrelated targets.
    groups: dict[tuple[str, str], list[EvidenceItem]] = {}
    for e in fails:
        key = ((e.username or "").strip().lower(), (e.source_ip or "").strip())
        groups.setdefault(key, []).append(e)

    repeated_groups = {k: v for k, v in groups.items() if len(v) >= REPEATED_FAILURE_THRESHOLD}
    repeated = bool(repeated_groups)
    count = len(fails)
    repeated_total = sum(len(v) for v in repeated_groups.values())
    accounts = _accounts(fails)
    agents = _agents(fails)
    above_brute_force = count >= THRESHOLD_BRUTE_FORCE_ATTEMPTS
    sources = _sources(fails)

    if above_brute_force:
        confidence = "HIGH"
    elif repeated:
        confidence = "MEDIUM"
    else:
        confidence = "LOW"

    if repeated:
        detection_name = "Repeated Windows authentication failures"
        scope = (
            f"{repeated_total} of the {count} event(s) fall into "
            f"{len(repeated_groups)} repeating account/source group(s): "
            + "; ".join(
                f"{account or 'account not available in telemetry'}"
                f"{' from ' + source if source else ''} x{len(group)}"
                for (account, source), group in sorted(repeated_groups.items())
            )
            + ". "
        )
        closing = (
            "Repeated failures for the same account from the same source are consistent with "
            "credential guessing, but they are not a confirmed attack: the source may be a "
            "misconfigured client, a stale credential or an expired password, and telemetry "
            "does not establish intent."
        )
    else:
        detection_name = "Windows failed logon observed"
        scope = (
            f"The {count} event(s) do not repeat for a single account and source, so they are "
            "reported individually rather than as a pattern. "
        )
        closing = (
            "A failed logon is ordinary endpoint telemetry and is not evidence of malicious "
            "activity on its own; it becomes significant only when failures repeat for the "
            "same account or are followed by a successful logon for that account."
        )

    return DetectionMatch(
        rule_id="WZ_FAILED_LOGON",
        detection_name=detection_name,
        evidence_ids=[e.evidence_id for e in fails],
        severity_candidate="MEDIUM" if above_brute_force else "LOW",
        confidence=confidence,
        explanation=(
            f"{count} Windows failed-logon event(s) "
            f"(event id(s) {', '.join(_event_ids(fails))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(agents)}" if agents else "")
            + (f" for account(s) {', '.join(accounts)}" if accounts else "")
            + (f" from {', '.join(sources)}" if sources else "")
            + f". {scope}{closing}"
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "failed_logon_events": count,
            "windows_event_ids": _event_ids(fails),
            "accounts": accounts,
            "wazuh_agents": agents,
            "sources": sources,
            "repeated": repeated,
            "repeated_failures": repeated_total,
            "repeating_groups": len(repeated_groups),
            "repeat_threshold": REPEATED_FAILURE_THRESHOLD,
            "group_breakdown": {f"{a}|{s or 'no source reported'}": len(g)
                                for (a, s), g in sorted(groups.items())},
            "above_brute_force_threshold": above_brute_force,
            "brute_force_threshold": THRESHOLD_BRUTE_FORCE_ATTEMPTS,
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# B. Windows successful logon (4624 / 4648) - one aggregated finding
# ---------------------------------------------------------------------------
def rule_wazuh_successful_logon(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report observed successful logons as a single aggregated finding.

    Individual 4624 records are never emitted as separate detections, so a busy
    host cannot flood the report.  The logons are classified by how the session
    was created, because a service starting as ``SYSTEM`` and a person logging
    on interactively are materially different facts.
    """
    successes = [e for e in _successful_logons(evidences)
                 if e.event_id in SUCCESS_LOGON_EVENT_IDS
                 or e.event_id in EXPLICIT_CREDENTIAL_LOGON_EVENT_IDS
                 or e.event_type in ("successful_logon", "explicit_credential_logon")]
    if not successes:
        return None

    classes = _breakdown(successes, _logon_class)
    logon_types = sorted({str((e.metadata or {}).get("windows_logon_type"))
                          for e in successes if (e.metadata or {}).get("windows_logon_type")})
    initiators = sorted({(e.process or "").rsplit("\\", 1)[-1] for e in successes if e.process})

    class_text = ", ".join(f"{count} {name}" for name, count in classes.items()) or "not available"
    return DetectionMatch(
        rule_id="WZ_SUCCESSFUL_LOGON",
        detection_name="Windows successful logon observed",
        evidence_ids=[e.evidence_id for e in successes],
        severity_candidate="LOW",
        confidence="MEDIUM",
        explanation=(
            f"{len(successes)} Windows successful-logon event(s) "
            f"(event id(s) {', '.join(_event_ids(successes))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(successes))}" if _agents(successes) else "")
            + (f" for account(s) {', '.join(_accounts(successes))}" if _accounts(successes) else "")
            + (f"; initiated by {', '.join(initiators)}" if initiators else "")
            + (f"; logon type(s): {', '.join(logon_types)}" if logon_types else "")
            + f". Reported as one aggregated finding: {class_text}. "
              "A successful logon is expected activity, and on its own it does not indicate "
              "compromise. It becomes relevant only when the correlation engine establishes that "
              "it followed repeated failed logons for the same account, which is evaluated "
              "there and not here."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "successful_logon_events": len(successes),
            "windows_event_ids": _event_ids(successes),
            "accounts": _accounts(successes),
            "wazuh_agents": _agents(successes),
            "logon_types": logon_types,
            "logon_classes": classes,
            "initiating_processes": initiators,
            "aggregated": True,
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# C. Windows service configuration change (7040 / 7045)
# ---------------------------------------------------------------------------
def rule_wazuh_service_configuration(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report Windows service configuration changes (7040 start type, 7045 install).

    A service start-type or install change is a real host-configuration fact
    worth an analyst's attention: a service moved to an automatic start type
    persists without anyone logging in, and one moved away from automatic has
    had an automatic behaviour disabled.  Neither is called malicious here -
    the event carries no author, and Windows itself logs these during ordinary
    patching, product updates and administrative work.
    """
    hits = _by_event_id(evidences, SERVICE_CONFIGURATION_EVENT_IDS)
    if not hits:
        return None

    # 7040 reports the service as param1 (display name) / param4 (service name)
    # and the start-type transition as param2 (previous) / param3 (new).  The
    # order is Windows', not this module's: swapping the two would invert every
    # change, so it is read here and asserted in the tests.
    def _service(item: EvidenceItem) -> str:
        return _field(item, "param4", "param1", "ServiceName", "serviceName") or \
            "service name not available in telemetry"

    def _new_start_type(item: EvidenceItem) -> str:
        return _field(item, "param3", "startType", "StartType")

    def _old_start_type(item: EvidenceItem) -> str:
        return _field(item, "param2", "previousStartType")

    def _made_automatic(item: EvidenceItem) -> bool:
        return _new_start_type(item).strip().lower() in AUTOMATIC_START_TYPES

    installs = [e for e in hits if e.event_id == 7045]
    start_type_changes = [e for e in hits if e.event_id == 7040]
    made_automatic = [e for e in start_type_changes if _made_automatic(e)]
    disabled_automatic = [
        e for e in start_type_changes
        if _old_start_type(e).strip().lower() in AUTOMATIC_START_TYPES
        and not _made_automatic(e)
    ]

    # A start type that flips back and forth is not routine: something is
    # repeatedly re-writing the same service configuration. Counted per service
    # so a change on one service never inflates the count for another.
    per_service = _breakdown(start_type_changes, _service)
    oscillating = sorted(name for name, count in per_service.items() if count > 1)

    services = sorted({_service(e) for e in hits})
    transitions = sorted({
        f"{_service(e)}: {_old_start_type(e) or 'previous start type not reported'}"
        f" -> {_new_start_type(e) or 'new start type not reported'}"
        for e in start_type_changes
    })

    detail = []
    if transitions:
        detail.append("start type changed (" + "; ".join(transitions) + ")")
    if installs:
        detail.append(f"service installed ({', '.join(sorted({_service(e) for e in installs}))})")

    persistence_relevant = bool(made_automatic or installs)
    return DetectionMatch(
        rule_id="WZ_SERVICE_CONFIGURATION",
        detection_name="Windows service configuration change observed",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="MEDIUM" if persistence_relevant else "LOW",
        confidence="HIGH" if transitions or installs else "MEDIUM",
        explanation=(
            f"{len(hits)} Windows service configuration event(s) "
            f"(event id(s) {', '.join(_event_ids(hits))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(hits))}" if _agents(hits) else "")
            + f": {'; '.join(detail)}. "
            + (f"{len(made_automatic)} change(s) put a service into an automatic start type, "
               "which allows it to run without an interactive logon. "
               if made_automatic else "")
            + (f"{len(disabled_automatic)} change(s) took a service out of an automatic start "
               "type, disabling behaviour that previously ran unattended. "
               if disabled_automatic else "")
            + (f"The start type of {', '.join(oscillating)} changed more than once, so service "
               "configuration on this host is being rewritten repeatedly rather than settled. "
               if oscillating else "")
            + "Windows records the change but not who made it, and ordinary patching, product "
              "licensing and administrative work produce the same event. This is a host "
              "configuration observation: malicious persistence is NOT established, and no "
              "indicator of compromise is implied."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "service_configuration_events": len(hits),
            "windows_event_ids": _event_ids(hits),
            "services": services,
            "start_type_changes": transitions,
            "changes_per_service": per_service,
            "oscillating_services": oscillating,
            "services_set_to_automatic": sorted({_service(e) for e in made_automatic}),
            "services_taken_off_automatic": sorted({_service(e) for e in disabled_automatic}),
            "wazuh_agents": _agents(hits),
            "persistence_relevant": persistence_relevant,
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# D. Scheduled task creation (4698 / 4702)
# ---------------------------------------------------------------------------
def rule_wazuh_scheduled_task(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report scheduled task creation (4698 / 4702).

    Task creation is ordinary administration and is also the standard way a
    foothold is made persistent, so it is reported as an observation only.  The
    event does not name the action the task runs, so nothing about execution,
    payload or intent is asserted.
    """
    hits = _by_event_id(evidences, SCHEDULED_TASK_EVENT_IDS)
    if not hits:
        return None

    def _task(item: EvidenceItem) -> str:
        return _field(item, "taskName", "TaskName", "TaskContent") or \
            "task name not available in telemetry"

    tasks = sorted({_task(e) for e in hits})
    return DetectionMatch(
        rule_id="WZ_SCHEDULED_TASK",
        detection_name="Scheduled task creation observed",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="LOW",
        confidence="HIGH",
        explanation=(
            f"{len(hits)} scheduled task creation event(s) "
            f"(event id(s) {', '.join(_event_ids(hits))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(hits))}" if _agents(hits) else "")
            + f" for task(s): {', '.join(tasks)}. "
              "Creating a scheduled task is normal system administration and is also a common "
              "persistence mechanism. This event records that a task was registered; it does not "
              "record what the task runs, whether it has executed, or who registered it. No "
              "malicious persistence is claimed."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "scheduled_task_events": len(hits),
            "windows_event_ids": _event_ids(hits),
            "tasks": tasks,
            "wazuh_agents": _agents(hits),
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# E. User account creation (4720)
# ---------------------------------------------------------------------------
def rule_wazuh_account_creation(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report user account creation (4720).

    A new account is a durable change to who can authenticate on the host, so
    it is reported.  It is not called persistence: account creation is routine
    during provisioning, imaging and support work, and the event names no author.
    """
    hits = _by_event_id(evidences, ACCOUNT_CREATION_EVENT_IDS)
    if not hits:
        return None

    def _account(item: EvidenceItem) -> str:
        account = _field(item, "TargetUserName", "targetUserName", "newAccountName")
        domain = _field(item, "TargetDomainName", "targetDomainName")
        if account and domain and "\\" not in account:
            return f"{domain}\\{account}"
        return account or "account name not available in telemetry"

    accounts = sorted({_account(e) for e in hits})
    return DetectionMatch(
        rule_id="WZ_ACCOUNT_CREATION",
        detection_name="User account creation observed",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="LOW",
        confidence="HIGH",
        explanation=(
            f"{len(hits)} user account creation event(s) "
            f"(event id(s) {', '.join(_event_ids(hits))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(hits))}" if _agents(hits) else "")
            + f" for account(s): {', '.join(accounts)}. "
              "A new local account is a durable change to who can authenticate on this host, and "
              "it is also a standard persistence step. Account creation is routine during "
              "provisioning, imaging and support work, and the event does not record who created "
              "the account or what it was used for. The account is not claimed to be malicious."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "account_creation_events": len(hits),
            "windows_event_ids": _event_ids(hits),
            "accounts": accounts,
            "wazuh_agents": _agents(hits),
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# F. Local security group membership modification (4732 / 4728 / 4756)
# ---------------------------------------------------------------------------
def rule_wazuh_group_modification(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report local security group membership changes (4732 / 4728 / 4756).

    Adding a principal to a security-enabled local group such as Administrators
    is a privilege change, and it is the documented route to privilege
    escalation.  It is equally the documented route used by legitimate
    administration, so the finding reports the membership change and stops
    there.
    """
    hits = _by_event_id(evidences, GROUP_MODIFICATION_EVENT_IDS)
    if not hits:
        return None

    def _group(item: EvidenceItem) -> str:
        return _field(item, "TargetUserName", "targetUserName") or \
            "group name not available in telemetry"

    def _member(item: EvidenceItem) -> str:
        member = _field(item, "MemberName", "memberName", "MemberSid", "memberSid")
        if member and not member.isdigit() and not member.upper().startswith("S-1-"):
            return member
        account = _field(item, "TargetUserName", "targetUserName")
        domain = _field(item, "TargetDomainName", "targetDomainName")
        if account and domain and "\\" not in account:
            return f"{domain}\\{account}"
        return account or member or "member not available in telemetry"

    changes = sorted({f"{_member(e)} -> {_group(e)}" for e in hits})
    privileged = [c for c in changes
                  if any(word in c.lower() for word in ("administrator", "admin", "domain admin"))]
    return DetectionMatch(
        rule_id="WZ_GROUP_MODIFICATION",
        detection_name="Local security group membership modification observed",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="MEDIUM" if privileged else "LOW",
        confidence="HIGH",
        explanation=(
            f"{len(hits)} local security group membership change event(s) "
            f"(event id(s) {', '.join(_event_ids(hits))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(hits))}" if _agents(hits) else "")
            + f": {', '.join(changes)}. "
            + (f"{len(privileged)} of the change(s) touch an administrative group. "
               if privileged else "")
            + "A group membership change alters what a principal can do on this host. It is the "
              "normal mechanism for both legitimate administration and for privilege escalation, "
              "and the event does not record who made the change or whether the principal was "
              "already entitled to it. No unauthorised privilege escalation is claimed."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "group_modification_events": len(hits),
            "windows_event_ids": _event_ids(hits),
            "changes": changes,
            "privileged_group_changes": privileged,
            "wazuh_agents": _agents(hits),
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# G. Account lockout (4740)
# ---------------------------------------------------------------------------
def rule_wazuh_account_lockout(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report account lockouts (4740).

    A lockout is the endpoint's own policy acting, which makes it a useful
    counter-signal: it is what repeated failed authentication looks like when
    the lockout threshold is doing its job.  The account named is the *victim*
    of the attempts, not the actor, and is reported as such.
    """
    hits = _by_event_id(evidences, ACCOUNT_LOCKOUT_EVENT_IDS)
    if not hits:
        return None

    accounts = _accounts(hits)
    return DetectionMatch(
        rule_id="WZ_ACCOUNT_LOCKOUT",
        detection_name="Windows account lockout observed",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="LOW",
        confidence="HIGH",
        explanation=(
            f"{len(hits)} account lockout event(s) "
            f"(event id(s) {', '.join(_event_ids(hits))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(hits))}" if _agents(hits) else "")
            + (f" for account(s) {', '.join(accounts)}" if accounts else "")
            + ". The lockout policy fired, which is the account protection control working as "
              "configured. The named account is the one that was locked out - the target of the "
              "authentication attempts - not the source of them. Telemetry does not identify the "
              "source, so no attacker is described."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "account_lockout_events": len(hits),
            "windows_event_ids": _event_ids(hits),
            "accounts": accounts,
            "wazuh_agents": _agents(hits),
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# H. Security audit log cleared (1102 / 104)
# ---------------------------------------------------------------------------
def rule_wazuh_audit_log_cleared(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report a cleared Security audit log (1102 / 104).

    This is the one rule in the module where the observation itself is a
    finding: clearing the audit log destroys the record used to investigate
    every other rule in this module, and log clearing has no routine
    operational purpose.  It is still reported as an observation of what the
    endpoint recorded, and no actor is named - the event does not carry one.
    """
    hits = _by_event_id(evidences, AUDIT_LOG_CLEARED_EVENT_IDS)
    if not hits:
        return None

    channels = sorted({_field(e, "Channel", "channel") for e in hits if _field(e, "Channel", "channel")})
    counts = sorted({_field(e, "EventCount", "eventCount") for e in hits
                     if _field(e, "EventCount", "eventCount")})
    return DetectionMatch(
        rule_id="WZ_AUDIT_LOG_CLEARED",
        detection_name="Security audit log cleared",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="HIGH",
        confidence="HIGH",
        explanation=(
            f"{len(hits)} audit log clear event(s) "
            f"(event id(s) {', '.join(_event_ids(hits))}) were reported by Wazuh"
            + (f" on agent(s) {', '.join(_agents(hits))}" if _agents(hits) else "")
            + (f" for channel(s) {', '.join(channels)}" if channels else "")
            + (f"; records dropped: {', '.join(counts)}" if counts else "")
            + ". Clearing the Security audit log has no routine operational purpose and removes "
              "the record required to investigate any other event on this host. This is reported "
              "as a high-priority observation for analyst review. The event does not record who "
              "cleared the log, so no actor, intent or anti-forensic conclusion is asserted here."
        ),
        status="SUSPECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "audit_log_clear_events": len(hits),
            "windows_event_ids": _event_ids(hits),
            "channels": channels,
            "records_dropped": counts,
            "wazuh_agents": _agents(hits),
            "is_malicious": False,
        },
    )


# ---------------------------------------------------------------------------
# I. PowerShell activity (reliable evidence only)
# ---------------------------------------------------------------------------
def rule_wazuh_powershell(evidences: list[EvidenceItem]) -> Optional[DetectionMatch]:
    """Report PowerShell activity that Wazuh telemetry actually evidences."""
    hits = [e for e in evidences
            if (e.metadata or {}).get("wazuh_powershell_reliable")
            and e.event_type in ("process_execution", "powershell_execution")]
    if not hits:
        return None

    encoded = [e for e in hits if (e.metadata or {}).get("wazuh_powershell_encoded")]
    processes = sorted({(e.process or "").rsplit("\\", 1)[-1] for e in hits if e.process})
    channels = sorted({str((e.metadata or {}).get("windows_channel")) for e in hits
                       if (e.metadata or {}).get("windows_channel")})
    kinds = sorted({str((e.metadata or {}).get("wazuh_powershell_evidence_kind")) for e in hits
                    if (e.metadata or {}).get("wazuh_powershell_evidence_kind")})

    return DetectionMatch(
        rule_id="WZ_POWERSHELL",
        detection_name="PowerShell activity observed",
        evidence_ids=[e.evidence_id for e in hits],
        severity_candidate="MEDIUM" if encoded else "LOW",
        confidence="HIGH" if encoded else "MEDIUM",
        explanation=(
            f"Wazuh reported PowerShell execution for {len(hits)} event(s)"
            + (f" via {', '.join(processes)}" if processes else "")
            + (f" on channel(s) {', '.join(channels)}" if channels else "")
            + ". Evidence source: " + ", ".join(kinds) + ". "
            + ("Encoded PowerShell arguments were present in the command line. " if encoded else "")
            + "PowerShell is a standard administration and software-deployment tool, so this "
              "observation is not an indicator of compromise by itself and does not establish "
              "malware, credential access or command-and-control."
        ),
        status="DETECTED",
        metadata={
            "source": WAZUH_SOURCE,
            "powershell_events": len(hits),
            "processes": processes,
            "channels": channels,
            "evidence_kinds": kinds,
            "encoded": bool(encoded),
            "windows_event_ids": _event_ids(hits),
            "execution_confirmed": True,   # 4688 / 4104 are execution records
            "is_malicious": False,
        },
    )


#: Wazuh rules are added alongside - never instead of - the existing catalogue.
WAZUH_RULES = [
    rule_wazuh_failed_logon,
    rule_wazuh_successful_logon,
    rule_wazuh_service_configuration,
    rule_wazuh_scheduled_task,
    rule_wazuh_account_creation,
    rule_wazuh_group_modification,
    rule_wazuh_account_lockout,
    rule_wazuh_audit_log_cleared,
    rule_wazuh_powershell,
]

#: Catalogue for a Wazuh run: the original rules first, Wazuh rules appended.
#: ``ALL_RULES`` itself is left untouched (still exactly the original nine).
WAZUH_ALL_RULES: list = [*ALL_RULES, *WAZUH_RULES]


__all__ = [
    "WAZUH_RULES",
    "WAZUH_ALL_RULES",
    "rule_wazuh_failed_logon",
    "rule_wazuh_successful_logon",
    "rule_wazuh_service_configuration",
    "rule_wazuh_scheduled_task",
    "rule_wazuh_account_creation",
    "rule_wazuh_group_modification",
    "rule_wazuh_account_lockout",
    "rule_wazuh_audit_log_cleared",
    "rule_wazuh_powershell",
    "is_wazuh",
    "REPEATED_FAILURE_THRESHOLD",
    "FAILED_LOGON_EVENT_IDS",
    "SUCCESS_LOGON_EVENT_IDS",
    "SERVICE_CONFIGURATION_EVENT_IDS",
    "SCHEDULED_TASK_EVENT_IDS",
    "ACCOUNT_CREATION_EVENT_IDS",
    "GROUP_MODIFICATION_EVENT_IDS",
    "ACCOUNT_LOCKOUT_EVENT_IDS",
    "AUDIT_LOG_CLEARED_EVENT_IDS",
]

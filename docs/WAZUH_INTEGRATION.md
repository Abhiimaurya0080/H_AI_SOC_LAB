# Wazuh Indexer Integration

This project reads **real Wazuh alerts** from a Wazuh Indexer and pushes them
through the same evidence-first pipeline that already existed: raw telemetry →
evidence → detection → correlation → IOC enrichment → verified ATT&CK →
confidence → severity → AI explanation → report.

Nothing about the offline/synthetic path changed. `python main.py --input ...`
behaves exactly as before, and `ALL_RULES` still contains its original nine
rules.

> **Lab context (Windows only):** the reference lab is a Windows host running
> VMware Workstation with a monitored Windows VM and a Wazuh deployment. There is
> no Kali Linux requirement and no real-time attack-generation workflow. Safe
> validation steps are in [`WINDOWS_VALIDATION.md`](WINDOWS_VALIDATION.md); the
> project overview is in [`../README.md`](../README.md).

---

## 1. Quick start

```powershell
# 1. Credentials come from the environment only (copy the template, fill it in)
Copy-Item .env.example .env

# 2. Prove connectivity, credentials, query and analysis - no report is written.
#    No --agent-id means every agent; the window is 24h so a lab agent is covered.
python main.py --wazuh --dry-run --minutes 1440

# 3. Full investigation run, same pipeline as the offline path
python main.py --wazuh --agent-id 001 --minutes 1440 --offline
```

> **The look-back window is the usual cause of an empty run.** A default 60-minute
> window returns nothing whenever the agent has been quiet. An empty dry run is a
> **successful** run, not a failure: the summary is printed, no report is written,
> and the pipeline explains the gap from the indexer itself — the newest alert
> actually stored and the `--minutes` value that would have covered it:
>
> ```
>   Alerts fetched     : 0
>   ...
>   No alerts in the requested window - this is a real result, not a failure:
>     The newest alert for any agent is 2026-09-30T05:02:52.934+00:00,
>     about 513 minutes before this window opened: the window is too
>     narrow. Re-run with --minutes 518.
>   Report             : not generated (dry run)
> ```
>
> Connectivity, credential and query failures still exit non-zero — only a
> genuinely empty window is tolerated. A full (non-dry) run refuses to build a
> report from no alerts.

Useful flags:

| Flag | Meaning |
| --- | --- |
| `--wazuh` | Ingest from the Wazuh Indexer instead of a file |
| `--agent-id` | Restrict to one Wazuh agent (e.g. `001`); omit for **all** agents |
| `--minutes` | Look-back window (default `60`, hard maximum 10080 = 7 days) |
| `--event-id` | Restrict to a single Windows event id (e.g. `4625`, `4688`) |
| `--level` | Minimum `rule.level` |
| `--dry-run` | Connect, fetch, normalize, detect, correlate, print counts, stop |
| `--overwrite-raw` | Replace today's raw alert file instead of appending |
| `--offline` | Never call the LLM; use the deterministic explanation |
| `--skip-enrich` | Skip threat-intelligence lookups |

`--input` and `--wazuh` are mutually exclusive. Omitting `--agent-id` adds **no**
`agent.id` filter, so alerts from every agent in the window are returned.

---

## 2. Configuration

All configuration is read from **environment variables only**. There is no
`--password` flag, no credentials in the repository, and no credentials written
to a report.

| Variable | Required | Default | Notes |
| --- | --- | --- | --- |
| `WAZUH_INDEXER_URL` | yes | `https://localhost:9200` | Must start with `http://` or `https://` |
| `WAZUH_INDEXER_USERNAME` | yes | – | Indexer user with read access |
| `WAZUH_INDEXER_PASSWORD` | yes | – | Never logged, never printed |
| `WAZUH_INDEXER_VERIFY_TLS` | no | `false` | `true` enables certificate verification |
| `WAZUH_INDEXER_CA_CERT` | no | – | Path to the Wazuh root CA |
| `WAZUH_INDEXER_ALLOW_INSECURE_TLS` | no | `false` | Required to disable verification for a **non-local** host |
| `WAZUH_INDEXER_TIMEOUT` | no | `30.0` | Seconds |
| `WAZUH_INDEXER_INDEX` | no | `wazuh-alerts-*` | Index pattern |

A `.env` file in the project root is loaded if present and is git-ignored.

### TLS policy

The official Wazuh Docker image uses a self-signed certificate, so
`WAZUH_INDEXER_VERIFY_TLS=false` is a legitimate setting for `localhost` /
`127.0.0.1` / `host.docker.internal` / `wazuh.indexer`. A warning is logged
each time.

For **any other host**, disabling verification is refused unless
`WAZUH_INDEXER_ALLOW_INSECURE_TLS=true` is set deliberately. In production, set
`WAZUH_INDEXER_VERIFY_TLS=true` or point `WAZUH_INDEXER_CA_CERT` at the Wazuh
root CA instead.

An `http://` Indexer URL is a different and more serious problem than a
certificate-verification failure, so it is reported separately as an **ERROR**:
the username and password travel in clear text on every request, and no TLS
setting can change that. `WAZUH_INDEXER_VERIFY_TLS=false` does not encrypt
anything. Use `https://localhost:9200` for the local stack.

### Secret handling

* The password is a non-repr dataclass field and is `***REDACTED***` in
  `public_dict()`.
* `WazuhError` scrubs the password from every message, even if the remote server
  echoes it back.
* URLs are stripped of embedded `user:password@` before being logged.
* Passwords are never passed to the report, the audit trail, or any AI prompt.

---

## 3. What happens to a Wazuh alert

```
Wazuh Indexer  (wazuh-alerts-*)
      │  bounded query: time range + agent + event id + level, size <= 1000,
      │  sorted by timestamp desc
      ▼
WazuhIndexClient.search_alerts()   →  raw _source documents
      ▼
WazuhIngestor.store_raw()          →  data/raw/wazuh/wazuh_alerts_YYYY-MM-DD.jsonl
      │                              (one JSON object per line, append-only)
      ▼
normalize_wazuh_event()            →  NormalizedEvent (existing schema)
      ▼
EvidenceItem(evidence_id="WZ-E001", raw_event=<original document>)
      ▼
DetectionEngine(ALL_RULES + WAZUH_RULES)
CorrelationEngine(ALL_CORRELATIONS + WAZUH_CORRELATIONS)
      ▼
IOC enrichment → verified ATT&CK → confidence → severity → AI → report
```

One Wazuh document becomes exactly one evidence item. Alerts are never merged,
split or synthesised, so any finding traces back through
`Detection → Evidence → original Wazuh event`.

### Raw storage

`data/raw/wazuh/wazuh_alerts_YYYY-MM-DD.jsonl`, one document per line. The file
is **appended** to, so re-running never destroys earlier evidence;
`--overwrite-raw` is the only way to replace it. The directory is git-ignored.

### Evidence IDs

`WZ-E001`, `WZ-E002`, … assigned in fetch order — deterministic for the same
result set, and stable enough to cite in a report.

---

## 4. Normalization and traceability

`normalization/wazuh_adapter.py` converts a Wazuh alert into the project's
existing `NormalizedEvent` schema. Nothing is invented: a field Wazuh did not
report stays empty and is rendered as *Not available in telemetry*.

Three Wazuh Windows decoder layouts are supported, including the one Wazuh
4.9 actually stores:

* `data.win.system` + `data.win.eventdata` — **Wazuh 4.9 `windows_eventchannel`**,
  the live layout. `system` carries camelCase `eventID`, `channel`,
  `providerName`, `computer`; event data sits in `data.win.eventdata` with
  camelCase keys (`targetUserName`, `logonType`, `ipAddress`, `status`, ...)
* `data.winlog` — `event_id`, `channel`, `computer_name`, `eventdata`
* `data.win.system` + `data.win_eventchannel` — older `windows_eventchannel`

Event-data keys are matched case-insensitively (`TargetUserName` and
`targetUserName` are the same Windows field, spelled per decoder convention), so
no event is silently degraded to an untyped record because of a naming style.
Sysmon events (`data.sysmon`) are also read. `timestamp` (Wazuh's own, e.g.
`2026-09-29T16:08:37.815+0000`) and `@timestamp` are both accepted, with
`timestamp` preferred.

Every evidence item carries provenance metadata, including
`wazuh_alert_id`, `wazuh_rule_id`, `wazuh_rule_level`, `wazuh_decoder`,
`wazuh_agent_id/name/ip/version`, `wazuh_manager_name`, `windows_event_id`,
`windows_channel`, `windows_logon_type`, and the original
`windows_event_data` block.

### Deterministic event types

| Windows event id | `event_type` |
| --- | --- |
| 4625, 4771, 4776 | `failed_authentication` |
| 4624 | `successful_logon` |
| 4648 | `explicit_credential_logon` |
| 4688, Sysmon 1 | `process_execution` |
| 4104 and other PowerShell channel events | `powershell_execution` |
| 7045, 7040 | `service_installed` |
| 4720, 4722, 4724, 4725, 4726, 4732, 4738, 4747, 4756 | `account_management` |
| anything else | `wazuh_alert` (telemetry, nothing inferred) |

---

## 5. Grounding rules

These are the rules the implementation is built around. They are enforced by
tests in `tests/test_wazuh_detection.py`.

**A Windows event is telemetry, not an attack.**

* A 4624 is a successful logon. It is reported as a **LOW severity observation**
  and maps to no ATT&CK technique.
* A 4625 is an authentication failure. One or two failures map to **no** ATT&CK
  technique and stay LOW; repetition raises confidence; only at the
  brute-force threshold (5) does severity rise, and the finding is still
  labelled an observation, not an attack.
* The correlation is named **“Possible brute-force followed by successful
  authentication”**. It is never called a confirmed compromise. The conclusion
  states plainly that the successful logon may be the legitimate user, that the
  source of the failures is not established, and that a human analyst must
  decide.
* Confidence drops to `LOW` when timestamps are missing, because the sequence
  cannot be placed inside the configured window.

**PowerShell is reported only with reliable evidence.**

Accepted: a PowerShell process image reported by a process-creation event, or a
PowerShell event channel combined with a PowerShell event id. A rule *name* or
*description* that merely mentions PowerShell is **not** accepted. Encoding
(`-enc`, `EncodedCommand`, `FromBase64String`) raises severity to MEDIUM and is
reported separately from plain PowerShell use.

**Suspicious process activity is not duplicated.**

The existing `SUSPICIOUS_PROCESS` rule already covers 4688/Sysmon-1 process
creation. The Wazuh catalogue does not re-implement it, so one fact produces one
finding.

**ATT&CK mappings are evidence-gated.**

| Evidence | Technique |
| --- | --- |
| ≥ 5 failed logons, one account | `T1110.001` + `T1110` |
| ≥ 5 failed logons, several accounts | `T1110.003` + `T1110` |
| < 5 failed logons | *nothing* |
| Reliable PowerShell execution | `T1059.001` |
| Encoded PowerShell arguments | `T1027` |
| Failures then success (correlation) | `T1110` + `T1078` |
| 4624 on its own | *nothing* |

Mappings are produced by the project's own verified mapping table. Wazuh's own
`rule.metadata.rule_mitre` value is stored for reference but is never copied
into the report.

**The AI layer may explain, but it may not overstate.**

* Every statement is labelled `FACT`, `INFERENCE` or `ANALYST REVIEW REQUIRED`.
* An unlabelled model claim is downgraded to `INFERENCE`; it is never presented
  as a fact.
* Confirmation language is rewritten before the report is written:
  “confirmed exfiltration” → “possible data exfiltration (not confirmed)”,
  “account was compromised” → “possible account compromise (not confirmed)”,
  and likewise for C2, brute force and malware. Every rewrite is recorded in
  `downgraded_phrases`.
* Evidence and ATT&CK references that the deterministic stages did not produce
  are removed, so a model can never cite evidence that does not exist.
  `WZ-E001` references are preserved and resolve correctly.

**Enrichment never sees internal context.**

Threat-intelligence lookups receive an **IOC-only view** of each alert:
public IP addresses, domains, URLs and hashes only. The monitored host's own
address, hostnames, Windows account names, process names, file paths and raw
payloads are excluded, and private/reserved addresses are not reputation
targets. A private address is an internal asset, not an internet indicator.

---

## 6. Rule catalogues

```python
from detection import ALL_RULES, WAZUH_RULES, WAZUH_ALL_RULES
from correlation import ALL_CORRELATIONS, WAZUH_ALL_CORRELATIONS

len(ALL_RULES) == 9          # unchanged
WAZUH_ALL_RULES == ALL_RULES + WAZUH_RULES
```

| Wazuh rule | Fires on | Severity |
| --- | --- | --- |
| `WZ_FAILED_LOGON` | 4625 / 4771 / 4776 | LOW, MEDIUM at the brute-force threshold |
| `WZ_SUCCESSFUL_LOGON` | 4624 | LOW |
| `WZ_POWERSHELL` | Reliable PowerShell evidence | LOW, MEDIUM when encoded |

| Wazuh correlation | Requires | Confidence |
| --- | --- | --- |
| `Possible brute-force followed by successful authentication` | ≥ 3 failures then a success for the same account within 30 minutes | MEDIUM, LOW if the window cannot be verified |

Both window and threshold are configurable via
`make_wazuh_auth_correlator(window_minutes=..., min_failures=...)`.

---

## 7. Dry run

`--dry-run` connects, authenticates, fetches, validates, normalizes, builds
evidence, runs detection and correlation, and prints counts. It writes **no**
report, markdown or PDF. Raw alerts are still preserved, because raw evidence is
never discarded.

```
========================================================================
WAZUH RUN  |  run_id=wazuh-20260301-120000
========================================================================
  Wazuh connection  : OK
  Indexer            : https://localhost:9200
  window             : 2026-03-01T11:00:00+00:00 .. 2026-03-01T12:00:00+00:00
  Agent              : 001 / Abhii0079 (ip=192.168.244.131, vWazuh v4.9.0)
  Alerts fetched     : 9
  Validated          : 9
  Usable             : 9 (Windows event ID resolved)
  normalized events  : 9
  Evidence           : 9
  Detections         : 3
    - D001 Windows failed logon observed [MEDIUM/HIGH] ['WZ-E001', ...]
  Correlations       : 1
    - C001 Possible brute-force followed by successful authentication [MEDIUM] [...]
  raw alerts         : data/raw/wazuh/wazuh_alerts_2026-03-01.jsonl
  Report             : not generated (dry run)
========================================================================
```

`Alerts fetched` counts the hits the Indexer returned, `Validated` counts the
ones that survived structural validation, and `Usable` counts the ones that
resolved a Windows event ID. A gap between `Validated` and `Usable` means a
decoder layout this adapter cannot type yet: those alerts are still preserved
and still become evidence, they simply cannot fire a rule. A non-zero
`validation warnings` line lists the reason.

---

## 8. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `WazuhAuthError ... (HTTP 401)` | Wrong `WAZUH_INDEXER_USERNAME`/`PASSWORD`, or the user lacks read access to `wazuh-alerts-*` |
| `Wazuh credentials are not configured` | No `.env` and no exported variables. Copy `.env.example` to `.env` and fill it in |
| `WazuhConnectionError` | The stack is not running. `docker ps` to check, and confirm `WAZUH_INDEXER_URL` |
| `WazuhTimeoutError` | Indexer slow or unreachable; raise `WAZUH_INDEXER_TIMEOUT` |
| Non-JSON / empty response | Untrusted self-signed certificate; set `WAZUH_INDEXER_CA_CERT` or `WAZUH_INDEXER_VERIFY_TLS` |
| TLS disabled for non-local host | Set `WAZUH_INDEXER_VERIFY_TLS=true` or explicitly `WAZUH_INDEXER_ALLOW_INSECURE_TLS=true` |
| `Wazuh returned no usable alerts` | Full run only: widen `--minutes`, drop `--agent-id`, or check the agent is reporting. A dry run reports the same situation as a successful, explained zero |
| Alerts fetched but nothing detected | Expected: normal telemetry is not reported as an attack |
| `validation_warnings` mention "no Windows event ID found" | The alerts use a decoder layout this adapter does not read yet; the events are preserved but untyped and fire no detection |
| Agent shown as `unknown` | The indexer has not reported an `agent` block in the window; the name is never invented |

### `.env` gotchas

* A `.env` saved by **Windows Notepad** is UTF-8 *with* BOM. The loader reads it
  as `utf-8-sig`, so the first variable is not lost. If you ever hand-edit the
  file, keep `WAZUH_INDEXER_URL` present — the pipeline falls back to
  `https://localhost:9200` when it is missing.
* Real environment variables always win over the file (`override=False`), so
  exporting a variable in the shell overrides `.env`.
* `.env` is git-ignored. Never commit it, and never put a real password in
  `.env.example`.
* `.env` is discovered by walking up from the **current working directory**
  (the same convention git uses), so it is found when you run from the
  repository root or any directory below it — and an unrelated `.env` in a
  sibling directory can never supply credentials by accident. Run
  `python main.py` from the repository root.

---

## 9. Tests

```powershell
python -m pytest tests -q
```

The Wazuh suite is fully mocked — it never needs a running Wazuh deployment,
Docker, or network access:

| File | Covers |
| --- | --- |
| `tests/test_wazuh_client.py` | Environment-only config, secret redaction, TLS policy, bounded queries, mocked HTTP behaviour, timestamps |
| `tests/test_wazuh_ingestion.py` | Adapter typing, PowerShell reliability, IOC projection, evidence IDs, raw JSONL append/overwrite, validation |
| `tests/test_wazuh_detection.py` | Catalogue immutability, no-false-escalation, PowerShell gating, correlation, ATT&CK gating, AI-layer guards |
| `tests/test_wazuh_real_49.py` | Fixtures captured verbatim from a live Wazuh 4.9 Indexer: `agent.id` filtering, UTC time window, 4625/4624 normalization on the real `data.win.eventdata` layout, malformed-alert validation, no credential leakage, dry-run writes no report, raw JSONL persistence, 4625→4624 correlation |

`tests/test_wazuh_real_49.py` pins the layout a real 4.9 deployment emits
(`data.win.system.eventID`/`.providerName`/`.computer` plus camelCase
`data.win.eventdata`), which is the shape the older synthetic fixtures do not
cover.

---

## 10. What is intentionally not implemented

* Sysmon event coverage beyond process creation and process termination.
* Linux auditd / NSSM / Wazuh-syslog decoder coverage.
* Indexing, rule authoring, or agent management — this project only *reads*.
* Any automatic response or containment action.

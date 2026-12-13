# Safe Windows-Based Validation

How to exercise the H_AI_SOC_LAB detections using **legitimate Windows events**
and **offline synthetic JSONL** — with no Kali Linux, no attacker VM, and no
offensive attack generation.

> A detection is a **match against a rule**, not proof that an attack happened.
> The pipeline labels findings as observations and leaves the final disposition
> to a human analyst. Never describe a synthetic or benign event as a real
> compromise.

---

## 1. Offline synthetic campaigns (recommended, fully self-contained)

These use the existing JSONL fixtures shipped in `data/`. No Windows telemetry
or Wazuh deployment is required.

```powershell
python main.py --input data\critical_alert.jsonl --offline
python main.py --input data\spearphishing_campaign.jsonl --offline

# five explicitly marked synthetic SOC scenarios
python main.py --input data\simulated_attack_scenarios.jsonl --offline --skip-enrich
```

They exercise the full chain — detection, correlation, IOC enrichment (cached),
ATT&CK mapping, severity/confidence, and reporting — and write new artifacts to
`output/`. Use these to confirm:

- Multiple failed logons → `WZ_FAILED_LOGON` / failed-authentication observation.
- Failures then success → *Possible brute-force followed by successful
  authentication* correlation (labelled as a possibility, never a confirmed
  compromise).
- Encoded PowerShell → PowerShell finding, severity raised only with evidence.
- Public IOCs → AbuseIPDB / VirusTotal lookups (public indicators only).

Run a captured Wazuh export through the same path by pointing `--input` at it;
Wazuh-shaped documents are auto-detected and replayed through the Wazuh stages.

The simulated dataset is fabricated: every event is marked `_simulated: true`
with a `simulation` block, the report records `data_provenance = SIMULATED`, and
the incident title plus Markdown/PDF banner say `[SIMULATED]`. A genuine Wazuh
export is labelled `REAL_WAZUH_TELEMETRY` instead. The five scenarios and their
expected findings are listed in `docs/SIMULATED_SCENARIOS.md`.

---

## 2. Live validation with legitimate Windows events

On your **Windows VM** (the monitored endpoint), perform ordinary actions that
produce the events the rules understand. These are safe and reversible.

| Target detection | Safe action that produces it | Windows event |
| --- | --- | --- |
| Multiple failed logons | At the lock/sign-in screen, type a wrong password a few times, or run `runas /user:<localuser> cmd` and enter a wrong password | 4625 |
| Successful authentication | Sign in normally | 4624 |
| Success after failures | A few wrong passwords, then a correct sign-in | 4625 → 4624 |
| Suspicious / ordinary process execution | Launch a built-in app such as `notepad.exe` from `cmd` | 4688 / Sysmon 1 |
| PowerShell activity | Run a benign command, e.g. `powershell -Command "Write-Output hello"` | 4104 / PowerShell channel |
| Unusual network connection | Open a browser or run `curl https://example.com` against a public site | Sysmon 3 (network) |

Then query Wazuh for the window you generated and run a live investigation:

```powershell
python main.py --wazuh --dry-run --minutes 30
python main.py --wazuh --minutes 30 --offline
```

Expected: normal logons stay **LOW** and map to no technique; a small number of
failed logons stays **LOW**; only at the configured threshold (default 5 for
severity, 3 for the correlation sequence) does a finding escalate, and even then
it is reported as an **observation / possibility**, not an attack.

### Optional (defensive logging, not attack tooling)

To capture richer telemetry on the Windows VM, enable standard Microsoft logging:

- **PowerShell Script Block Logging** (Event ID 4104) via Group Policy.
- **Sysmon** (Microsoft/Sysinternals) for process/network telemetry, if your lab
  uses it.

These are defensive logging configurations. The project does not ship, run, or
require any offensive tooling.

---

## 3. What to verify after a run

- `output\<run_id>_report.md` / `.pdf` / `.json` are produced.
- Evidence IDs (`WZ-E001`, … or `E001`, …) resolve back to original events.
- Detections/correlations carry evidence references; nothing is invented.
- Severity/confidence are computed deterministically (not by the LLM).
- With `--offline`, the deterministic explanation is used and no Ollama call is made.
- Internal hosts / accounts do **not** appear in threat-intelligence lookups.

---

## 4. Anti-fabrication checks (already covered by tests)

The suite enforces the grounding guarantees, e.g. a CIS/SCA benchmark alert that
merely *mentions* event IDs produces no correlation, and a successful logon on
its own never maps to an ATT&CK technique. See `tests/test_wazuh_detection.py`
and `tests/test_wazuh_detection_coverage.py`.

---

## 5. Do not

- Do not stand up a Kali/attacker VM or run exploit/scanning/payload tools.
- Do not disable TLS verification for a non-local Wazuh host.
- Do not describe a benign or synthetic event as a confirmed attack.

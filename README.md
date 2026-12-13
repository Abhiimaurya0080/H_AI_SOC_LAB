# H_AI_SOC_LAB — AI-Assisted SOC Investigation Pipeline

An evidence-first Security Operations Center (SOC) investigation pipeline for
**Windows security telemetry**. It ingests raw alerts — either from offline
JSONL exports or live from a **Wazuh Indexer 4.9** — and runs them through a
deterministic, traceable chain that ends in a JSON, Markdown and PDF incident
report.

The pipeline does **not** require Kali Linux, an attacker VM, or any offensive
tooling. It is a defensive analysis system: it reads telemetry, reasons about
it, and leaves the final decision to a human analyst.

---

## Lab architecture

```
Windows Host Laptop
│
├─ VMware Workstation
│   └─ Windows VM  ── Wazuh agent ── Windows Security / Sysmon events
│                              │
│                              ▼
│                         Wazuh Manager + Indexer  (wazuh-alerts-*)
│                              │  (https, read-only API user)
│                              ▼
└─ H_AI_SOC_LAB pipeline  ──►  reports in output/  (JSON / Markdown / PDF)
                    │
                    └─ optional: local Ollama LLM (explanation only)
```

- **Windows Host** runs the pipeline and VMware Workstation.
- **Windows VM** is the monitored endpoint; its Windows event channel and
  Sysmon telemetry are collected by the Wazuh agent.
- **Wazuh** stores the alerts and exposes a read-only HTTP API the pipeline
  queries. Credentials and TLS settings come from the environment only.
- **Ollama** is optional. When absent, a deterministic explanation is used.

There is **no Kali Linux requirement** and no real-time attack-generation
workflow. Validation uses legitimate Windows events and offline synthetic
JSONL campaigns (see `docs/WINDOWS_VALIDATION.md`).

---

## Pipeline stages

```
raw telemetry
  → normalization
  → evidence extraction
  → detection            (nine-rule base catalogue + Wazuh rules)
  → correlation          (e.g. brute-force followed by successful auth)
  → IOC enrichment       (VirusTotal + AbuseIPDB, public IOCs only)
  → verified ATT&CK mapping
  → confidence + severity (deterministic)
  → AI explanation       (Ollama, optional)
  → report               (JSON / Markdown / PDF)
```

Every finding traces back through `Detection → Evidence → original event`.
Confidence and severity are computed deterministically from evidence, never by
the LLM. The AI layer may only explain; it cannot overstate, and its claims are
labelled `FACT`, `INFERENCE`, or `ANALYST REVIEW REQUIRED`.

---

## Requirements

- Windows host (tested with CPython 3.13).
- Runtime deps (`requirements.txt`): `requests`, `fpdf2`, optional
  `python-dotenv`.
- For live mode: a reachable Wazuh Indexer 4.9 and a **read-only** API user.
- Optional: a local Ollama server for AI explanations.
- Optional: AbuseIPDB / VirusTotal API keys for enrichment.

---

## Setup

```powershell
# from the repository root
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt        # runtime
python -m pip install -r requirements-dev.txt    # + pytest

# configure live Wazuh (optional) — copy the template and fill it in
Copy-Item .env.example .env
# edit .env: WAZUH_INDEXER_URL / USERNAME / PASSWORD, TLS, optional keys, optional OLLAMA_*
```

`.env` is git-ignored. Real environment variables always override the file. The
password is never printed, logged, written to a report, or sent to the LLM.

---

## Usage

### A. Offline mode (JSONL / JSON / Splunk export)

No Wazuh, no network required.

```powershell
python main.py --input data\critical_alert.jsonl --offline
python main.py --input data\spearphishing_campaign.jsonl --offline

# five clearly-labelled synthetic SOC scenarios (brute force, PowerShell,
# encoded PowerShell, credential-dump reference, privileged group change)
python main.py --input data\simulated_attack_scenarios.jsonl --offline --skip-enrich
```

Runs the full chain and writes reports to `output/`. `--offline` disables the
LLM and uses the deterministic explanation. Captured Wazuh exports are
auto-detected and replayed through the Wazuh stages.

The simulated dataset is **fabricated test data**: every event carries a
`_simulated`/`simulation` marker, evidence metadata records
`data_provenance = SIMULATED`, and the incident title and Markdown/PDF report
carry a `[SIMULATED]` banner. Genuine Wazuh telemetry is labelled
`REAL_WAZUH_TELEMETRY`. See `docs/SIMULATED_SCENARIOS.md` for the scenario table,
expected findings and exact output commands.

### B. Live Wazuh mode

```powershell
# 1) Verify connectivity, credentials, query and analysis — writes no report
python main.py --wazuh --dry-run --minutes 1440

# 2) Full investigation for one agent
python main.py --wazuh --agent-id 001 --minutes 1440 --offline

# 3) All agents, last 24h
python main.py --wazuh --minutes 1440 --offline
```

The look-back window is the usual cause of an empty run; a quiet agent returns
zero alerts, which the pipeline explains from the indexer itself. See
`docs/WAZUH_INTEGRATION.md` for the full flag reference and troubleshooting.

### Safe Windows validation

See `docs/WINDOWS_VALIDATION.md` — legitimate Windows events and offline
synthetic campaigns exercise the detections with **no attacker machine**.

---

## Verified lab execution (10 December 2026)

A live Wazuh investigation was executed against monitored agent `001`.

| Metric | Result |
|---|---:|
| Alerts fetched | 91 |
| Alerts validated | 91 |
| Usable alerts | 86 |
| Validation warnings | 5 |
| Evidence records | 91 |
| Detections generated | 3 |
| Correlations generated | 0 |
| IOCs analyzed | 10 |
| IOCs flagged by threat intelligence | 0 |
| ATT&CK techniques mapped | 2 |
| Overall confidence | LOW |
| Overall severity | LOW (score: 0.0) |

The three detections included a potential credential-dumping tool reference,
a successful Windows logon observation, and a Windows service configuration
change observation. These are investigation leads, not proof of compromise.

The incident status was `DETECTED` and required human analyst review.
No automatic containment was performed.

Generated report files:

- `output/wazuh-20261210-121529_report.json`
- `output/wazuh-20261210-121529_report.md`
- `output/wazuh-20261210-121529_report.pdf`

### Local TLS note

The local development connection used disabled TLS certificate verification
for the self-signed localhost certificate. This is a development-only
configuration; production deployments should use certificate verification.

---
## Outputs

Written to `output/` per run (`<run_id>_*`):

- `_report.json`, `_report.md`, `_report.pdf` — incident report
- `_analyst_review.json` — analyst decision record
- `_detections.jsonl`, `_correlations.jsonl` — deterministic findings
- `_evidence.jsonl` — traceable evidence
- `_iocs.jsonl`, `_enriched.jsonl` — enrichment results

Live-Wazuh runs also preserve raw alerts under `data/raw/wazuh/` (append-only).

---

## Testing

The Wazuh suite is fully mocked — it needs no deployment, Docker, or network.

```powershell
python -m pytest tests -q
```

---

## Project layout

```
main.py              CLI + offline run pipeline
wazuh_pipeline.py    live-Wazuh orchestration
simulation.py        simulated-vs-real provenance helpers
ingestion/           file loader + Wazuh Indexer client + raw store
normalization/       generic + Wazuh 4.9 adapters
evidence/            evidence model + store
detection/           base rules + Wazuh rules + engine
correlation/         base + Wazuh correlators + engine
enrichment/          AbuseIPDB / VirusTotal IOC enrichment
mapper/attack_map.py verified MITRE ATT&CK mapping
risk/                confidence + severity engines
reporting/           report builder
ai_report/           Ollama explanation + Markdown/PDF rendering
docs/                Wazuh integration, Windows validation, simulated scenarios
tests/               mocked pytest suite
data/, output/       inputs and generated reports (see .gitignore)
```

---

## Safety principles

- Windows events are **telemetry, not attacks** — a normal logon is not an incident.
- Severity and confidence are **deterministic**, not AI-selected.
- Confirmation language is downgraded; a human analyst sets the final disposition.
- Enrichment sees **public IOCs only**; internal hosts/accounts never leave the lab.
- No automatic containment or response.

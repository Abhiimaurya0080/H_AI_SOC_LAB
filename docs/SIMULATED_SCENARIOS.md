# Simulated Attack Scenarios

`data/simulated_attack_scenarios.jsonl` is a **fabricated** Wazuh 4.9-shaped
export used to validate the deterministic pipeline. It is not real telemetry and
does not describe an actual security incident.

Every record carries an explicit marker:

```json
{
  "_simulated": true,
  "simulation": {
    "simulated": true,
    "scenario_id": "S1",
    "scenario_name": "Windows brute force followed by a successful logon",
    "dataset": "simulated_attack_scenarios",
    "disclaimer": "..."
  }
}
```

The marker follows each event into evidence metadata
(`simulated`, `data_provenance`, `simulation_scenario_id`,
`simulation_scenario_name`, `simulation_dataset`) and into the report
(`data_provenance`, `simulation`, `[SIMULATED]` incident title, and a banner in
the Markdown/PDF). Genuine Wazuh exports are labelled
`REAL_WAZUH_TELEMETRY` instead.

## Scenarios

| ID | Scenario | Events | Expected deterministic findings |
| --- | --- | ---: | --- |
| S1 | Windows brute force then successful logon | 6 | `BRUTE_FORCE_AUTH`, `WZ_FAILED_LOGON`, `WZ_SUCCESSFUL_LOGON`, correlation `Possible brute-force followed by successful authentication` (`POSSIBLE`, not confirmed) |
| S2 | Suspicious PowerShell download cradle (Sysmon 1) | 1 | `WZ_POWERSHELL` (not encoded), `SUSPICIOUS_PROCESS` |
| S3 | Encoded PowerShell command line (Security 4688) | 1 | `ENCODED_POWERSHELL`, `WZ_POWERSHELL` (encoded) |
| S4 | Credential-dumping tool reference (`procdump` vs `lsass`) | 1 | `CREDENTIAL_DUMP` reference-only (`execution_confirmed = false`), `SUSPICIOUS_PROCESS` |
| S5 | Local Administrators group change (4732) | 1 | `WZ_GROUP_MODIFICATION` with a privileged group change |

S4 deliberately does **not** claim confirmed execution. The command line is a
reference indicator only; the deterministic rule keeps it at medium severity and
labels it "reference".

## Run it offline

```powershell
python main.py --input data\simulated_attack_scenarios.jsonl --offline --skip-enrich --output-dir output\simulated
```

The Wazuh-shaped records are auto-detected and replayed through the Wazuh
stages. The run writes:

- `output\simulated\<run_id>_report.json`
- `output\simulated\<run_id>_report.md`
- `output\simulated\<run_id>_report.pdf` (when `fpdf2` is installed)
- `output\simulated\<run_id>_evidence.jsonl` and the other stage artifacts

The console summary prints `data provenance : SIMULATED` and the incident title
is prefixed with `[SIMULATED]`.

## Generate the formats separately

`main.py` already writes all three formats in one run. To rebuild Markdown/PDF
from the JSON report:

```powershell
python ai_report\json_to_markdown.py --input output\simulated\<run_id>_report.json --output output\simulated\report.md
python ai_report\markdown_to_pdf.py --input output\simulated\report.md --output output\simulated\report.pdf
```

## Regression tests

```powershell
python -m pytest tests\test_simulated_scenarios.py -q
```

The tests pin each scenario's expected findings and verify that simulated reports
are labelled while a genuine Wazuh export is not.

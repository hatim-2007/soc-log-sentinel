# SOC-Log-Sentinel

[![CI](https://github.com/hatim-2007/soc-log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/hatim-2007/soc-log-sentinel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**SOC-Log-Sentinel** is a lightweight, zero-dependency Python Blue Team / SOC triage CLI tool that parses **Linux Auth/Syslog**, **Windows Event JSON/JSONL**, and **Windows Event CSV** logs, detects defensive threat indicators, maps every alert to **MITRE ATT&CK**, and produces actionable **defensive containment playbooks** in **Interactive HTML**, **Markdown**, and **JSON**.

---

## Architecture

```mermaid
flowchart LR
    Logs["Security Logs\n(Auth/Syslog | Win JSON | Win CSV)"] --> Parse["Multi-Format Log Parser &\nEvent Normalizer"]
    Parse --> Detect["SOC Correlation & Pattern Engine\nBrute Force | PrivEsc | Persistence | Execution"]
    Detect --> Mitre["MITRE ATT&CK Mapper &\nDefensive Containment Playbooks"]
    Mitre --> HTML["Interactive HTML\nSOC Triage Dashboard"]
    Mitre --> MD["Markdown Incident\nTriage Report"]
    Mitre --> JSON["Structured JSON\n(SIEM / Automation)"]
```

---

## Detection Coverage & MITRE ATT&CK Mapping

| Detection Category | MITRE ATT&CK Technique | Tactic |
| :--- | :--- | :--- |
| Repeated Failed Logins (Brute Force) | `T1110` — Brute Force | Credential Access |
| Successful Login After Brute Force | `T1078` — Valid Accounts | Initial Access |
| Sudo / Special Privilege Elevation | `T1548` — Abuse Elevation Control Mechanism | Privilege Escalation |
| Privileged Group Addition (`4732` / `usermod`) | `T1098` — Account Manipulation | Persistence |
| Scheduled Task / Cron Creation (`4698` / `crontab`) | `T1053` — Scheduled Task/Job | Persistence |
| Suspicious Windows Service Installation (`7045`) | `T1543.003` — Windows Service | Persistence |
| Encoded PowerShell / Remote Pipe-to-Shell | `T1059` — Command and Scripting Interpreter | Execution |
| Shadow Copy / Recovery Deletion (`vssadmin`) | `T1490` — Inhibit System Recovery | Impact |

---

## Quick Start

```bash
git clone https://github.com/hatim-2007/soc-log-sentinel.git
cd soc-log-sentinel
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e .

# Analyze mixed Linux and Windows logs and export HTML, Markdown, and JSON reports
soc-sentinel analyze examples/ --format all --output-dir ./reports

# Customize brute-force threshold and enforce a CI/CD alert gate
soc-sentinel analyze examples/auth_sample.log --brute-force-threshold 5 --fail-on HIGH
```

### Sample CLI Output (`examples/`)

```text
$ soc-sentinel analyze examples/ --format all --output-dir ./reports
SOC-Log-Sentinel analysis complete: 3 file(s), 19 event(s), 11 alert(s), risk=100/100 (CRITICAL). Reports written to reports
```

Generated artifacts:
- `reports/soc_report.html` — Interactive SOC dashboard with MITRE ATT&CK technique chips, tactic/severity filters, and XSS-safe rendering
- `reports/soc_report.md` — Structured triage report with MITRE ATT&CK coverage matrix and defensive containment steps
- `reports/soc_report.json` — Machine-readable JSON alert feed

---

## Synthetic Examples

The `examples/` directory includes safe, non-operational synthetic logs using RFC 5737 TEST-NET IP addresses:
- `examples/auth_sample.log` — Synthetic Linux SSH/sudo/crontab/syslog sample.
- `examples/windows_events.json` — Synthetic Windows Event JSON (`4625`, `4698`, `4688`).
- `examples/windows_events.csv` — Synthetic Windows Event CSV (`4732`, `7045`, `4688`).

---

## Testing

```bash
pip install -e ".[dev]"
pytest -v
```

## Security & License

See [SECURITY.md](SECURITY.md) for defensive scope and responsible disclosure details. Released under the [MIT License](LICENSE).

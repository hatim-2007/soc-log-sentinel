# SOC-Log-Sentinel

[![CI](https://github.com/hatim-2007/soc-log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/hatim-2007/soc-log-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**SOC-Log-Sentinel** is a lightweight, zero-dependency Python Blue Team / SOC triage CLI tool that parses security logs (**Linux Auth/Syslog**, **Windows Event JSON/JSONL**, and **Windows Event CSV**), detects defensive threat indicators, maps every alert to **MITRE ATT&CK**, and outputs actionable **defensive containment recommendations** in **Interactive HTML**, **Markdown**, and **JSON**.

## Detection Coverage & MITRE ATT&CK Mapping

| Detection Category | MITRE ATT&CK Technique | Tactic |
| --- | --- | --- |
| Repeated Failed Logins (Brute Force) | `T1110` — Brute Force | Credential Access |
| Successful Login After Brute Force | `T1078` — Valid Accounts | Initial Access |
| Sudo / Special Privilege Elevation | `T1548` — Abuse Elevation Control Mechanism | Privilege Escalation |
| Privileged Group Addition (`4732` / `usermod`) | `T1098` — Account Manipulation | Persistence |
| Scheduled Task / Cron Creation (`4698` / `crontab`) | `T1053` — Scheduled Task/Job | Persistence |
| Suspicious Windows Service Installation (`7045`) | `T1543.003` — Windows Service | Persistence |
| Encoded PowerShell / Remote Pipe-to-Shell | `T1059` — Command and Scripting Interpreter | Execution |
| Shadow Copy / Recovery Deletion (`vssadmin`) | `T1490` — Inhibit System Recovery | Impact |

## Installation

```bash
git clone https://github.com/hatim-2007/soc-log-sentinel.git
cd soc-log-sentinel
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Usage

Analyze a directory of mixed Linux and Windows logs and generate HTML, Markdown, and JSON reports:

```bash
soc-sentinel analyze examples/ --format all --output-dir ./reports
```

Customize the brute-force detection threshold or enforce a CI/CD alert gate:

```bash
soc-sentinel analyze examples/auth_sample.log --brute-force-threshold 5 --fail-on HIGH
```

## Synthetic Examples

The `examples/` directory includes safe, non-operational synthetic logs using RFC 5737 TEST-NET IP addresses:
- `examples/auth_sample.log` — Synthetic Linux SSH/sudo/crontab/syslog sample.
- `examples/windows_events.json` — Synthetic Windows Event JSON (`4625`, `4698`, `4688`).
- `examples/windows_events.csv` — Synthetic Windows Event CSV (`4732`, `7045`, `4688`).

## Running Tests

```bash
pytest -v
```

## Security Policy

See [SECURITY.md](SECURITY.md) for responsible disclosure and defensive scope details.

## License

MIT License — see [LICENSE](LICENSE).

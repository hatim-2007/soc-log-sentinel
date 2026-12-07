# Security Policy

## Defensive Scope

`soc-log-sentinel` is a **Blue Team / SOC defensive log analysis tool**.

- Operates strictly in **read-only** mode on local log files (Auth/Syslog, Windows Event JSON/CSV).
- Produces MITRE ATT&CK mappings and **defensive containment recommendations only**.
- Escapes all untrusted log content via `html.escape` when rendering interactive HTML reports to prevent log-injection XSS.

## Reporting a Vulnerability

If you identify a security vulnerability in `soc-log-sentinel` (such as HTML injection, parser DoS, or path handling issues), please report it privately via GitHub Security Advisories on this repository.

We aim to acknowledge all security reports within 72 hours.

"""Defensive SOC detection engine with MITRE ATT&CK mapping."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from .models import Alert, AnalysisReport, LogEvent, MitreMapping, Severity
from .parsers import parse_file

SUPPORTED_EXTENSIONS = {".log", ".txt", ".json", ".jsonl", ".csv"}

# MITRE ATT&CK Technique Catalog
MITRE_BRUTE_FORCE = MitreMapping(
    technique_id="T1110",
    technique_name="Brute Force",
    tactic="Credential Access",
    reference_url="https://attack.mitre.org/techniques/T1110/",
)
MITRE_VALID_ACCOUNTS = MitreMapping(
    technique_id="T1078",
    technique_name="Valid Accounts",
    tactic="Initial Access",
    reference_url="https://attack.mitre.org/techniques/T1078/",
)
MITRE_PRIV_ESC = MitreMapping(
    technique_id="T1548",
    technique_name="Abuse Elevation Control Mechanism",
    tactic="Privilege Escalation",
    reference_url="https://attack.mitre.org/techniques/T1548/",
)
MITRE_ACCOUNT_MANIP = MitreMapping(
    technique_id="T1098",
    technique_name="Account Manipulation",
    tactic="Persistence",
    reference_url="https://attack.mitre.org/techniques/T1098/",
)
MITRE_SCHEDULED_TASK = MitreMapping(
    technique_id="T1053",
    technique_name="Scheduled Task/Job",
    tactic="Persistence",
    reference_url="https://attack.mitre.org/techniques/T1053/",
)
MITRE_CMD_EXEC = MitreMapping(
    technique_id="T1059",
    technique_name="Command and Scripting Interpreter",
    tactic="Execution",
    reference_url="https://attack.mitre.org/techniques/T1059/",
)
MITRE_SERVICE_PERSIST = MitreMapping(
    technique_id="T1543.003",
    technique_name="Create or Modify System Process: Windows Service",
    tactic="Persistence",
    reference_url="https://attack.mitre.org/techniques/T1543/003/",
)
MITRE_INHIBIT_RECOVERY = MitreMapping(
    technique_id="T1490",
    technique_name="Inhibit System Recovery",
    tactic="Impact",
    reference_url="https://attack.mitre.org/techniques/T1490/",
)

# Detection Patterns
FAILED_AUTH_RE = re.compile(
    r"(?i)(failed password|authentication failure|invalid user|logon failure|an account failed to log on)"
)
SUCCESS_AUTH_RE = re.compile(
    r"(?i)(accepted password|accepted publickey|an account was successfully logged on)"
)
PRIV_ESC_RE = re.compile(
    r"(?i)(sudo:.*USER=root|COMMAND=.*(?:/bin/sh|/bin/bash|su\b|passwd\b|visudo|chmod\s+\+s)|usermod\s+.*-aG\s+(?:sudo|wheel|admin)|added to.*administrators|special privileges assigned)"
)
SCHED_TASK_RE = re.compile(
    r"(?i)(crontab|schtasks\s+/create|scheduled task was created|/etc/cron\.|at\s+\d{2}:\d{2})"
)
SUSPICIOUS_CMD_RE = re.compile(
    r"(?i)(powershell[^\n]{0,80}(?:-(?:e|ec|enc|encodedcommand)\b|downloadstring|\biex\b|invoke-expression)|certutil\s+.*-urlcache|curl\s+[^\n|]{0,120}\|\s*(?:ba|z)?sh\b|wget\s+[^\n|]{0,120}\|\s*(?:ba|z)?sh\b|nc\s+-e\b)"
)
RECOVERY_INHIBIT_RE = re.compile(
    r"(?i)(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+/set\s+.*recoveryenabled\s+no)"
)
SUSPICIOUS_SERVICE_RE = re.compile(
    r"(?i)(service was installed|new service).*(cmd\.exe|powershell|temp\\|appdata\\|public\\)"
)


def _format_evidence(ev: LogEvent) -> str:
    parts = [f"line {ev.line_number}"]
    if ev.timestamp:
        parts.append(ev.timestamp)
    if ev.event_id:
        parts.append(f"EventID={ev.event_id}")
    if ev.user:
        parts.append(f"user={ev.user}")
    if ev.source_ip:
        parts.append(f"ip={ev.source_ip}")
    msg = ev.message[:160] + ("..." if len(ev.message) > 160 else "")
    return f"[{' | '.join(parts)}] {msg}"


def analyze_events(events: list[LogEvent], brute_force_threshold: int = 5) -> list[Alert]:
    """Run defensive SOC correlation and pattern detection over normalized LogEvents."""
    alerts: list[Alert] = []
    failed_by_ip: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    success_by_ip: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)

    for ev in events:
        full_text = f"{ev.process}: {ev.message}" if ev.process else ev.message
        is_failed = ev.event_id == "4625" or bool(FAILED_AUTH_RE.search(ev.message))
        is_success = ev.event_id == "4624" or bool(SUCCESS_AUTH_RE.search(ev.message))

        if is_failed:
            key = (ev.source_file, ev.source_ip or ev.user or "unknown")
            failed_by_ip[key].append(ev)
        elif is_success and ev.source_ip:
            key = (ev.source_file, ev.source_ip)
            success_by_ip[key].append(ev)

        # Privilege Escalation / Account Manipulation
        if ev.event_id in {"4672", "4732"} or PRIV_ESC_RE.search(full_text):
            is_group_add = ev.event_id == "4732" or "usermod" in full_text.lower() or "administrators" in full_text.lower()
            alerts.append(
                Alert(
                    alert_id="SOC-PRIV-001" if not is_group_add else "SOC-PRIV-002",
                    title=(
                        "Privileged Group Membership Change Detected"
                        if is_group_add
                        else "Privilege Escalation Activity Detected"
                    ),
                    severity=Severity.HIGH,
                    category="Privilege Escalation",
                    mitre=MITRE_ACCOUNT_MANIP if is_group_add else MITRE_PRIV_ESC,
                    source_file=ev.source_file,
                    line_numbers=[ev.line_number],
                    event_count=1,
                    summary=f"Elevated privilege activity observed for user '{ev.user or 'unknown'}' on host '{ev.host or 'unknown'}'.",
                    evidence=[_format_evidence(ev)],
                    containment_steps=[
                        "Verify whether the privilege elevation or group modification was authorized via change management.",
                        "Review sudoers, local Administrators, and active privileged sessions on the affected host.",
                        "Revoke unauthorized group memberships and rotate credentials for the impacted account.",
                    ],
                )
            )

        # Scheduled Task / Cron Persistence
        if ev.event_id in {"4698", "106"} or SCHED_TASK_RE.search(full_text):
            alerts.append(
                Alert(
                    alert_id="SOC-PERS-001",
                    title="Suspicious Scheduled Task or Cron Job Creation",
                    severity=Severity.HIGH,
                    category="Persistence",
                    mitre=MITRE_SCHEDULED_TASK,
                    source_file=ev.source_file,
                    line_numbers=[ev.line_number],
                    event_count=1,
                    summary=f"Scheduled task or cron modification detected on host '{ev.host or 'unknown'}'.",
                    evidence=[_format_evidence(ev)],
                    containment_steps=[
                        "Inspect the created scheduled task XML or crontab entry for unauthorized binaries or scripts.",
                        "Disable and quarantine any unapproved scheduled tasks or cron jobs.",
                        "Collect host forensic artifacts and check parent process lineage.",
                    ],
                )
            )

        # Suspicious Command Execution
        if SUSPICIOUS_CMD_RE.search(ev.message):
            alerts.append(
                Alert(
                    alert_id="SOC-EXEC-001",
                    title="Suspicious Encoded or Remote-Fetch Command Execution",
                    severity=Severity.CRITICAL,
                    category="Suspicious Execution",
                    mitre=MITRE_CMD_EXEC,
                    source_file=ev.source_file,
                    line_numbers=[ev.line_number],
                    event_count=1,
                    summary=f"Obfuscated or remote-download command execution detected on host '{ev.host or 'unknown'}'.",
                    evidence=[_format_evidence(ev)],
                    containment_steps=[
                        "Isolate the affected endpoint from the network via EDR or NAC to prevent lateral movement.",
                        "Capture memory and PowerShell/shell transcript logs before terminating suspicious processes.",
                        "Block any referenced external domains/IPs at the egress firewall and DNS sinkhole.",
                    ],
                )
            )

        # Inhibit System Recovery
        if RECOVERY_INHIBIT_RE.search(ev.message):
            alerts.append(
                Alert(
                    alert_id="SOC-IMP-001",
                    title="Attempt to Inhibit System Recovery (Shadow Copy Deletion)",
                    severity=Severity.CRITICAL,
                    category="Impact",
                    mitre=MITRE_INHIBIT_RECOVERY,
                    source_file=ev.source_file,
                    line_numbers=[ev.line_number],
                    event_count=1,
                    summary="Command attempting to delete volume shadow copies or disable recovery detected.",
                    evidence=[_format_evidence(ev)],
                    containment_steps=[
                        "Immediately isolate the host from the network as a potential ransomware precursor.",
                        "Verify integrity and offline isolation of backup repositories.",
                        "Initiate Incident Response triage and inspect all active sessions on the host.",
                    ],
                )
            )

        # Suspicious Windows Service Installation
        if ev.event_id == "7045" and (
            SUSPICIOUS_SERVICE_RE.search(ev.message)
            or any(tok in ev.message.lower() for tok in ("cmd.exe", "powershell", "\\temp\\", "\\public\\"))
        ):
            alerts.append(
                Alert(
                    alert_id="SOC-PERS-002",
                    title="Suspicious Windows Service Installed",
                    severity=Severity.HIGH,
                    category="Persistence",
                    mitre=MITRE_SERVICE_PERSIST,
                    source_file=ev.source_file,
                    line_numbers=[ev.line_number],
                    event_count=1,
                    summary=f"New Windows service referencing a shell or temporary path installed on '{ev.host or 'unknown'}'.",
                    evidence=[_format_evidence(ev)],
                    containment_steps=[
                        "Stop and disable the suspicious service after preserving its binary and registry keys.",
                        "Scan the referenced executable hash against threat intelligence and EDR telemetry.",
                        "Audit service creation permissions and review recent administrative logons.",
                    ],
                )
            )

    # Correlate Brute Force & Potential Account Compromise
    for (src_file, actor), failed_events in failed_by_ip.items():
        if len(failed_events) >= brute_force_threshold:
            line_nums = [e.line_number for e in failed_events]
            alerts.append(
                Alert(
                    alert_id="SOC-AUTH-001",
                    title="Repeated Failed Authentication Attempts (Brute Force)",
                    severity=Severity.HIGH,
                    category="Authentication Abuse",
                    mitre=MITRE_BRUTE_FORCE,
                    source_file=src_file,
                    line_numbers=line_nums,
                    event_count=len(failed_events),
                    summary=f"Detected {len(failed_events)} failed authentication attempts associated with '{actor}' (threshold={brute_force_threshold}).",
                    evidence=[_format_evidence(e) for e in failed_events[:5]],
                    containment_steps=[
                        f"Block or rate-limit source '{actor}' at the perimeter firewall, VPN, or fail2ban.",
                        "Enforce multi-factor authentication (MFA) and account lockout thresholds.",
                        "Verify whether any targeted accounts experienced a subsequent successful login.",
                    ],
                )
            )

            # Check if the same source IP subsequently succeeded
            successes = success_by_ip.get((src_file, actor), [])
            if successes:
                alerts.append(
                    Alert(
                        alert_id="SOC-AUTH-002",
                        title="Successful Login Following Brute-Force Activity",
                        severity=Severity.CRITICAL,
                        category="Potential Account Compromise",
                        mitre=MITRE_VALID_ACCOUNTS,
                        source_file=src_file,
                        line_numbers=[e.line_number for e in successes],
                        event_count=len(successes),
                        summary=f"Source '{actor}' achieved {len(successes)} successful login(s) after {len(failed_events)} failed attempts.",
                        evidence=[_format_evidence(e) for e in successes[:3]],
                        containment_steps=[
                            "Immediately revoke active sessions and force a password reset for the affected account(s).",
                            f"Block source IP '{actor}' across all remote access gateways.",
                            "Audit all post-authentication actions taken by the compromised session.",
                        ],
                    )
                )

    alerts.sort(key=lambda a: (-a.severity.rank, a.source_file, a.line_numbers[0] if a.line_numbers else 0))
    return alerts


def _discover_log_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part.startswith(".") for part in path.parts):
            continue
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(path)
    return files


def analyze_path(target_path: str | Path, brute_force_threshold: int = 5) -> AnalysisReport:
    """Parse and analyze a log file or directory of security logs."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Log target does not exist: {target_path}")

    base_dir = target if target.is_dir() else target.parent
    files = _discover_log_files(target)
    report = AnalysisReport(target=str(target_path))
    all_events: list[LogEvent] = []

    for fpath in files:
        try:
            rel = str(fpath.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            rel = fpath.name
        report.analyzed_files.append(rel)
        all_events.extend(parse_file(fpath, base_dir=base_dir))

    report.total_events = len(all_events)
    report.alerts = analyze_events(all_events, brute_force_threshold=brute_force_threshold)
    return report

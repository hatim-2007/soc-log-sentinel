"""Multi-format security log parsers (Auth logs, Syslog, Windows Event JSON/CSV)."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

from .models import LogEvent

SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>[^\s]+)\s+(?P<proc>[^:\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
SSH_USER_RE = re.compile(r"(?i)(?:for\s+invalid\s+user|for|user=)\s*([A-Za-z0-9._-]+)")


def _first_non_empty(record: dict[str, Any], keys: tuple[str, ...]) -> str:
    lower_map = {str(k).lower(): v for k, v in record.items()}
    for key in keys:
        val = lower_map.get(key.lower())
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return ""


def parse_syslog_file(file_path: Path, label: str) -> list[LogEvent]:
    events: list[LogEvent] = []
    for idx, raw_line in enumerate(
        file_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = SYSLOG_RE.match(line)
        if m:
            ts = m.group("ts")
            host = m.group("host")
            proc = m.group("proc")
            msg = m.group("msg")
        else:
            ts, host, proc, msg = "", "", "syslog", line

        ip_match = IP_RE.search(msg)
        user_match = SSH_USER_RE.search(msg)
        events.append(
            LogEvent(
                source_file=label,
                line_number=idx,
                log_format="syslog",
                timestamp=ts,
                host=host,
                source_ip=ip_match.group(1) if ip_match else "",
                user=user_match.group(1) if user_match else "",
                process=proc,
                message=msg,
            )
        )
    return events


def _record_to_windows_event(
    record: dict[str, Any], label: str, line_number: int, fmt: str
) -> LogEvent:
    ts = _first_non_empty(record, ("TimeCreated", "Timestamp", "time", "DateTime"))
    host = _first_non_empty(record, ("Computer", "Host", "MachineName", "Hostname"))
    event_id = _first_non_empty(record, ("EventID", "Id", "event_id", "EventCode"))
    user = _first_non_empty(
        record, ("TargetUserName", "AccountName", "User", "SubjectUserName", "Username")
    )
    source_ip = _first_non_empty(
        record, ("IpAddress", "SourceIP", "SourceNetworkAddress", "ClientIP", "src_ip")
    )
    process = _first_non_empty(
        record, ("ProcessName", "Image", "ProviderName", "Source", "NewProcessName")
    )
    cmd = _first_non_empty(record, ("CommandLine", "TaskName", "ServiceName"))
    msg = _first_non_empty(record, ("Message", "Description", "Details"))
    combined_msg = f"{msg} {cmd}".strip() if cmd and cmd not in msg else (msg or cmd)

    if not source_ip:
        ip_m = IP_RE.search(combined_msg)
        if ip_m:
            source_ip = ip_m.group(1)

    return LogEvent(
        source_file=label,
        line_number=line_number,
        log_format=fmt,
        timestamp=ts,
        host=host,
        source_ip=source_ip,
        user=user,
        event_id=event_id,
        process=process,
        message=combined_msg,
    )


def parse_windows_json_file(file_path: Path, label: str) -> list[LogEvent]:
    raw = file_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        return []

    events: list[LogEvent] = []
    if file_path.suffix.lower() == ".jsonl":
        for idx, line in enumerate(raw.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                events.append(_record_to_windows_event(obj, label, idx, "windows_jsonl"))
        return events

    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        records = parsed.get("events") or parsed.get("Events") or [parsed]
    elif isinstance(parsed, list):
        records = parsed
    else:
        records = []

    for idx, item in enumerate(records, start=1):
        if isinstance(item, dict):
            events.append(_record_to_windows_event(item, label, idx, "windows_json"))
    return events


def parse_windows_csv_file(file_path: Path, label: str) -> list[LogEvent]:
    events: list[LogEvent] = []
    with file_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader, start=2):
            if not row:
                continue
            events.append(_record_to_windows_event(row, label, idx, "windows_csv"))
    return events


def parse_file(file_path: Path, base_dir: Path | None = None) -> list[LogEvent]:
    """Dispatch log file parsing based on extension."""
    if base_dir is not None:
        try:
            label = str(file_path.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            label = file_path.name
    else:
        label = file_path.name

    ext = file_path.suffix.lower()
    if ext in {".json", ".jsonl"}:
        return parse_windows_json_file(file_path, label)
    if ext == ".csv":
        return parse_windows_csv_file(file_path, label)
    return parse_syslog_file(file_path, label)

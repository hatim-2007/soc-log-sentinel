"""Command-line interface for SOC-Log-Sentinel."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .detector import analyze_path
from .models import Severity
from .reporters import format_html, format_json, format_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-sentinel",
        description="Blue Team / SOC log analyzer with MITRE ATT&CK mapping and defensive containment reporting.",
    )
    parser.add_argument("--version", action="version", version=f"soc-log-sentinel {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = subparsers.add_parser("analyze", help="Analyze security log file(s) or directory.")
    analyze_cmd.add_argument("target", help="Path to log file (Auth/Syslog, JSON, CSV) or directory.")
    analyze_cmd.add_argument(
        "--format",
        choices=["all", "json", "md", "html"],
        default="all",
        help="Report format(s) to generate (default: all).",
    )
    analyze_cmd.add_argument(
        "--output-dir",
        default=None,
        help="Directory to write report files (soc_report.{json,md,html}).",
    )
    analyze_cmd.add_argument(
        "--brute-force-threshold",
        type=int,
        default=5,
        help="Minimum failed authentication events from one actor to trigger T1110 alert (default: 5).",
    )
    analyze_cmd.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=None,
        help="Return exit code 1 if any alert meets or exceeds this severity.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        try:
            report = analyze_path(
                args.target, brute_force_threshold=max(1, args.brute_force_threshold)
            )
        except FileNotFoundError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2

        if args.output_dir:
            out_dir = Path(args.output_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            if args.format in {"all", "json"}:
                (out_dir / "soc_report.json").write_text(format_json(report), encoding="utf-8")
            if args.format in {"all", "md"}:
                (out_dir / "soc_report.md").write_text(format_markdown(report), encoding="utf-8")
            if args.format in {"all", "html"}:
                (out_dir / "soc_report.html").write_text(format_html(report), encoding="utf-8")
            print(
                f"SOC-Log-Sentinel analysis complete: {len(report.analyzed_files)} file(s), "
                f"{report.total_events} event(s), {len(report.alerts)} alert(s), "
                f"risk={report.risk_score}/100 ({report.risk_level}). Reports written to {out_dir}"
            )
        else:
            if args.format == "json":
                print(format_json(report))
            elif args.format == "html":
                print(format_html(report))
            else:
                print(format_markdown(report))

        if args.fail_on:
            threshold = Severity[args.fail_on].rank
            if any(a.severity.rank >= threshold for a in report.alerts):
                return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

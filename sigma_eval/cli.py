"""Command-line interface for the Lightweight Sigma Rule Evaluator."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sigma_eval.engine import SigmaEngine
from sigma_eval.loaders import collect_live_process_telemetry, iter_log_events
from sigma_eval.models import EvaluationSummary
from sigma_eval.parser import load_rules, validate_rules_path
from sigma_eval.reporters import render_report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-eval",
        description="Lightweight Python Sigma detection rule evaluator for SOC detection-as-code.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser(
        "scan",
        help="Evaluate Sigma YAML rules against local JSON, JSONL, or EVTX log files.",
    )
    p_scan.add_argument(
        "-r",
        "--rules",
        nargs="+",
        required=True,
        help="Path(s) to Sigma YAML rule file(s) or directory(ies).",
    )
    p_scan.add_argument(
        "-l",
        "--logs",
        nargs="+",
        required=True,
        help="Path(s) to JSON, JSONL/NDJSON, or Windows EVTX log file(s).",
    )
    p_scan.add_argument(
        "--min-level",
        choices=["informational", "low", "medium", "high", "critical"],
        default=None,
        help="Only evaluate rules at or above this severity level.",
    )
    p_scan.add_argument("--category", default=None, help="Filter rules by logsource.category.")
    p_scan.add_argument("--product", default=None, help="Filter rules by logsource.product.")
    p_scan.add_argument("--service", default=None, help="Filter rules by logsource.service.")
    p_scan.add_argument(
        "-f",
        "--format",
        choices=["table", "json", "csv", "markdown"],
        default="table",
        help="Output format (default: table).",
    )
    p_scan.add_argument("-o", "--output", default=None, help="Write report to a file path.")
    p_scan.add_argument("-v", "--verbose", action="store_true", help="Include full matched fields and raw events.")
    p_scan.add_argument(
        "--fail-on-match",
        action="store_true",
        help="Exit with code 2 if any alerts are triggered (useful in CI pipelines).",
    )

    # live
    p_live = sub.add_parser(
        "live",
        help="Snapshot local running processes and evaluate process_creation Sigma rules.",
    )
    p_live.add_argument(
        "-r",
        "--rules",
        nargs="+",
        required=True,
        help="Path(s) to Sigma YAML rule file(s) or directory(ies).",
    )
    p_live.add_argument(
        "--min-level",
        choices=["informational", "low", "medium", "high", "critical"],
        default=None,
    )
    p_live.add_argument(
        "-f",
        "--format",
        choices=["table", "json", "csv", "markdown"],
        default="table",
    )
    p_live.add_argument("-o", "--output", default=None)
    p_live.add_argument("-v", "--verbose", action="store_true")

    # validate
    p_val = sub.add_parser(
        "validate",
        help="Validate Sigma YAML rule syntax, modifiers, and condition expressions.",
    )
    p_val.add_argument("rules", help="Path to a Sigma YAML file or directory.")

    # list-rules
    p_list = sub.add_parser(
        "list-rules",
        help="List loaded Sigma rules with severity, logsource, and MITRE ATT&CK tags.",
    )
    p_list.add_argument("rules", help="Path to a Sigma YAML file or directory.")

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    engine = SigmaEngine.from_path(
        args.rules,
        min_level=args.min_level,
        category=args.category,
        product=args.product,
        service=args.service,
    )
    combined = EvaluationSummary(rules_loaded=len(engine.rules), events_scanned=0)
    for log_path in args.logs:
        file_summary = engine.evaluate_stream(
            iter_log_events(log_path),
            source_file=str(Path(log_path).name),
        )
        combined.events_scanned += file_summary.events_scanned
        combined.matches.extend(file_summary.matches)

    output = render_report(
        combined,
        fmt=args.format,
        verbose=args.verbose,
        output_path=args.output,
    )
    print(output)
    if args.fail_on_match and combined.match_count > 0:
        return 2
    return 0


def _cmd_live(args: argparse.Namespace) -> int:
    engine = SigmaEngine.from_path(
        args.rules,
        min_level=args.min_level,
        category="process_creation",
    )
    events = collect_live_process_telemetry()
    summary = engine.evaluate_stream(events, source_file="live_process_snapshot")
    output = render_report(
        summary,
        fmt=args.format,
        verbose=args.verbose,
        output_path=args.output,
    )
    print(output)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    report = validate_rules_path(args.rules)
    print(
        f"Checked {report.files_checked} file(s) | "
        f"Valid rules: {report.rules_valid} | "
        f"Issues: {len(report.issues)}"
    )
    for issue in report.issues:
        print(f"  [{issue.severity.upper()}] {issue.path}: {issue.message}")
    return 0 if report.ok else 1


def _cmd_list_rules(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    print(f"Loaded {len(rules)} Sigma rule(s):\n")
    for rule in rules:
        mitre = ", ".join(rule.mitre_tags) if rule.mitre_tags else "-"
        print(
            f"- [{rule.level.upper():<8}] {rule.title}\n"
            f"  logsource={rule.logsource.label()} | status={rule.status} | mitre={mitre}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "live":
        return _cmd_live(args)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "list-rules":
        return _cmd_list_rules(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())

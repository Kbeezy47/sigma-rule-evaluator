"""Alert reporters for terminal display, JSON, CSV, and Markdown SOC triage reports."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from sigma_eval.models import EvaluationSummary

_LEVEL_BADGE = {
    "critical": "[CRITICAL]",
    "high": "[HIGH]    ",
    "medium": "[MEDIUM]  ",
    "low": "[LOW]     ",
    "informational": "[INFO]    ",
}


def format_terminal(summary: EvaluationSummary, *, verbose: bool = False) -> str:
    """Format an EvaluationSummary for readable CLI output."""
    lines: list[str] = []
    counts = summary.counts_by_level()
    lines.append("=" * 72)
    lines.append(
        f"Sigma Evaluation Summary | Rules: {summary.rules_loaded} | "
        f"Events: {summary.events_scanned} | Alerts: {summary.match_count}"
    )
    lines.append(
        "Severity Breakdown       | "
        f"Critical: {counts['critical']}  High: {counts['high']}  "
        f"Medium: {counts['medium']}  Low: {counts['low']}  Info: {counts['informational']}"
    )
    lines.append("=" * 72)

    if not summary.matches:
        lines.append("No detections triggered.")
        return "\n".join(lines)

    for idx, hit in enumerate(summary.matches, start=1):
        badge = _LEVEL_BADGE.get(hit.rule.level.lower(), f"[{hit.rule.level.upper()}]")
        mitre = ", ".join(hit.rule.mitre_tags) if hit.rule.mitre_tags else "none"
        lines.append(f"\n#{idx} {badge} {hit.rule.title}")
        lines.append(
            f"    Event #{hit.event_index}"
            + (f" ({hit.source_file})" if hit.source_file else "")
            + f" | Logsource: {hit.rule.logsource.label()} | MITRE: {mitre}"
        )
        lines.append(f"    Matched Selections: {', '.join(hit.matched_selections)}")
        if hit.matched_fields:
            lines.append("    Matched Fields:")
            for field_name, value in hit.matched_fields.items():
                val_str = str(value)
                if len(val_str) > 160 and not verbose:
                    val_str = val_str[:157] + "..."
                lines.append(f"      - {field_name}: {val_str}")
        if verbose:
            lines.append(f"    Raw Event: {json.dumps(hit.event, default=str)}")

    return "\n".join(lines)


def format_json(summary: EvaluationSummary) -> str:
    """Serialize EvaluationSummary and all matches to pretty-printed JSON."""
    payload = {
        "summary": {
            "rules_loaded": summary.rules_loaded,
            "events_scanned": summary.events_scanned,
            "match_count": summary.match_count,
            "counts_by_level": summary.counts_by_level(),
        },
        "alerts": [hit.to_dict() for hit in summary.matches],
    }
    return json.dumps(payload, indent=2, default=str)


def format_csv(summary: EvaluationSummary) -> str:
    """Serialize matches into CSV format for SIEM/spreadsheet ingestion."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "level",
            "rule_title",
            "rule_id",
            "logsource",
            "mitre_tags",
            "source_file",
            "event_index",
            "matched_selections",
            "matched_fields",
        ]
    )
    for hit in summary.matches:
        writer.writerow(
            [
                hit.rule.level,
                hit.rule.title,
                hit.rule.rule_id or "",
                hit.rule.logsource.label(),
                ";".join(hit.rule.mitre_tags),
                hit.source_file,
                hit.event_index,
                ";".join(hit.matched_selections),
                json.dumps(hit.matched_fields, default=str),
            ]
        )
    return buf.getvalue()


def format_markdown(summary: EvaluationSummary) -> str:
    """Generate a Markdown SOC triage report."""
    counts = summary.counts_by_level()
    lines = [
        "# Sigma Detection Triage Report",
        "",
        f"- **Rules Loaded:** {summary.rules_loaded}",
        f"- **Events Scanned:** {summary.events_scanned}",
        f"- **Total Alerts:** {summary.match_count}",
        f"- **Severity Breakdown:** Critical: {counts['critical']} | High: {counts['high']} | "
        f"Medium: {counts['medium']} | Low: {counts['low']} | Info: {counts['informational']}",
        "",
    ]
    if not summary.matches:
        lines.append("_No detections triggered._")
        return "\n".join(lines)

    lines.append("| # | Level | Rule Title | Logsource | Event # | MITRE ATT&CK | Matched Fields |")
    lines.append("|---|-------|------------|-----------|---------|--------------|----------------|")
    for idx, hit in enumerate(summary.matches, start=1):
        mitre = ", ".join(hit.rule.mitre_tags) or "-"
        fields_preview = "; ".join(f"`{k}`={str(v)[:60]}" for k, v in hit.matched_fields.items())
        fields_preview = fields_preview.replace("|", "\\|")
        lines.append(
            f"| {idx} | **{hit.rule.level.upper()}** | {hit.rule.title} | "
            f"{hit.rule.logsource.label()} | {hit.event_index} | {mitre} | {fields_preview} |"
        )
    return "\n".join(lines)


def render_report(
    summary: EvaluationSummary,
    *,
    fmt: str = "table",
    verbose: bool = False,
    output_path: str | Path | None = None,
) -> str:
    """Render report in the requested format and optionally write it to disk."""
    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        rendered = format_json(summary)
    elif fmt_lower == "csv":
        rendered = format_csv(summary)
    elif fmt_lower in {"md", "markdown"}:
        rendered = format_markdown(summary)
    else:
        rendered = format_terminal(summary, verbose=verbose)

    if output_path is not None:
        Path(output_path).write_text(rendered, encoding="utf-8")

    return rendered

"""Sigma YAML rule parser and static validator."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sigma_eval.condition import ConditionSyntaxError, validate_condition
from sigma_eval.models import LogSource, SigmaRule
from sigma_eval.modifiers import SUPPORTED_MODIFIERS, parse_field_modifiers


class RuleParseError(ValueError):
    """Raised when a Sigma YAML rule is malformed or missing required fields."""


@dataclass(slots=True)
class ValidationIssue:
    """Represents a validation error or warning for a Sigma rule file."""

    path: str
    severity: str  # "error" or "warning"
    message: str


@dataclass(slots=True)
class ValidationReport:
    """Validation summary across one or more Sigma rule files."""

    files_checked: int = 0
    rules_valid: int = 0
    issues: list[ValidationIssue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def parse_rule_dict(data: dict[str, Any], source_path: Path | None = None) -> SigmaRule:
    """Convert a parsed YAML mapping into a validated SigmaRule."""
    if not isinstance(data, dict):
        raise RuleParseError("Rule document must be a YAML mapping")

    title = data.get("title")
    if not title or not isinstance(title, str):
        raise RuleParseError("Missing required 'title' field")

    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise RuleParseError(f"Rule {title!r} is missing a valid 'detection' mapping")

    condition = detection.get("condition")
    if not condition:
        raise RuleParseError(f"Rule {title!r} is missing 'detection.condition'")
    if isinstance(condition, list):
        # Some Sigma rules specify multiple conditions (OR semantics)
        condition = " or ".join(f"({c})" for c in condition)
    elif not isinstance(condition, str):
        raise RuleParseError(f"Rule {title!r} has invalid 'detection.condition'")

    ls_raw = data.get("logsource") or {}
    if not isinstance(ls_raw, dict):
        raise RuleParseError(f"Rule {title!r} has invalid 'logsource' mapping")

    logsource = LogSource(
        category=ls_raw.get("category"),
        product=ls_raw.get("product"),
        service=ls_raw.get("service"),
        definition=ls_raw.get("definition"),
    )

    rule = SigmaRule(
        title=title.strip(),
        rule_id=str(data["id"]) if data.get("id") is not None else None,
        status=str(data.get("status", "experimental")).lower(),
        description=str(data.get("description", "")).strip(),
        author=str(data.get("author", "")).strip(),
        date=str(data.get("date", "")),
        modified=str(data.get("modified", "")),
        level=str(data.get("level", "medium")).lower(),
        tags=_as_str_list(data.get("tags")),
        references=_as_str_list(data.get("references")),
        falsepositives=_as_str_list(data.get("falsepositives")),
        logsource=logsource,
        detection=detection,
        condition=condition.strip(),
        source_path=source_path,
    )

    selection_names = list(rule.selections.keys())
    if not selection_names:
        raise RuleParseError(f"Rule {title!r} defines no detection selections")

    try:
        validate_condition(rule.condition, selection_names)
    except ConditionSyntaxError as exc:
        raise RuleParseError(f"Rule {title!r} has invalid condition: {exc}") from exc

    return rule


def parse_rule_yaml(yaml_text: str, source_path: Path | None = None) -> list[SigmaRule]:
    """Parse one or more Sigma rules from a YAML string (supports multi-doc YAML)."""
    docs = list(yaml.safe_load_all(yaml_text))
    rules: list[SigmaRule] = []
    for doc in docs:
        if doc is None:
            continue
        # Skip Sigma correlation/action documents that lack 'detection'
        if isinstance(doc, dict) and "action" in doc and "detection" not in doc:
            continue
        rules.append(parse_rule_dict(doc, source_path=source_path))
    return rules


def parse_rule_file(path: str | Path) -> list[SigmaRule]:
    """Read and parse Sigma rule(s) from a single YAML file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    return parse_rule_yaml(text, source_path=file_path)


def discover_rule_files(rule_path: str | Path) -> list[Path]:
    """Return sorted list of .yml/.yaml files from a file or directory."""
    target = Path(rule_path)
    if target.is_file():
        return [target]
    if target.is_dir():
        files = [
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        ]
        return sorted(files)
    raise FileNotFoundError(f"Rule path does not exist: {target}")


def load_rules(rule_paths: str | Path | list[str | Path]) -> list[SigmaRule]:
    """Load all Sigma rules from one or more files or directories."""
    paths = [rule_paths] if isinstance(rule_paths, (str, Path)) else rule_paths
    rules: list[SigmaRule] = []
    for rp in paths:
        for file_path in discover_rule_files(rp):
            rules.extend(parse_rule_file(file_path))
    return rules


def _check_selection_modifiers(selection: Any, path_str: str, issues: list[ValidationIssue]) -> None:
    if isinstance(selection, dict):
        for key in selection:
            _, mods = parse_field_modifiers(str(key))
            for mod in mods:
                if mod not in SUPPORTED_MODIFIERS:
                    issues.append(
                        ValidationIssue(
                            path=path_str,
                            severity="warning",
                            message=f"Unsupported or custom modifier '|{mod}' in field {key!r}",
                        )
                    )
    elif isinstance(selection, list):
        for item in selection:
            if isinstance(item, dict):
                _check_selection_modifiers(item, path_str, issues)


def validate_rules_path(rule_path: str | Path) -> ValidationReport:
    """Validate all Sigma YAML files at a path and return a structured report."""
    report = ValidationReport()
    files = discover_rule_files(rule_path)
    for file_path in files:
        report.files_checked += 1
        path_str = str(file_path)
        try:
            rules = parse_rule_file(file_path)
        except (yaml.YAMLError, RuleParseError, OSError) as exc:
            report.issues.append(
                ValidationIssue(path=path_str, severity="error", message=str(exc))
            )
            continue

        if not rules:
            report.issues.append(
                ValidationIssue(
                    path=path_str,
                    severity="warning",
                    message="File contains no Sigma detection rules",
                )
            )
            continue

        for rule in rules:
            report.rules_valid += 1
            if not rule.rule_id:
                report.issues.append(
                    ValidationIssue(
                        path=path_str,
                        severity="warning",
                        message=f"Rule {rule.title!r} is missing recommended 'id' UUID",
                    )
                )
            if not rule.tags:
                report.issues.append(
                    ValidationIssue(
                        path=path_str,
                        severity="warning",
                        message=f"Rule {rule.title!r} has no MITRE ATT&CK or category tags",
                    )
                )
            for sel_val in rule.selections.values():
                _check_selection_modifiers(sel_val, path_str, report.issues)

    return report

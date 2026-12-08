"""Core Sigma detection evaluation engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from sigma_eval.condition import evaluate_condition
from sigma_eval.models import EvaluationSummary, MatchResult, SEVERITY_ORDER, SigmaRule
from sigma_eval.modifiers import match_field_values, parse_field_modifiers
from sigma_eval.parser import load_rules


def _lookup_event_field(event: dict[str, Any], field_name: str) -> tuple[bool, Any]:
    """Look up a field in an event dictionary (case-insensitive fallback + dot-path support)."""
    if field_name in event:
        return True, event[field_name]

    # Case-insensitive top-level lookup
    lower_target = field_name.lower()
    for key, val in event.items():
        if key.lower() == lower_target:
            return True, val

    # Dot-notation nested lookup (e.g. "winlog.event_data.CommandLine")
    if "." in field_name:
        cursor: Any = event
        for segment in field_name.split("."):
            if isinstance(cursor, dict):
                if segment in cursor:
                    cursor = cursor[segment]
                else:
                    seg_lower = segment.lower()
                    matched_key = next((k for k in cursor if k.lower() == seg_lower), None)
                    if matched_key is None:
                        return False, None
                    cursor = cursor[matched_key]
            else:
                return False, None
        return True, cursor

    return False, None


def _event_as_searchable_text(event: dict[str, Any]) -> str:
    """Concatenate all scalar field values for keyword-only Sigma selections."""
    parts: list[str] = []
    for val in event.values():
        if val is not None and not isinstance(val, (dict, list)):
            parts.append(str(val))
    return "\n".join(parts)


def _evaluate_mapping_selection(
    selection: dict[str, Any],
    event: dict[str, Any],
    matched_fields: dict[str, Any],
) -> bool:
    """Evaluate a field->pattern dictionary (all field entries are ANDed)."""
    local_matches: dict[str, Any] = {}
    for field_spec, expected in selection.items():
        field_name, modifiers = parse_field_modifiers(str(field_spec))
        exists, actual_value = _lookup_event_field(event, field_name)
        if not match_field_values(actual_value, expected, modifiers, field_exists=exists):
            return False
        local_matches[field_name] = actual_value

    matched_fields.update(local_matches)
    return True


def _evaluate_selection(
    selection_def: Any,
    event: dict[str, Any],
    matched_fields: dict[str, Any],
) -> bool:
    """Evaluate a Sigma selection block (mapping, list of mappings, or list of keywords)."""
    if isinstance(selection_def, dict):
        return _evaluate_mapping_selection(selection_def, event, matched_fields)

    if isinstance(selection_def, list):
        # List of dicts: OR across dict branches
        if all(isinstance(item, dict) for item in selection_def):
            for branch in selection_def:
                branch_fields: dict[str, Any] = {}
                if _evaluate_mapping_selection(branch, event, branch_fields):
                    matched_fields.update(branch_fields)
                    return True
            return False

        # List of keywords: match if any keyword substring appears in any event field
        haystack = _event_as_searchable_text(event)
        for keyword in selection_def:
            if match_field_values(haystack, keyword, ["contains"], field_exists=True):
                matched_fields["_keyword"] = keyword
                return True
        return False

    # Single scalar keyword
    haystack = _event_as_searchable_text(event)
    if match_field_values(haystack, selection_def, ["contains"], field_exists=True):
        matched_fields["_keyword"] = selection_def
        return True
    return False


class SigmaEngine:
    """Evaluates a collection of Sigma rules against normalized log events."""

    def __init__(
        self,
        rules: list[SigmaRule],
        *,
        min_level: str | None = None,
        category: str | None = None,
        product: str | None = None,
        service: str | None = None,
    ) -> None:
        min_rank = SEVERITY_ORDER.get(min_level.lower(), 0) if min_level else 0
        self.rules: list[SigmaRule] = [
            rule
            for rule in rules
            if rule.severity_rank >= min_rank
            and rule.logsource.matches_filter(
                category=category, product=product, service=service
            )
        ]

    @classmethod
    def from_path(
        cls,
        rule_paths: str | Path | list[str | Path],
        *,
        min_level: str | None = None,
        category: str | None = None,
        product: str | None = None,
        service: str | None = None,
    ) -> SigmaEngine:
        rules = load_rules(rule_paths)
        return cls(
            rules,
            min_level=min_level,
            category=category,
            product=product,
            service=service,
        )

    def evaluate_event(
        self,
        event: dict[str, Any],
        *,
        event_index: int = 0,
        source_file: str = "",
    ) -> list[MatchResult]:
        """Evaluate all loaded rules against a single event."""
        hits: list[MatchResult] = []
        for rule in self.rules:
            selections = rule.selections
            selection_names = list(selections.keys())
            selection_fields: dict[str, dict[str, Any]] = {}

            def _eval_sel(name: str) -> bool:
                fields_hit: dict[str, Any] = {}
                ok = _evaluate_selection(selections[name], event, fields_hit)
                if ok:
                    selection_fields[name] = fields_hit
                return ok

            matched, matched_selections = evaluate_condition(
                rule.condition, selection_names, _eval_sel
            )
            if matched:
                combined_fields: dict[str, Any] = {}
                for sel_name in matched_selections:
                    combined_fields.update(selection_fields.get(sel_name, {}))
                hits.append(
                    MatchResult(
                        rule=rule,
                        event_index=event_index,
                        event=event,
                        matched_selections=matched_selections,
                        matched_fields=combined_fields,
                        source_file=source_file,
                    )
                )
        return hits

    def evaluate_stream(
        self,
        events: Iterable[dict[str, Any]],
        *,
        source_file: str = "",
    ) -> EvaluationSummary:
        """Evaluate all loaded rules against an iterable stream of events."""
        summary = EvaluationSummary(rules_loaded=len(self.rules), events_scanned=0)
        for idx, event in enumerate(events):
            summary.events_scanned += 1
            hits = self.evaluate_event(event, event_index=idx, source_file=source_file)
            summary.matches.extend(hits)
        return summary

"""Core data models for Sigma rules, matches, and evaluation summaries."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(slots=True)
class LogSource:
    """Sigma rule logsource metadata."""

    category: str | None = None
    product: str | None = None
    service: str | None = None
    definition: str | None = None

    def matches_filter(
        self,
        category: str | None = None,
        product: str | None = None,
        service: str | None = None,
    ) -> bool:
        """Return True if this logsource matches the requested filters."""
        if category and (self.category or "").lower() != category.lower():
            return False
        if product and (self.product or "").lower() != product.lower():
            return False
        if service and (self.service or "").lower() != service.lower():
            return False
        return True

    def label(self) -> str:
        parts = [p for p in (self.product, self.category, self.service) if p]
        return "/".join(parts) if parts else "generic"


@dataclass(slots=True)
class SigmaRule:
    """Parsed representation of a Sigma detection rule."""

    title: str
    detection: dict[str, Any]
    condition: str
    rule_id: str | None = None
    status: str = "experimental"
    description: str = ""
    author: str = ""
    date: str = ""
    modified: str = ""
    level: str = "medium"
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    logsource: LogSource = field(default_factory=LogSource)
    source_path: Path | None = None

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.level.lower(), 2)

    @property
    def selections(self) -> dict[str, Any]:
        """All named detection identifiers excluding 'condition' and 'timeframe'."""
        return {
            key: value
            for key, value in self.detection.items()
            if key not in {"condition", "timeframe"}
        }

    @property
    def mitre_tags(self) -> list[str]:
        """Extract MITRE ATT&CK tags (e.g. attack.t1059.001) in normalized form."""
        return [t for t in self.tags if t.lower().startswith("attack.")]


@dataclass(slots=True)
class MatchResult:
    """Represents a single Sigma rule hit against an event."""

    rule: SigmaRule
    event_index: int
    event: dict[str, Any]
    matched_selections: list[str] = field(default_factory=list)
    matched_fields: dict[str, Any] = field(default_factory=dict)
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize match into a JSON-friendly alert dictionary."""
        return {
            "rule_title": self.rule.title,
            "rule_id": self.rule.rule_id,
            "level": self.rule.level,
            "status": self.rule.status,
            "logsource": self.rule.logsource.label(),
            "mitre_tags": self.rule.mitre_tags,
            "tags": self.rule.tags,
            "event_index": self.event_index,
            "source_file": self.source_file,
            "matched_selections": self.matched_selections,
            "matched_fields": self.matched_fields,
            "event": self.event,
        }


@dataclass(slots=True)
class EvaluationSummary:
    """Aggregate statistics for an evaluation run."""

    rules_loaded: int
    events_scanned: int
    matches: list[MatchResult] = field(default_factory=list)

    @property
    def match_count(self) -> int:
        return len(self.matches)

    def counts_by_level(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        }
        for hit in self.matches:
            lvl = hit.rule.level.lower()
            counts[lvl] = counts.get(lvl, 0) + 1
        return counts

"""Lightweight Sigma Rule Evaluator for SOC detection-as-code."""

from sigma_eval.engine import SigmaEngine
from sigma_eval.models import EvaluationSummary, LogSource, MatchResult, SigmaRule
from sigma_eval.parser import load_rules, parse_rule_file, parse_rule_yaml

__all__ = [
    "EvaluationSummary",
    "LogSource",
    "MatchResult",
    "SigmaEngine",
    "SigmaRule",
    "load_rules",
    "parse_rule_file",
    "parse_rule_yaml",
]

__version__ = "0.1.0"

"""Recursive-descent parser and evaluator for Sigma `detection.condition` expressions.

Supports:
- Boolean operators: `and`, `or`, `not` (with standard precedence: not > and > or)
- Parenthesized grouping: `(selection_a or selection_b) and not filter_main`
- Quantifiers: `1 of selection*`, `all of selection*`, `1 of them`, `all of them`
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Callable


class ConditionSyntaxError(ValueError):
    """Raised when a Sigma condition string cannot be parsed."""


@dataclass(slots=True)
class _Token:
    kind: str  # LPAREN, RPAREN, AND, OR, NOT, OF, ONE, ALL, IDENT, EOF
    value: str
    pos: int


_TOKEN_REGEX = re.compile(
    r"""
    (?P<SPACE>\s+)
    | (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<WORD>[A-Za-z0-9_*?.-]+)
    """,
    re.VERBOSE,
)


def tokenize_condition(condition: str) -> list[_Token]:
    """Tokenize a Sigma condition expression."""
    tokens: list[_Token] = []
    pos = 0
    while pos < len(condition):
        match = _TOKEN_REGEX.match(condition, pos)
        if not match:
            raise ConditionSyntaxError(
                f"Unexpected character {condition[pos]!r} at position {pos} in condition: {condition!r}"
            )
        kind = match.lastgroup
        text = match.group(0)
        if kind == "SPACE":
            pos = match.end()
            continue
        if kind in {"LPAREN", "RPAREN"}:
            tokens.append(_Token(kind, text, pos))
        else:
            lower = text.lower()
            if lower == "and":
                tokens.append(_Token("AND", text, pos))
            elif lower == "or":
                tokens.append(_Token("OR", text, pos))
            elif lower == "not":
                tokens.append(_Token("NOT", text, pos))
            elif lower == "of":
                tokens.append(_Token("OF", text, pos))
            elif lower == "1":
                tokens.append(_Token("ONE", text, pos))
            elif lower == "all":
                tokens.append(_Token("ALL", text, pos))
            else:
                tokens.append(_Token("IDENT", text, pos))
        pos = match.end()
    tokens.append(_Token("EOF", "", len(condition)))
    return tokens


class _ConditionParser:
    """Grammar:
    expr     -> or_expr EOF
    or_expr  -> and_expr ( 'or' and_expr )*
    and_expr -> not_expr ( 'and' not_expr )*
    not_expr -> 'not' not_expr | primary
    primary  -> '(' or_expr ')'
              | ('1' | 'all') 'of' IDENT
              | IDENT
    """

    def __init__(
        self,
        tokens: list[_Token],
        selection_names: list[str],
        eval_selection: Callable[[str], bool],
    ) -> None:
        self.tokens = tokens
        self.idx = 0
        self.selection_names = selection_names
        self.eval_selection = eval_selection
        self.matched_identifiers: list[str] = []

    @property
    def current(self) -> _Token:
        return self.tokens[self.idx]

    def _advance(self) -> _Token:
        tok = self.tokens[self.idx]
        self.idx += 1
        return tok

    def parse(self) -> bool:
        result = self._parse_or()
        if self.current.kind != "EOF":
            raise ConditionSyntaxError(
                f"Unexpected token {self.current.value!r} at position {self.current.pos}"
            )
        return result

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while self.current.kind == "OR":
            self._advance()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while self.current.kind == "AND":
            self._advance()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        if self.current.kind == "NOT":
            self._advance()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self.current
        if tok.kind == "LPAREN":
            self._advance()
            val = self._parse_or()
            if self.current.kind != "RPAREN":
                raise ConditionSyntaxError(
                    f"Missing closing ')' at position {self.current.pos}"
                )
            self._advance()
            return val

        if tok.kind in {"ONE", "ALL"}:
            quantifier = self._advance().kind
            if self.current.kind != "OF":
                raise ConditionSyntaxError(
                    f"Expected 'of' after {tok.value!r} at position {self.current.pos}"
                )
            self._advance()
            if self.current.kind != "IDENT":
                raise ConditionSyntaxError(
                    f"Expected selection pattern or 'them' after 'of' at position {self.current.pos}"
                )
            pattern = self._advance().value
            return self._eval_quantifier(quantifier, pattern)

        if tok.kind == "IDENT":
            ident = self._advance().value
            if ident not in self.selection_names:
                raise ConditionSyntaxError(
                    f"Unknown selection identifier {ident!r} in condition"
                )
            matched = self.eval_selection(ident)
            if matched and ident not in self.matched_identifiers:
                self.matched_identifiers.append(ident)
            return matched

        raise ConditionSyntaxError(
            f"Unexpected token {tok.value!r} at position {tok.pos}"
        )

    def _eval_quantifier(self, quantifier: str, pattern: str) -> bool:
        if pattern.lower() == "them":
            targets = list(self.selection_names)
        else:
            targets = [
                name for name in self.selection_names if fnmatch.fnmatch(name, pattern)
            ]

        if not targets:
            raise ConditionSyntaxError(
                f"Quantifier pattern {pattern!r} matched no detection selections"
            )

        results: list[bool] = []
        for name in targets:
            res = self.eval_selection(name)
            if res and name not in self.matched_identifiers:
                self.matched_identifiers.append(name)
            results.append(res)

        if quantifier == "ONE":
            return any(results)
        return all(results)


def validate_condition(condition: str, selection_names: list[str]) -> None:
    """Validate condition syntax and selection references without evaluating real events."""
    if not condition or not condition.strip():
        raise ConditionSyntaxError("Condition cannot be empty")
    if "|" in condition:
        raise ConditionSyntaxError(
            "Aggregation/pipe conditions (e.g. '| count()') are not supported by this lightweight evaluator"
        )
    tokens = tokenize_condition(condition)
    parser = _ConditionParser(
        tokens=tokens,
        selection_names=selection_names,
        eval_selection=lambda _name: False,
    )
    parser.parse()


def evaluate_condition(
    condition: str,
    selection_names: list[str],
    eval_selection: Callable[[str], bool],
) -> tuple[bool, list[str]]:
    """Evaluate a Sigma condition against an event and return (matched, matched_selections)."""
    tokens = tokenize_condition(condition)
    cache: dict[str, bool] = {}

    def _cached_eval(name: str) -> bool:
        if name not in cache:
            cache[name] = eval_selection(name)
        return cache[name]

    parser = _ConditionParser(
        tokens=tokens,
        selection_names=selection_names,
        eval_selection=_cached_eval,
    )
    matched = parser.parse()
    return matched, parser.matched_identifiers

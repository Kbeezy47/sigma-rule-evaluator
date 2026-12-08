"""Sigma field modifier evaluation logic.

Supports core Sigma specification modifiers:
- Default wildcard matching (* and ?, case-insensitive)
- contains, startswith, endswith
- all (require all values in a list to match)
- cased (case-sensitive comparison)
- re (regular expression matching)
- cidr (IPv4/IPv6 network membership)
- base64, base64offset (Base64-encoded payload matching)
- windash (normalize '-' and '/' Windows CLI flag prefixes)
- gt, gte, lt, lte (numeric comparisons)
- exists (check field presence)
"""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any

SUPPORTED_MODIFIERS: frozenset[str] = frozenset(
    {
        "contains",
        "startswith",
        "endswith",
        "all",
        "cased",
        "re",
        "cidr",
        "base64",
        "base64offset",
        "windash",
        "gt",
        "gte",
        "lt",
        "lte",
        "exists",
    }
)


def parse_field_modifiers(field_spec: str) -> tuple[str, list[str]]:
    """Split a Sigma field expression like 'CommandLine|contains|all' into (field, modifiers)."""
    parts = field_spec.split("|")
    field_name = parts[0]
    modifiers = [m.strip().lower() for m in parts[1:] if m.strip()]
    return field_name, modifiers


def _wildcard_to_regex(pattern: str, anchor_start: bool = True, anchor_end: bool = True) -> str:
    """Convert Sigma wildcards (* and ?) into a regex pattern, respecting \\* and \\? escapes."""
    out: list[str] = []
    i = 0
    length = len(pattern)
    while i < length:
        ch = pattern[i]
        if ch == "\\" and i + 1 < length and pattern[i + 1] in {"*", "?", "\\"}:
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    prefix = "^" if anchor_start else ""
    suffix = "$" if anchor_end else ""
    return f"{prefix}{''.join(out)}{suffix}"


def _base64_offset_variants(value: str) -> list[str]:
    """Generate the 3 Base64 offset substrings used by Sigma's |base64offset modifier."""
    raw = value.encode("utf-8")
    variants: list[str] = []
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + raw
        encoded = base64.b64encode(padded).decode("ascii")
        # Trim prefix characters affected by leading zero bytes
        start_trim = {0: 0, 1: 2, 2: 3}[offset]
        # Trim trailing padding/partial chars affected by end alignment
        rem = (len(raw) + offset) % 3
        end_trim = {0: 0, 1: 3, 2: 2}[rem]
        trimmed = encoded[start_trim : len(encoded) - end_trim if end_trim else None]
        if trimmed:
            variants.append(trimmed)
    return variants


def _windash_variants(pattern: str) -> list[str]:
    """Expand '-' and '/' flag prefixes to match Windows CLI dash variations."""
    # Replace common flag prefixes (' -', ' /', leading '-' or '/')
    variants = {pattern}
    if "-" in pattern:
        variants.add(pattern.replace("-", "/"))
    if "/" in pattern:
        variants.add(pattern.replace("/", "-"))
    return list(variants)


def _compare_numeric(actual: Any, expected: Any, op: str) -> bool:
    try:
        a_num = float(actual)
        e_num = float(expected)
    except (TypeError, ValueError):
        return False
    if op == "gt":
        return a_num > e_num
    if op == "gte":
        return a_num >= e_num
    if op == "lt":
        return a_num < e_num
    if op == "lte":
        return a_num <= e_num
    return False


def _match_cidr(actual: Any, expected: Any) -> bool:
    if actual is None or expected is None:
        return False
    try:
        ip = ipaddress.ip_address(str(actual).strip())
        net = ipaddress.ip_network(str(expected).strip(), strict=False)
        return ip in net
    except ValueError:
        return False


def _match_single_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    """Evaluate a single actual event value against a single expected Sigma pattern."""
    mod_set = set(modifiers)

    # Null / None matching
    if expected is None:
        return actual is None or actual == ""

    if actual is None:
        return False

    # Numeric comparisons
    for num_op in ("gt", "gte", "lt", "lte"):
        if num_op in mod_set:
            return _compare_numeric(actual, expected, num_op)

    # CIDR matching
    if "cidr" in mod_set:
        return _match_cidr(actual, expected)

    actual_str = str(actual)
    expected_str = str(expected)

    # Base64 transformations (these turn the expected pattern into encoded substring(s))
    if "base64" in mod_set:
        encoded = base64.b64encode(expected_str.encode("utf-8")).decode("ascii")
        expected_variants = [encoded]
        # Base64 is inherently case-sensitive
        mod_set.add("cased")
    elif "base64offset" in mod_set:
        expected_variants = _base64_offset_variants(expected_str)
        mod_set.add("cased")
        mod_set.add("contains")
    elif "windash" in mod_set:
        expected_variants = _windash_variants(expected_str)
    else:
        expected_variants = [expected_str]

    cased = "cased" in mod_set
    flags = re.DOTALL if cased else (re.IGNORECASE | re.DOTALL)

    # Regular expression matching
    if "re" in mod_set:
        for variant in expected_variants:
            try:
                if re.search(variant, actual_str, flags):
                    return True
            except re.error:
                return False
        return False

    # Substring / prefix / suffix / wildcard exact matching
    for variant in expected_variants:
        if "contains" in mod_set:
            if "*" in variant or "?" in variant:
                rx = _wildcard_to_regex(variant, anchor_start=False, anchor_end=False)
                if re.search(rx, actual_str, flags):
                    return True
            else:
                haystack = actual_str if cased else actual_str.lower()
                needle = variant if cased else variant.lower()
                if needle in haystack:
                    return True
        elif "startswith" in mod_set:
            if "*" in variant or "?" in variant:
                rx = _wildcard_to_regex(variant, anchor_start=True, anchor_end=False)
                if re.search(rx, actual_str, flags):
                    return True
            else:
                haystack = actual_str if cased else actual_str.lower()
                needle = variant if cased else variant.lower()
                if haystack.startswith(needle):
                    return True
        elif "endswith" in mod_set:
            if "*" in variant or "?" in variant:
                rx = _wildcard_to_regex(variant, anchor_start=False, anchor_end=True)
                if re.search(rx, actual_str, flags):
                    return True
            else:
                haystack = actual_str if cased else actual_str.lower()
                needle = variant if cased else variant.lower()
                if haystack.endswith(needle):
                    return True
        else:
            # Default Sigma match: exact match with wildcard support (* and ?)
            if "*" in variant or "?" in variant:
                rx = _wildcard_to_regex(variant, anchor_start=True, anchor_end=True)
                if re.match(rx, actual_str, flags):
                    return True
            else:
                if cased:
                    if actual_str == variant:
                        return True
                else:
                    if actual_str.lower() == variant.lower():
                        return True

    return False


def match_field_values(
    actual_value: Any,
    expected: Any,
    modifiers: list[str],
    field_exists: bool = True,
) -> bool:
    """Evaluate an event field value against an expected Sigma value or list of values.

    Handles:
    - `exists` modifier (boolean check on field presence)
    - `all` modifier (every item in `expected` list must match)
    - Default list semantics (OR across `expected` list items)
    - List-typed event values (matches if any element satisfies the pattern)
    """
    mod_set = set(modifiers)

    if "exists" in mod_set:
        want_exists = bool(expected)
        return field_exists is want_exists

    if not field_exists:
        # In Sigma, `Field: null` can match missing or empty fields
        if expected is None:
            return True
        if isinstance(expected, list) and any(v is None for v in expected):
            return True
        return False

    actual_items = actual_value if isinstance(actual_value, list) else [actual_value]

    def _matches_any_actual(pattern: Any) -> bool:
        return any(_match_single_value(item, pattern, modifiers) for item in actual_items)

    if isinstance(expected, list):
        if "all" in mod_set:
            return all(_matches_any_actual(pattern) for pattern in expected)
        return any(_matches_any_actual(pattern) for pattern in expected)

    return _matches_any_actual(expected)

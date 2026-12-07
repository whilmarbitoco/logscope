from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from typing import Iterable

from .models import LogEvent


class QueryError(ValueError):
    pass


@dataclass
class QueryResult:
    events: list[LogEvent]
    context: int = 2
    description: str = "All events"
    columns: list[str] | None = None
    rows: list[list[str]] | None = None


_BUILTIN_FIELDS = {
    "source", "line", "line_number", "timestamp", "timestamps",
    "level", "raw", "message",
}
_EXTRACTED_FIELDS = {
    "ip_addresses", "ipv4_addresses", "ipv6_addresses", "ip_ports",
    "urls", "url_params", "url_param_keys", "emails", "hashes", "domains",
    "http_status_codes", "error_codes", "rce_indicators",
    "uuids", "cve_ids", "mac_addresses", "http_methods",
    "cidrs", "request_paths", "user_agents",
}
_KNOWN_FIELDS = _BUILTIN_FIELDS | _EXTRACTED_FIELDS

_SEVERITY_RANK = {
    "TRACE": 0, "DEBUG": 1, "INFO": 2, "NOTICE": 3, "WARNING": 4,
    "ERROR": 5, "CRITICAL": 6, "ALERT": 7, "EMERGENCY": 8,
}
_LEVEL_ALIASES = {"WARN": "WARNING", "FATAL": "CRITICAL", "SEVERE": "ERROR"}

_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_HEX_RE = re.compile(r"^0[xX][0-9A-Fa-f]+$")
_EPOCH_RE = re.compile(r"^\d{10}(?:\.\d+)?$|^\d{13}$|^\d{16}$|^\d{19}$")

_TIMESTAMP_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
    "%a, %d %b %Y %H:%M:%S %z",
    "%a, %d %b %Y %H:%M:%S",
    "%d %b %Y %H:%M:%S %z",
    "%d %b %Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S.%f",
    "%d/%m/%Y %H:%M:%S",
    "%Y/%m/%d",
    "%m/%d/%Y",
    "%d/%m/%Y",
    "%Y.%m.%d %H:%M:%S",
    "%Y.%m.%d",
    "%d.%m.%Y %H:%M:%S",
    "%d.%m.%Y",
    "%m.%d.%Y %H:%M:%S",
    "%m.%d.%Y",
]


def _split_pipeline(query: str) -> list[str]:
    """Split on pipes outside quoted strings."""
    parts, current = [], []
    quote = None
    escaped = False
    for char in query:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\" and quote:
            current.append(char)
            escaped = True
            continue
        if char in {"'", '"'}:
            if quote == char:
                quote = None
            elif quote is None:
                quote = char
            current.append(char)
            continue
        if char == "|" and quote is None:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    parts.append("".join(current).strip())
    return [p for p in parts if p]


# Public alias for the TUI (header-click sort rewrites the sort stage).
split_pipeline = _split_pipeline


def _severity_rank(text: str) -> int | None:
    key = str(text).strip().upper()
    key = _LEVEL_ALIASES.get(key, key)
    return _SEVERITY_RANK.get(key)


def _epoch_to_seconds(text: str) -> float | None:
    try:
        if "." in text:
            seconds = float(text)
        elif len(text) == 10:
            seconds = float(int(text))
        elif len(text) == 13:
            seconds = int(text) / 1_000
        elif len(text) == 16:
            seconds = int(text) / 1_000_000
        elif len(text) == 19:
            seconds = int(text) / 1_000_000_000
        else:
            return None
    except ValueError:
        return None
    return seconds if 946_684_800 <= seconds <= 4_102_444_800 else None


@lru_cache(maxsize=8192)
def _parse_timestamp(text: str, date_order: str | None = None, reference_year: int | None = None) -> float | None:
    """Parse an extractor-emitted timestamp string to epoch seconds (float)."""
    value = " ".join(str(text).strip().split())
    if not value:
        return None
    if _EPOCH_RE.match(value):
        return _epoch_to_seconds(value)

    iso_candidate = value[:-1] + "+00:00" if value[-1:] in {"Z", "z"} else value
    try:
        parsed = datetime.fromisoformat(iso_candidate)
    except ValueError:
        parsed = None
    if parsed is not None:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()

    normalized = re.sub(r"\bSept\b", "Sep", value)
    normalized = re.sub(r"\s(GMT|UTC)$", " +0000", normalized)
    formats = _TIMESTAMP_FORMATS
    if date_order == "DMY":
        formats = [f for f in formats if f.startswith("%d")] + [f for f in formats if not f.startswith("%d")]
    for fmt in formats:
        try:
            parsed = datetime.strptime(normalized, fmt)
        except ValueError:
            continue
        return parsed.replace(tzinfo=timezone.utc).timestamp()

    # Syslog without year: fixed reference year keeps intra-year ordering.
    try:
        parsed = datetime.strptime(normalized + " 2000", "%b %d %H:%M:%S %Y")
        return parsed.replace(year=reference_year or 2000, tzinfo=timezone.utc).timestamp()
    except ValueError:
        pass

    for fmt in ("%H:%M:%S.%f", "%H:%M:%S"):
        try:
            parsed = datetime.strptime(normalized, fmt)
        except ValueError:
            continue
        return datetime(2000, 1, 1, parsed.hour, parsed.minute, parsed.second, parsed.microsecond, tzinfo=timezone.utc).timestamp()
    return None


def _typed_compare(actual: str, expected: str, field: str, date_order: str | None = None, reference_year: int | None = None) -> int:
    """Three-way compare (-1/0/1) with field-aware coercion."""
    field_key = field.lower()
    if field_key == "timestamp":
        left_ts = _parse_timestamp(actual, date_order=date_order, reference_year=reference_year)
        right_ts = _parse_timestamp(expected, date_order=date_order, reference_year=reference_year)
        if left_ts is not None and right_ts is not None:
            return (left_ts > right_ts) - (left_ts < right_ts)
    elif field_key == "level":
        left_rank = _severity_rank(actual)
        right_rank = _severity_rank(expected)
        if left_rank is not None and right_rank is not None:
            return (left_rank > right_rank) - (left_rank < right_rank)
    if _NUMERIC_RE.match(actual.strip()) and _NUMERIC_RE.match(expected.strip()):
        left_num = float(actual)
        right_num = float(expected)
        return (left_num > right_num) - (left_num < right_num)
    if _HEX_RE.match(actual.strip()) and _HEX_RE.match(expected.strip()):
        left_num = int(actual, 16)
        right_num = int(expected, 16)
        return (left_num > right_num) - (left_num < right_num)
    left_text = str(actual).casefold()
    right_text = str(expected).casefold()
    return (left_text > right_text) - (left_text < right_text)


def _field_values(event: LogEvent, field: str) -> list:
    value = event.get_value(field.lower())
    if isinstance(value, list):
        return list(value)
    return [value]


def _present_values(values: list) -> list:
    return [value for value in values if value is not None and str(value) != ""]


def _validate_field(field: str, valid_fields: set[str]) -> str:
    key = field.lower()
    if key not in valid_fields:
        available = ", ".join(sorted(valid_fields))
        raise QueryError(f"Unknown field '{field}'. Available fields: {available}")
    return key


def _eval_comparison(values: list, *, field: str, operator: str, expected: str | None = None,
                     candidates: list[str] | None = None, low: str | None = None,
                     high: str | None = None, regex: re.Pattern | None = None,
                     date_order: str | None = None, reference_year: int | None = None) -> bool:
    present = _present_values(values)
    if operator == "exists":
        return bool(present)
    if operator == "empty":
        return not present
    if operator == "!=":
        if not present:
            return True
        return not any(_typed_compare(str(v), expected or "", field, date_order=date_order, reference_year=reference_year) == 0 for v in present)
    if not present:
        return False
    if operator in {"=", "=="}:
        return any(_typed_compare(str(v), expected or "", field, date_order=date_order, reference_year=reference_year) == 0 for v in present)
    if operator == "contains":
        needle = (expected or "").casefold()
        return any(needle in str(v).casefold() for v in present)
    if operator == "matches":
        return regex is not None and any(regex.search(str(v)) for v in present)
    if operator == "in":
        options = candidates or []
        return any(_typed_compare(str(v), option, field, date_order=date_order, reference_year=reference_year) == 0 for v in present for option in options)
    if operator == "between":
        return any(
            _typed_compare(str(v), low or "", field, date_order=date_order, reference_year=reference_year) >= 0
            and _typed_compare(str(v), high or "", field, date_order=date_order, reference_year=reference_year) <= 0
            for v in present
        )
    if operator in {">", "<", ">=", "<="}:
        def _satisfies(value) -> bool:
            cmp_result = _typed_compare(str(value), expected or "", field, date_order=date_order, reference_year=reference_year)
            if operator == ">":
                return cmp_result > 0
            if operator == "<":
                return cmp_result < 0
            if operator == ">=":
                return cmp_result >= 0
            return cmp_result <= 0
        return any(_satisfies(v) for v in present)
    raise QueryError(f"Unknown filter operator: {operator}")


_FILTER_OPERATORS = {"=", "==", "!=", ">", "<", ">=", "<=", "contains", "matches", "in", "exists", "empty", "between"}


def _parse_filter_operands(tokens: list[str], stage_name: str) -> dict:
    usage = f'Usage: {stage_name} FIELD OP "value"'
    if len(tokens) < 3:
        raise QueryError(usage)
    field, operator = tokens[1], tokens[2].lower()
    if operator not in _FILTER_OPERATORS:
        raise QueryError(
            f"Filter operator must be one of: {', '.join(sorted(_FILTER_OPERATORS))}"
        )
    result: dict = {
        "field": field, "operator": operator, "expected": None,
        "candidates": None, "low": None, "high": None, "regex": None,
    }
    if operator in {"exists", "empty"}:
        if len(tokens) != 3:
            raise QueryError(f"Usage: {stage_name} FIELD {operator}")
        return result
    if len(tokens) < 4:
        raise QueryError(usage)
    if operator == "between":
        if len(tokens) != 5:
            raise QueryError(f'Usage: {stage_name} FIELD between LOW HIGH')
        result["low"], result["high"] = tokens[3], tokens[4]
        return result
    if operator == "in":
        raw = " ".join(tokens[3:]).strip()
        if raw.startswith("(") and raw.endswith(")"):
            raw = raw[1:-1]
        candidates = [part.strip().strip("'\"") for part in raw.split(",")]
        candidates = [part for part in candidates if part != ""]
        if not candidates:
            raise QueryError(f"Usage: {stage_name} FIELD in (value, value, ...)")
        result["candidates"] = candidates
        return result
    result["expected"] = " ".join(tokens[3:])
    if operator == "matches":
        try:
            result["regex"] = re.compile(result["expected"], re.IGNORECASE)
        except re.error as exc:
            raise QueryError(f"Invalid regular expression: {exc}") from exc
    return result


def _typed_sort_key(value, field: str, date_order: str | None = None, reference_year: int | None = None) -> tuple[int, float | str]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return (0, float(value))
    text = str(value).strip()
    field_key = field.lower()
    if field_key == "timestamp":
        parsed = _parse_timestamp(text, date_order=date_order, reference_year=reference_year)
        if parsed is not None:
            return (0, parsed)
        return (1, text.casefold())
    if field_key == "level":
        rank = _severity_rank(text)
        if rank is not None:
            return (0, float(rank))
    if _NUMERIC_RE.match(text):
        try:
            return (0, float(text))
        except ValueError:
            pass
    if _HEX_RE.match(text):
        return (0, float(int(text, 16)))
    return (1, text.casefold())


def _parse_sort_specs(stage: str) -> list[tuple[str, bool]]:
    parts = stage.strip().split(None, 1)
    if len(parts) != 2 or not parts[1].strip():
        raise QueryError("Usage: sort FIELD [asc|desc] [, FIELD [asc|desc]]*")
    specs: list[tuple[str, bool]] = []
    for chunk in parts[1].split(","):
        chunk = chunk.strip()
        if not chunk:
            raise QueryError("Usage: sort FIELD [asc|desc] [, FIELD [asc|desc]]*")
        try:
            tokens = shlex.split(chunk)
        except ValueError as exc:
            raise QueryError(f"Invalid quoting: {exc}") from exc
        if len(tokens) not in {1, 2}:
            raise QueryError("Usage: sort FIELD [asc|desc] [, FIELD [asc|desc]]*")
        descending = False
        if len(tokens) == 2:
            direction = tokens[1].lower()
            if direction not in {"asc", "desc"}:
                raise QueryError("Sort direction must be asc or desc")
            descending = direction == "desc"
        specs.append((tokens[0], descending))
    return specs


# Public alias for the TUI sort-state synchronisation.
parse_sort_specs = _parse_sort_specs


def _sort_events(events: list[LogEvent], specs: list[tuple[str, bool]], date_order: str | None = None, reference_year: int | None = None) -> list[LogEvent]:
    current = list(events)
    for field, descending in reversed(specs):
        field_key = field.lower()
        decorated: list[tuple[tuple[int, float | str], LogEvent]] = []
        missing: list[LogEvent] = []
        for event in current:
            present = _present_values(_field_values(event, field_key))
            if not present:
                missing.append(event)
            else:
                decorated.append((_typed_sort_key(present[0], field_key, date_order=date_order, reference_year=reference_year), event))
        decorated.sort(key=lambda item: item[0], reverse=descending)
        current = [event for _, event in decorated] + missing
    return current


def _sort_rows(rows: list[list[str]], specs: list[tuple[str, bool]], group_field: str, date_order: str | None = None, reference_year: int | None = None) -> list[list[str]]:
    current = list(rows)
    for field, descending in reversed(specs):
        field_key = field.lower()
        index = 1 if field_key == "count" else 0
        decorated: list[tuple[tuple[int, float | str], list[str]]] = []
        missing: list[list[str]] = []
        for row in current:
            value = row[index] if index < len(row) else ""
            if value == "" or value == "(empty)":
                missing.append(row)
            else:
                decorated.append((_typed_sort_key(value, field_key, date_order=date_order, reference_year=reference_year), row))
        decorated.sort(key=lambda item: item[0], reverse=descending)
        current = [row for _, row in decorated] + missing
    return current


def _parse_non_negative_int(token: str, stage_name: str) -> int:
    try:
        amount = int(token)
        if amount < 0:
            raise ValueError
    except ValueError as exc:
        raise QueryError(f"{stage_name} must be a non-negative integer") from exc
    return amount


def _sort_description(specs: list[tuple[str, bool]]) -> str:
    rendered = ", ".join(f"{field} {'desc' if descending else 'asc'}" for field, descending in specs)
    return f"Sorted by {rendered}"


def execute_query(events: Iterable[LogEvent], query: str, date_order: str | None = None, reference_year: int | None = None) -> QueryResult:
    initial = list(events)
    query = query.strip()
    if not query:
        return QueryResult(initial)

    stages = _split_pipeline(query)
    if not stages or stages[0].lower() not in {"logs", "all"}:
        raise QueryError('Query must begin with "logs". Example: logs | contains "failed"')

    valid_fields = set(_KNOWN_FIELDS)
    for event in initial:
        valid_fields.update(key.lower() for key in event.fields.keys())

    current = list(initial)
    context = 2
    description = "All events"
    columns: list[str] | None = None
    rows: list[list[str]] | None = None
    group_field: str | None = None

    for stage in stages[1:]:
        try:
            tokens = shlex.split(stage)
        except ValueError as exc:
            raise QueryError(f"Invalid quoting: {exc}") from exc
        if not tokens:
            continue

        command = tokens[0].lower()

        if rows is not None and command not in {"sort", "limit", "offset", "skip", "tail", "reverse"}:
            raise QueryError(
                f"Stage '{command}' cannot follow group_by; "
                "only sort, limit, offset, tail, and reverse are allowed"
            )

        if command == "contains":
            if len(tokens) < 2:
                raise QueryError('Usage: contains "text" [ignore_case]')
            needle = tokens[1]
            ignore_case = any(t.lower() == "ignore_case" for t in tokens[2:])
            if ignore_case:
                folded = needle.casefold()
                current = [e for e in current if folded in e.raw.casefold()]
            else:
                current = [e for e in current if needle in e.raw]
            description = f'Contains "{tokens[1]}"'

        elif command == "not_contains":
            if len(tokens) < 2:
                raise QueryError('Usage: not_contains "text" [ignore_case]')
            needle = tokens[1]
            ignore_case = any(t.lower() == "ignore_case" for t in tokens[2:])
            if ignore_case:
                folded = needle.casefold()
                current = [e for e in current if folded not in e.raw.casefold()]
            else:
                current = [e for e in current if needle not in e.raw]
            description = f'Not contains "{tokens[1]}"'

        elif command == "word":
            if len(tokens) < 2:
                raise QueryError('Usage: word "text" [ignore_case]')
            ignore_case = any(t.lower() == "ignore_case" for t in tokens[2:])
            flags = re.IGNORECASE if ignore_case else 0
            word_pattern = re.compile(rf"\b{re.escape(tokens[1])}\b", flags)
            current = [e for e in current if word_pattern.search(e.raw)]
            description = f'Word "{tokens[1]}"'

        elif command == "regex":
            if len(tokens) not in {2, 3}:
                raise QueryError('Usage: regex "pattern" [case_sensitive|ignore_case]')
            flags = re.IGNORECASE
            if len(tokens) == 3:
                if tokens[2].lower() == "case_sensitive":
                    flags = 0
                elif tokens[2].lower() != "ignore_case":
                    raise QueryError('Usage: regex "pattern" [case_sensitive|ignore_case]')
            try:
                pattern = re.compile(tokens[1], flags)
            except re.error as exc:
                raise QueryError(f"Invalid regular expression: {exc}") from exc
            current = [e for e in current if pattern.search(e.raw)]
            description = f"Regex: {tokens[1]}"

        elif command in {"filter", "exclude"}:
            operands = _parse_filter_operands(tokens, command)
            field_key = _validate_field(operands["field"], valid_fields)
            negate = command == "exclude"

            def _matches(event: LogEvent, _negate: bool = negate) -> bool:
                result = _eval_comparison(
                    _field_values(event, field_key),
                    field=field_key,
                    operator=operands["operator"],
                    expected=operands["expected"],
                    candidates=operands["candidates"],
                    low=operands["low"],
                    high=operands["high"],
                    regex=operands["regex"],
                    date_order=date_order,
                    reference_year=reference_year,
                )
                return (not result) if _negate else result

            current = [e for e in current if _matches(e)]
            rendered_op = operands["operator"]
            rendered_value = operands["expected"]
            if rendered_op == "in":
                rendered_value = "(" + ", ".join(operands["candidates"] or []) + ")"
            elif rendered_op == "between":
                rendered_value = f'{operands["low"]} {operands["high"]}'
            elif rendered_op in {"exists", "empty"}:
                rendered_value = ""
            label = "Exclude" if negate else "Filter"
            description = f"{label} {field_key} {rendered_op} {rendered_value}".strip()

        elif command == "sort":
            specs = _parse_sort_specs(stage)
            if rows is not None:
                for field, _desc in specs:
                    if field.lower() not in {group_field or "", "count"}:
                        raise QueryError(
                            f"Unknown field '{field}' for grouped result. "
                            f"Available fields: {group_field}, count"
                        )
                rows = _sort_rows(rows, specs, group_field or "", date_order=date_order, reference_year=reference_year)
            else:
                for field, _desc in specs:
                    _validate_field(field, valid_fields)
                current = _sort_events(current, specs, date_order=date_order, reference_year=reference_year)
            description = _sort_description(specs)

        elif command == "limit":
            if len(tokens) != 2:
                raise QueryError("Usage: limit NUMBER")
            amount = _parse_non_negative_int(tokens[1], "Limit")
            if rows is not None:
                rows = rows[:amount]
            else:
                current = current[:amount]
            description = f"Limited to {amount}"

        elif command in {"offset", "skip"}:
            if len(tokens) != 2:
                raise QueryError("Usage: offset NUMBER")
            amount = _parse_non_negative_int(tokens[1], "Offset")
            if rows is not None:
                rows = rows[amount:]
            else:
                current = current[amount:]
            description = f"Offset {amount}"

        elif command == "tail":
            if len(tokens) != 2:
                raise QueryError("Usage: tail NUMBER")
            amount = _parse_non_negative_int(tokens[1], "Tail")
            if rows is not None:
                rows = rows[-amount:] if amount > 0 else []
            else:
                current = current[-amount:] if amount > 0 else []
            description = f"Tail {amount}"

        elif command == "reverse":
            if len(tokens) != 1:
                raise QueryError("Usage: reverse")
            if rows is not None:
                rows.reverse()
            else:
                current.reverse()
            description = "Reversed"

        elif command == "unique":
            if len(tokens) != 2:
                raise QueryError("Usage: unique FIELD")
            field_key = _validate_field(tokens[1], valid_fields)
            seen: set[str] = set()
            unique_events: list[LogEvent] = []
            for event in current:
                values = _present_values(_field_values(event, field_key))
                keys = [str(v).casefold() for v in values] or [""]
                if any(key not in seen for key in keys):
                    unique_events.append(event)
                    seen.update(keys)
            current = unique_events
            description = f"Unique by {field_key}"

        elif command == "group_by":
            if len(tokens) != 2:
                raise QueryError("Usage: group_by FIELD")
            field_key = _validate_field(tokens[1], valid_fields)
            counts: dict[str, int] = {}
            for event in current:
                present = _present_values(_field_values(event, field_key))
                labels = list(dict.fromkeys(str(v) for v in present)) or ["(empty)"]
                for label in labels:
                    counts[label] = counts.get(label, 0) + 1
            group_field = field_key
            columns = [field_key, "count"]
            rows = [[label, str(count)] for label, count in counts.items()]
            description = f"Grouped by {field_key} ({len(rows)} groups)"

        elif command == "context":
            if len(tokens) != 2:
                raise QueryError("Usage: context NUMBER")
            try:
                context = max(0, min(20, int(tokens[1])))
            except ValueError as exc:
                raise QueryError("Context must be an integer from 0 to 20") from exc

        else:
            raise QueryError(f"Unknown query stage: {command}")

    return QueryResult(current, context=context, description=description, columns=columns, rows=rows)

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Iterable

from .models import LogEvent


class QueryError(ValueError):
    pass


@dataclass
class QueryResult:
    events: list[LogEvent]
    context: int = 2
    description: str = "All events"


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


def _field_value(event: LogEvent, field: str):
    value = event.get_value(field)
    if isinstance(value, list):
        return " ".join(str(x) for x in value)
    return value


def execute_query(events: Iterable[LogEvent], query: str) -> QueryResult:
    query = query.strip()
    if not query:
        return QueryResult(list(events))

    stages = _split_pipeline(query)
    if not stages or stages[0].lower() not in {"logs", "all"}:
        raise QueryError('Query must begin with "logs". Example: logs | contains "failed"')

    current = list(events)
    context = 2
    description = "All events"

    for stage in stages[1:]:
        try:
            tokens = shlex.split(stage)
        except ValueError as exc:
            raise QueryError(f"Invalid quoting: {exc}") from exc
        if not tokens:
            continue

        command = tokens[0].lower()

        if command == "contains":
            if len(tokens) < 2:
                raise QueryError('Usage: contains "text" [ignore_case]')
            needle = tokens[1]
            ignore_case = any(t.lower() == "ignore_case" for t in tokens[2:])
            if ignore_case:
                needle = needle.casefold()
                current = [e for e in current if needle in e.raw.casefold()]
            else:
                current = [e for e in current if needle in e.raw]
            description = f'Contains "{tokens[1]}"'

        elif command == "regex":
            if len(tokens) != 2:
                raise QueryError('Usage: regex "pattern"')
            try:
                pattern = re.compile(tokens[1], re.IGNORECASE)
            except re.error as exc:
                raise QueryError(f"Invalid regular expression: {exc}") from exc
            current = [e for e in current if pattern.search(e.raw)]
            description = f"Regex: {tokens[1]}"

        elif command == "filter":
            if len(tokens) < 4:
                raise QueryError('Usage: filter FIELD (=|contains) "value"')
            field, operator = tokens[1], tokens[2].lower()
            expected = " ".join(tokens[3:])
            if operator not in {"=", "==", "!=", "contains"}:
                raise QueryError("Filter operator must be =, !=, or contains")
            def matches(event: LogEvent) -> bool:
                actual = _field_value(event, field)
                actual_text = str(actual)
                if operator in {"=", "=="}:
                    return actual_text.casefold() == expected.casefold()
                if operator == "!=":
                    return actual_text.casefold() != expected.casefold()
                return expected.casefold() in actual_text.casefold()
            current = [e for e in current if matches(e)]
            description = f"Filter {field} {operator} {expected}"

        elif command == "sort":
            if len(tokens) not in {2, 3}:
                raise QueryError("Usage: sort FIELD [asc|desc]")
            field = tokens[1]
            reverse = len(tokens) == 3 and tokens[2].lower() == "desc"
            if len(tokens) == 3 and tokens[2].lower() not in {"asc", "desc"}:
                raise QueryError("Sort direction must be asc or desc")
            current.sort(key=lambda e: str(_field_value(e, field)).casefold(), reverse=reverse)
            description = f"Sorted by {field}"

        elif command == "limit":
            if len(tokens) != 2:
                raise QueryError("Usage: limit NUMBER")
            try:
                amount = int(tokens[1])
                if amount < 0:
                    raise ValueError
            except ValueError as exc:
                raise QueryError("Limit must be a non-negative integer") from exc
            current = current[:amount]
            description = f"Limited to {amount}"

        elif command == "context":
            if len(tokens) != 2:
                raise QueryError("Usage: context NUMBER")
            try:
                context = max(0, min(20, int(tokens[1])))
            except ValueError as exc:
                raise QueryError("Context must be an integer from 0 to 20") from exc

        else:
            raise QueryError(f"Unknown query stage: {command}")

    return QueryResult(current, context=context, description=description)

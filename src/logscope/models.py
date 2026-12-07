from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class LogEvent:
    event_id: int
    source: str
    line_number: int
    raw: str
    timestamp: str | None = None
    level: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    field_meta: dict[str, str] = field(default_factory=dict)
    """Per-field extraction provenance (structured/validated/template/regex/heuristic), when recorded."""

    @property
    def message(self) -> str:
        return self.raw

    def get_value(self, name: str) -> Any:
        key = name.lower()
        if key in {"raw", "message"}:
            return self.raw
        if key == "source":
            return self.source
        if key in {"line", "line_number"}:
            return self.line_number
        if key == "timestamp":
            return self.timestamp or ""
        if key == "level":
            return self.level or ""
        return self.fields.get(key, "")

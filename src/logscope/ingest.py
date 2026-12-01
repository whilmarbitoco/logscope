from __future__ import annotations

from pathlib import Path
from collections.abc import Iterator

from .extractors import extract_fields
from .models import LogEvent


def iter_events(path: str | Path) -> Iterator[LogEvent]:
    """Read a text file line-by-line and preserve each original line.

    Decoding is deliberately tolerant: malformed bytes are replaced rather than
    causing ingestion to fail. Raw means the decoded line content, excluding
    its line terminator.
    """
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise FileNotFoundError(f"Not a file: {file_path}")

    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        for line_number, line in enumerate(handle, start=1):
            raw = line.rstrip("\r\n")
            timestamp, level, fields = extract_fields(raw)
            yield LogEvent(
                event_id=line_number,
                source=str(file_path.resolve()),
                line_number=line_number,
                raw=raw,
                timestamp=timestamp,
                level=level,
                fields=fields,
            )


def load_events(path: str | Path) -> list[LogEvent]:
    return list(iter_events(path))

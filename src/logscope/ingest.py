from __future__ import annotations

import json
import multiprocessing
import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from .extractors import (
    SourceProfile,
    build_source_profile,
    extract_fields,
    load_saved_profile_data,
)
from .models import LogEvent

_SYSLOG_TS_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$"
)
_MONTH_NUMBERS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _check_file(path: str | Path) -> Path:
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise FileNotFoundError(f"Not a file: {file_path}")
    return file_path


def iter_events(path: str | Path) -> Iterator[LogEvent]:
    """Read a text file line-by-line and preserve each original line.

    Decoding is deliberately tolerant: malformed bytes are replaced rather than
    causing ingestion to fail. Raw means the decoded line content, excluding
    its line terminator. This streaming form extracts per line without a
    learned source profile; use load_events_with_profile for profile-aware
    extraction over a whole file.
    """
    file_path = _check_file(path)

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


def _load_layered_saved(resolved: Path) -> dict:
    """Merge cwd `logscope.json` defaults under the per-log sidecar profile."""
    layers: list[dict] = []
    cwd_config = Path.cwd() / "logscope.json"
    if cwd_config.is_file():
        try:
            data = json.loads(cwd_config.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                layers.append(data)
        except Exception:
            pass
    layers.append(load_saved_profile_data(resolved))

    merged: dict = {}
    for layer in layers:
        for key in ("date_order", "reference_year"):
            if layer.get(key) is not None:
                merged[key] = layer[key]
        for section in ("suppressions", "extra_patterns"):
            values = layer.get(section)
            if not isinstance(values, dict):
                continue
            target = merged.setdefault(section, {})
            for field_name, items in values.items():
                if not isinstance(items, list):
                    continue
                bucket = target.setdefault(str(field_name), [])
                for item in items:
                    if item not in bucket:
                        bucket.append(item)
    return merged


def _apply_syslog_years(events: list[LogEvent], profile: SourceProfile) -> None:
    """Anchor year-less syslog timestamps to the profile reference year.

    Years increment on Dec->Jan style month rollovers within the file, so a
    log spanning New Year gets monotonically increasing years.
    """
    if profile.reference_year is None:
        return
    year = profile.reference_year
    previous_month: int | None = None
    for event in events:
        match = _SYSLOG_TS_RE.match(event.timestamp or "")
        if not match:
            continue
        month_name = match.group(1)
        if month_name == "Sept":
            month_name = "Sep"
        month = _MONTH_NUMBERS[month_name]
        if previous_month is not None and month < previous_month:
            year += 1
        previous_month = month
        normalized = (
            f"{year:04d}-{month:02d}-{int(match.group(2)):02d} "
            f"{match.group(3)}:{match.group(4)}:{match.group(5)}"
        )
        old_timestamp = event.timestamp
        event.timestamp = normalized
        timestamps = event.fields.get("timestamps")
        if isinstance(timestamps, list):
            event.fields["timestamps"] = [normalized if value == old_timestamp else value for value in timestamps]


def load_events_with_profile(
    path: str | Path, store_meta: bool = True
) -> tuple[list[LogEvent], SourceProfile]:
    """Load a file with a learned/loaded source profile applied.

    Two passes over the raw lines: build the profile (date-order voting,
    template position hints, saved corrections from `<path>.logscope.json`),
    then extract every event with that profile and anchor syslog years.
    """
    file_path = _check_file(path)
    resolved = file_path.resolve()

    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        raw_lines = [line.rstrip("\r\n") for line in handle]

    saved = _load_layered_saved(resolved)
    profile = build_source_profile(raw_lines, source_path=resolved, saved=saved)

    events: list[LogEvent] = []
    for line_number, raw in enumerate(raw_lines, start=1):
        meta: dict[str, str] = {}
        timestamp, level, fields = extract_fields(raw, profile=profile, meta=meta)
        events.append(
            LogEvent(
                event_id=line_number,
                source=str(resolved),
                line_number=line_number,
                raw=raw,
                timestamp=timestamp,
                level=level,
                fields=fields,
                field_meta=meta if store_meta else {},
            )
        )
    _apply_syslog_years(events, profile)
    return events, profile


def load_events_chunked(
    path: str | Path,
    chunk_size: int = 5000,
    progress: Callable[[int, int], None] | None = None,
    store_meta: bool = True,
) -> tuple[list[LogEvent], SourceProfile]:
    """Load events in chunks, reporting ``(done, total)`` progress.

    The source profile only samples the first 5,000 lines, so the file can be
    streamed instead of being held in memory as raw text.
    """
    file_path = _check_file(path)
    resolved = file_path.resolve()
    saved = _load_layered_saved(resolved)

    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        sample = [line.rstrip("\r\n") for _, line in zip(range(5000), handle)]
    profile = build_source_profile(sample, source_path=resolved, saved=saved)

    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        total = sum(1 for _ in handle)

    events: list[LogEvent] = []
    buffer: list[LogEvent] = []
    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        for line_number, raw in enumerate(
            (line.rstrip("\r\n") for line in handle), start=1
        ):
            meta: dict[str, str] = {}
            timestamp, level, fields = extract_fields(raw, profile=profile, meta=meta)
            buffer.append(
                LogEvent(
                    event_id=line_number,
                    source=str(resolved),
                    line_number=line_number,
                    raw=raw,
                    timestamp=timestamp,
                    level=level,
                    fields=fields,
                    field_meta=meta if store_meta else {},
                )
            )
            if len(buffer) >= chunk_size:
                events.extend(buffer)
                buffer.clear()
                if progress is not None:
                    progress(len(events), total)
    events.extend(buffer)
    _apply_syslog_years(events, profile)
    if progress is not None:
        progress(len(events), total)
    return events, profile


def _offsets_for_lines(path, line_numbers):
    """Byte offset of the given 1-based line numbers in one pass."""
    wanted = sorted(line_numbers)
    offsets = {}
    index = 0
    with open(path, "rb") as handle:
        offset = 0
        line_number = 1
        for line in handle:
            if index < len(wanted) and line_number == wanted[index]:
                offsets[line_number] = offset
                index += 1
                if index == len(wanted):
                    break
            offset += len(line)
            line_number += 1
    return offsets


def _extract_chunk(task):
    index, path, start_offset, start_line, end_line, profile, store_meta = task
    events: list[LogEvent] = []
    with open(path, "rb") as handle:
        handle.seek(start_offset)
        line_number = start_line
        for raw in handle:
            if line_number > end_line:
                break
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            meta: dict[str, str] = {}
            timestamp, level, fields = extract_fields(text, profile=profile, meta=meta)
            events.append(
                LogEvent(
                    event_id=line_number,
                    source=path,
                    line_number=line_number,
                    raw=text,
                    timestamp=timestamp,
                    level=level,
                    fields=fields,
                    field_meta=meta if store_meta else {},
                )
            )
            line_number += 1
    return index, events, len(events)


def load_events_parallel(
    path: str | Path,
    workers: int | None = None,
    chunk_size: int = 50000,
    progress: Callable[[int, int], None] | None = None,
    store_meta: bool = True,
) -> tuple[list[LogEvent], SourceProfile]:
    """Load a file across multiple processes, falling back to chunked loading.

    Chunks are extracted in parallel and reassembled in file order. The profile
    is built once from the first 5,000 lines and shared with the workers.
    """
    file_path = _check_file(path)
    resolved = file_path.resolve()
    saved = _load_layered_saved(resolved)

    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        sample = [line.rstrip("\r\n") for _, line in zip(range(5000), handle)]
    profile = build_source_profile(sample, source_path=resolved, saved=saved)

    with file_path.open("r", encoding="utf-8", errors="replace", newline=None) as handle:
        total = sum(1 for _ in handle)

    workers = workers or max(1, min(os.cpu_count() or 1, 4))
    if workers <= 1 or total <= chunk_size * 2:
        return load_events_chunked(
            path, chunk_size=chunk_size, progress=progress, store_meta=store_meta
        )

    spans = max(2, workers * 2)
    bounds = [total * index // spans for index in range(spans + 1)]
    starts = [bounds[index] + 1 for index in range(spans)]
    offsets = _offsets_for_lines(resolved, starts)

    tasks = []
    for index in range(spans):
        start_line = bounds[index] + 1
        end_line = bounds[index + 1]
        if start_line <= end_line:
            tasks.append(
                (
                    index,
                    str(resolved),
                    offsets[start_line],
                    start_line,
                    end_line,
                    profile,
                    store_meta,
                )
            )

    events: list[LogEvent] = []
    pending: dict[int, list[LogEvent]] = {}
    next_index = 0
    done_lines = 0
    context = multiprocessing.get_context("fork")
    with context.Pool(processes=workers) as pool:
        for index, chunk_events, count in pool.imap_unordered(_extract_chunk, tasks):
            pending[index] = chunk_events
            done_lines += count
            while next_index in pending:
                events.extend(pending.pop(next_index))
                next_index += 1
            if progress is not None:
                progress(min(done_lines, total), total)

    for chunk_events in pending.values():
        events.extend(chunk_events)

    _apply_syslog_years(events, profile)
    if progress is not None:
        progress(total, total)
    return events, profile


def load_events(path: str | Path) -> list[LogEvent]:
    return load_events_with_profile(path)[0]

# LogScope

**LogScope** is a local-first, format-agnostic log investigation TUI. It is designed to make unfamiliar and noisy text logs searchable without requiring a predefined parser.

## Features in v0.1.0

- Load a text log file from the command line or use `:open PATH` in the query bar.
- Search raw log content with `contains` or `regex`.
- Best-effort extraction of timestamps, severity labels, IP addresses, domains, URLs, hashes, and email addresses.
- Filter extracted fields, sort results, limit result counts, and show surrounding context.
- Inspect an event while preserving its original source line number and raw text.
- Local-only processing; no network calls or AI dependencies.

## Requirements

- Python 3.12+
- A terminal with Unicode and 256-color support recommended.

## Install

```bash
git clone https://github.com/whilmarbitoco/logscope.git
cd logscope
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -e .
```

## Run

```bash
logscope /path/to/application.log
```

Or:

```bash
python -m logscope /path/to/application.log
```

You can also launch without a file and load one from the query bar:

```text
:open /path/to/application.log
```

## Query language

Queries use a simple pipeline syntax. The first stage is `logs`; subsequent stages transform the current result set.

```text
logs | contains "failed"
logs | contains "authentication" ignore_case
logs | regex "192\\.168\\.\\d+\\.\\d+"
logs | filter level = "warning"
logs | filter source contains "auth"
logs | sort line_number desc
logs | limit 100
logs | contains "failed" | context 3
```

Supported stages:

| Stage | Purpose |
|---|---|
| `contains "text"` | Literal substring search |
| `contains "text" ignore_case` | Case-insensitive substring search |
| `regex "pattern"` | Python regular-expression search |
| `filter FIELD = "value"` | Exact field filter |
| `filter FIELD contains "value"` | Field substring filter |
| `sort FIELD [asc\|desc]` | Sort by an available field |
| `limit NUMBER` | Limit returned events |
| `context NUMBER` | Set context lines shown for the selected event |

Available common fields include `source`, `line_number`, `timestamp`, `level`, `message`, and extracted values such as `ip_addresses`, `domains`, `urls`, `hashes`, and `emails`.

For extracted multi-value fields, use `filter ip_addresses contains "192.0.2.10"`.

## Keyboard shortcuts

- `Ctrl+C` / `Ctrl+Q`: quit
- `Ctrl+L`: clear the query input
- `Enter`: execute the query
- `Up` / `Down`: navigate result rows
- `Tab`: move focus between controls

## Current limitations

This is an initial MVP, not a full SIEM or forensic suite.

- Input is currently line-oriented. Multiline stack traces are not yet grouped into single events.
- Large files are read into memory in v0.1.0. Streaming ingestion and indexed search are planned next.
- Timestamp and severity detection are heuristic and may not identify every format.
- JSON and CSV are currently searchable as raw text; specialized structured-field parsing is planned.
- Bookmarks, persistent investigations, multi-file correlation, and export are not implemented yet.
- Regex uses Python's standard `re` engine. Avoid untrusted pathological patterns on very large inputs.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

## Design principles

1. Raw log content is always preserved.
2. Parsing is best-effort and never a prerequisite for searching.
3. Unknown text formats remain searchable.
4. Log content is untrusted input and is rendered as text, never executed.
5. Core functionality works offline.

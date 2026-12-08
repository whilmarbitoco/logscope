# LogScope

**LogScope** is a local-first, format-agnostic log investigation TUI. It is designed to make unfamiliar and noisy text logs searchable without requiring a predefined parser.

## Features in v0.1.0

- Load a text log file from the command line or use `:open PATH` in the query bar.
- Search raw log content with `contains` or `regex`.
- Structured-first extraction (JSON and logfmt labelled fields, access-log request lines) with validated fallback detection for timestamps (ISO, syslog, Apache/Nginx, RFC 2822, epoch), severity labels, validated IPv4/IPv6 addresses, CIDR ranges and IP ports, domains, URLs and their query parameters, request paths, user agents, hashes, email addresses, HTTP status codes and methods, error codes, UUIDs, CVEs, MAC addresses, and possible-RCE indicators (pipe-to-shell, reverse shells, encoded PowerShell, command substitution). A learned per-source profile (date-order voting, syslog year anchoring, template position hints, persisted corrections) is applied when a file is opened, and extraction provenance is shown in the inspector.
- Filter extracted fields, sort results, limit result counts, and show surrounding context.
- Inspect an event while preserving its original source line number and raw text.
- Local-only processing; no network calls or AI dependencies.

## Requirements

- Python 3.12+
- A terminal with Unicode and 256-color support recommended.

## Install

Automated setup (recommended) — creates/reuses a Python 3.12+ virtualenv in
`.venv`, installs LogScope editable, and puts a `logscope` launcher in
`~/.local/bin`:

```bash
bash scripts/install.sh            # runtime install
bash scripts/install.sh --dev      # also install test dependencies (pytest)
bash scripts/install.sh --help     # options: --dir, --bin-dir, --python, --no-launcher
```

Add `--config-gen` to also write a starter `logscope.json` in the directory
you ran the installer from (`--force` overwrites an existing one). The same
file can be generated any time with `logscope --config-gen`; LogScope loads
it as the base profile for logs opened from that directory (per-log
`<log>.logscope.json` sidecars still take precedence).

The script can also run standalone (outside a checkout): it clones the
repository to `~/logscope` (override with `--dir` or `$LOGSCOPE_HOME`) and
sets everything up there.

To update an existing installation (fast-forward pull + dependency and
launcher refresh):

```bash
bash scripts/update.sh             # fetch, fast-forward, refresh install
bash scripts/update.sh --check     # only report whether an update is available
bash scripts/update.sh --test      # additionally run the test suite afterwards
```

`update.sh` refuses to run with a dirty working tree unless `--force` is
passed. Manual installation remains available:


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

Full reference: [docs/query.md](docs/query.md).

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
logs | filter level >= "ERROR" | sort timestamp desc | limit 100
logs | filter http_status_codes >= 500 | group_by ip_addresses | sort count desc
logs | filter rce_indicators contains "pipe_to_shell" | unique ip_addresses
logs | exclude level = "DEBUG" | sort line_number desc | offset 100 | limit 100
```

Supported stages:

| Stage | Purpose |
|---|---|
| `contains "text"` | Literal substring search |
| `contains "text" ignore_case` | Case-insensitive substring search |
| `not_contains "text" [ignore_case]` | Negated substring search |
| `word "text" [ignore_case]` | Whole-word search |
| `regex "pattern"` | Python regular-expression search (ignore-case by default) |
| `regex "pattern" case_sensitive` | Case-sensitive regex search |
| `filter FIELD = "value"` | Exact field filter (typed comparison) |
| `filter FIELD != "value"` | Negated exact field filter |
| `filter FIELD > "value"` / `<` / `>=` / `<=` | Typed ordering comparison (numeric, severity rank for `level`, chronological for `timestamp`) |
| `filter FIELD contains "value"` | Field substring filter (any element for list fields) |
| `filter FIELD matches "pattern"` | Regex on the field value |
| `filter FIELD in (a, b)` | Value is one of a list |
| `filter FIELD exists` / `empty` | Field presence / absence |
| `filter FIELD between LOW HIGH` | Inclusive range (typed) |
| `exclude FIELD OP value` | Negated filter stage |
| `sort FIELD [asc\|desc] [, FIELD [asc\|desc]]*` | Typed multi-key sort; missing values last in both directions |
| `limit NUMBER` | Limit returned events |
| `offset NUMBER` | Skip the first NUMBER results (pair with `limit` for paging) |
| `tail NUMBER` | Keep only the last NUMBER results |
| `reverse` | Reverse the current order |
| `unique FIELD` | Keep the first event per field value (any unseen element for list fields) |
| `group_by FIELD` | Aggregate counts per value into result rows (only `sort`/`limit`/`offset`/`tail`/`reverse` may follow) |
| `context NUMBER` | Set context lines shown for the selected event |

Unknown fields in `filter`/`sort`/`unique`/`group_by` raise a query error listing available fields.

Available common fields include `source`, `line_number`, `timestamp`, `level`, `message`, and extracted values such as `ip_addresses`, `ipv6_addresses`, `ip_ports`, `domains`, `urls`, `url_params`, `url_param_keys`, `hashes`, `emails`, `timestamps`, `http_status_codes`, `error_codes`, `rce_indicators`, `uuids`, `cve_ids`, `mac_addresses`, `http_methods`, `cidrs`, `request_paths`, and `user_agents`.

For extracted multi-value fields, use `filter ip_addresses contains "192.0.2.10"`.

Query-bar profile commands: `:profile` shows the loaded source profile, `:date_order MDY|DMY` sets slash-date interpretation, and `:suppress FIELD VALUE` hides a value. Corrections are saved to `<log-file>.logscope.json` next to the log and applied automatically the next time that log is opened.

## Keyboard shortcuts

- `Ctrl+Q`: quit
- `Ctrl+C` / `Ctrl+Shift+C` / `Ctrl+Y`: copy the query-box selection, or the selected log line / grouped row, to the clipboard (OSC 52 where the terminal supports it)
- `Ctrl+V` / `Ctrl+Shift+V`: paste copied text into the query box
- Terminal paste while results are focused: moves focus to the query box and inserts the pasted text
- `Ctrl+L`: clear the query input
- `Enter`: execute the query
- `Up` / `Down`: navigate result rows (in the query box: recall query history)
- `Tab`: move focus between controls
- `F1`: toggle the query help overlay (`:help` in the query box also opens it)
- Click a results column header: sort by that column (click again to toggle direction)
- Hold `Shift` while dragging to select terminal text in most terminals (the TUI captures the mouse for clicks), then use your terminal's copy shortcut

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

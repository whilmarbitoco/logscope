# LogScope Query Language Reference

LogScope queries are pipelines. The first stage selects the event set, and
each following stage narrows, orders, paginates, de-duplicates, or aggregates
the result of the previous stage. Stages run left to right, and successive
filtering stages combine as logical AND.

```text
logs | filter level >= "ERROR" | sort timestamp desc | limit 100
```

Full reference for the pipeline syntax implemented in
`src/logscope/query.py`, the query-bar profile commands implemented in
`src/logscope/app.py`, and the extracted fields produced by
`src/logscope/extractors.py`.

## 1. Pipeline syntax

```text
logs | stage | stage | ...
all  | stage | stage | ...
```

Rules:

- The first stage must be `logs` or `all` (case-insensitive). Anything else
  is a query error: `Query must begin with "logs"`.
- Stages are separated by `|` characters that are **outside quotes**. A pipe
  inside a quoted string is literal text.
- Each stage is tokenized shell-style (`shlex`): wrap phrases in single or
  double quotes to keep spaces together, for example
  `contains "connection refused"`. Unbalanced quotes are a query error.
- Stage names, field names, and direction keywords are case-insensitive.
- Operators in `filter`/`exclude` need surrounding whitespace:
  `filter level = "ERROR"` works; `filter level="ERROR"` is tokenized as one
  field token and fails validation.
- A query error (unknown stage/field, invalid regex, bad number) is reported
  in the status bar and leaves the previous result set untouched.
- An empty query, or a bare `logs`, returns all loaded events.

## 2. Search stages (raw line text)

These stages search the raw log line (`raw` / `message`).

| Stage | Meaning |
|---|---|
| `contains "text"` | Literal substring match. Case-sensitive by default. |
| `contains "text" ignore_case` | Case-insensitive substring match. |
| `not_contains "text" [ignore_case]` | Negated substring match. |
| `word "text" [ignore_case]` | Whole-word match (`\btext\b`); avoids substring over-matching such as `failed` inside `failedness`. |
| `regex "pattern"` | Python `re` search, **ignore-case by default** (retained for compatibility). |
| `regex "pattern" case_sensitive` | Case-sensitive regex search. |
| `regex "pattern" ignore_case` | Explicit ignore-case regex search. |

```text
logs | contains "failed"
logs | contains "authentication" ignore_case
logs | not_contains "heartbeat"
logs | word "timeout" ignore_case
logs | regex "192\\.168\\.\\d+\\.\\d+"
logs | regex "Failed" case_sensitive
```

Notes:

- In the query bar, write regex escapes for the shell-style tokenizer, for
  example `regex "192\\.168\\."` reaches the regex engine as `192\.168\.`.
- Invalid patterns raise `Invalid regular expression: ...`.
- Python regexes can be pathological on very large inputs. Avoid untrusted
  patterns with nested quantifiers over huge log files.

## 3. Filter stages

```text
filter FIELD OP value
exclude FIELD OP value
```

`filter` keeps events satisfying the comparison; `exclude` keeps events for
which the same comparison is false. Stacking stages combines them as AND
criteria, for example `filter level = "ERROR" | exclude source = "health.log"`.

### 3.1 Operators

| Operator | Meaning |
|---|---|
| `=`, `==` | Typed equality (see §3.2) |
| `!=` | Not typed-equal to any value (see missing-value rules in §3.3) |
| `>`, `<`, `>=`, `<=` | Typed ordering comparison |
| `contains "value"` | Substring match on the field value, case-insensitive |
| `matches "regex"` | Regex search on the field value, ignore-case |
| `in (a, b, c)` / `in a,b,c` | Typed equality against any listed value |
| `exists` | Field is present and non-empty (no value argument) |
| `empty` | Field is missing or empty (no value argument) |
| `between LOW HIGH` | Inclusive typed range: `LOW <= value <= HIGH` |

```text
logs | filter level = "ERROR"
logs | filter level >= "ERROR"
logs | filter http_status_codes >= 500
logs | filter line_number between 100 500
logs | filter level in (ERROR, WARNING)
logs | filter ip_addresses exists
logs | filter ip_addresses empty
logs | filter message matches "log.n"
logs | filter source contains "auth"
logs | exclude level = "DEBUG"
```

Unquoted multi-word values are joined with spaces for most operators, so
`filter message = INFO ok from host` compares against the full joined text.
Prefer quoting values that contain spaces.

### 3.2 Typed comparison semantics

Comparisons are **typed by field**, not plain string comparisons:

- `line_number` / `line`: numeric.
- `level`: severity rank —
  `TRACE < DEBUG < INFO < NOTICE < WARNING < ERROR < CRITICAL < ALERT < EMERGENCY`.
  Aliases `WARN`, `ERR`, `FATAL` (= CRITICAL), and `SEVERE` (= ERROR) rank as
  their canonical levels. Ordering comparisons such as
  `filter level >= "ERROR"` therefore mean “ERROR and above”.
- `timestamp`: chronological comparison after parsing both sides (see §7
  for supported formats). Equivalent instants in different formats compare
  equal.
- `http_status_codes`, `error_codes`: numeric when both sides are decimal
  numbers (hex error codes such as `0xC0000005` compare numerically too).
- Everything else: case-insensitive string comparison.

**List-valued extracted fields** (`ip_addresses`, `url_params`,
`rce_indicators`, `http_status_codes`, …):

- `=`, `in`, `matches`, ordering operators, and `between` are true when
  **any** element satisfies the comparison.
- `contains` is true when any element contains the substring (matches do not
  span element boundaries).
- `!=` is true when **no** element equals the value.
- `sort` on a list field orders by its first present element.

`filter message contains "failed"` searches the raw line through the
`message` field, which is how field-scoped text search is expressed.

### 3.3 Missing values

A field is *missing* when it is absent, `""`, or `[]`.

- `exists` is false; `empty` is true.
- Equality, ordering, `contains`, `matches`, `in`, and `between` are false.
- `!=` is **true** for missing values. This keeps exclusion-style queries
  predictable: `filter ip_addresses != "10.0.0.1"` also keeps events that
  have no IP field at all. Use an additional `exists` stage when missing
  values should be excluded too.

## 4. Ordering and pagination

### 4.1 `sort`

```text
sort FIELD [asc|desc] [, FIELD [asc|desc]]*
```

- Default direction is `asc`.
- Multiple keys are comma-separated; earlier keys dominate.
  `sort level desc, timestamp asc, line_number` sorts by severity rank
  descending, then chronologically, then by line number.
- Keys use the typed semantics of §3.2: numeric line numbers (`2` before
  `10`), severity-ranked levels, chronological timestamps, numeric status
  codes, first present element for list fields, case-folded text otherwise.
- Missing values always sort **last**, in both directions.
- Sorting is stable: repeated `sort` stages behave as additional
  lower-priority keys, and equal keys keep their previous order.
- Clicking a results column header in the TUI sorts by that column
  (`#` → `line_number`, `TIME` → `timestamp`, `LEVEL` → `level`,
  `SOURCE` → `source`, `MESSAGE` → `message`), toggles direction on repeat
  clicks, shows a `▲`/`▼` indicator, and rewrites the query’s sort stage so
  the visible query stays reproducible.

### 4.2 Pagination and order transforms

Stages apply sequentially, so order matters — the paging idiom is
`sort … | offset N | limit M`:

| Stage | Meaning |
|---|---|
| `limit NUMBER` | Keep the first NUMBER results. |
| `offset NUMBER` (alias `skip NUMBER`) | Drop the first NUMBER results. |
| `tail NUMBER` | Keep only the last NUMBER results, in current order. |
| `reverse` | Reverse the current order. |

All counts must be non-negative integers. `limit 0` and `tail 0` return no
results; an `offset` beyond the result size returns no results. Pages
produced by successive `offset`/`limit` pairs partition the full sorted
result set without overlaps or gaps.

```text
logs | sort timestamp desc | limit 100            # newest 100
logs | sort timestamp desc | offset 100 | limit 100   # next page
logs | tail 10                                    # last 10 lines as loaded
logs | reverse                                    # newest-first by file order
```

### 4.3 `unique`

```text
unique FIELD
```

Keeps the first event per distinct field value. For list fields, an
event is kept when at least one of its elements has not been seen yet, and
all of its elements are then marked seen — `unique ip_addresses` therefore
keeps the first event mentioning each IP. Events missing the field form a
single group (only the first such event is kept).

## 5. Aggregation: `group_by`

```text
group_by FIELD
```

Counts occurrences per distinct field value and switches the result from
event rows to aggregate rows with columns `[FIELD, count]`:

- Scalar fields count once per event.
- List fields count an event once per **distinct element** it contains, so
  `group_by ip_addresses` answers “how many events mention each IP”.
- Events missing the field are counted under `(empty)`.

`group_by` must be the last data stage. Afterwards only `sort`, `limit`,
`offset`/`skip`, `tail`, and `reverse` may follow (anything else is a query
error). Row sorting accepts the grouped field name or `count`, with typed
keys (numeric counts, severity-ranked levels, chronological timestamps).
In the TUI, grouped rows render in dynamic columns, the inspector shows the
selected row instead of event context, and the status bar reports the group
count.

```text
logs | group_by level
logs | filter http_status_codes >= 500 | group_by ip_addresses | sort count desc
logs | group_by level | sort count desc, level asc | limit 5
```

## 6. `context`

```text
context NUMBER
```

Sets how many surrounding lines (0–20, clamped) the inspector shows around
the selected event. Default is 2. Context always comes from the original
file order, even when results are filtered or sorted, and the stage must
appear before any `group_by`.

## 7. Fields

### 7.1 Built-in fields

| Field | Meaning |
|---|---|
| `source` | Resolved source file path |
| `line_number`, `line` | Original 1-based line number |
| `timestamp` | Primary extracted timestamp string |
| `timestamps` | All extracted timestamp strings, in order of appearance |
| `level` | Normalized severity label |
| `raw`, `message` | The original log line |

### 7.2 Extracted fields

| Field | Meaning |
|---|---|
| `ip_addresses`, `ipv4_addresses`, `ipv6_addresses` | Validated IP addresses (combined / v4 / v6) |
| `ip_ports` | `host:port` pairs, e.g. `10.0.0.1:8080`, `[2001:db8::1]:443` |
| `cidrs` | Validated CIDR ranges, e.g. `10.0.0.0/24` |
| `urls`, `url_params`, `url_param_keys` | Validated URLs and their parsed query parameters (`key=value`, keys) |
| `request_paths` | Request targets from access-log lines and `METHOD path` forms, including query strings |
| `user_agents` | User-Agent strings from access logs / labelled fields |
| `http_methods` | HTTP methods (`GET`, `POST`, …) in request position |
| `http_status_codes` | Context-anchored HTTP status codes (100–599) |
| `domains` | Domain-like tokens (filenames such as `app.py` are excluded outside URLs/emails) |
| `emails`, `hashes`, `uuids`, `cve_ids`, `mac_addresses` | Respective validated indicators |
| `error_codes` | Labelled/anchored error codes (`errno`, `0x…`, `ERR_*`, named errnos) |
| `rce_indicators` | Possible command-execution labels: `reverse_shell`, `pipe_to_shell`, `powershell_exec`, `interpreter_exec`, `eval_exec`, `decode_exec`, `command_substitution`, `shell_chain` |

Fields are case-insensitive in queries. Filtering, sorting, `unique`, and
`group_by` validate the field name against built-ins, extracted fields, and
any custom fields present in the dataset (including profile extra
patterns); unknown fields raise a query error listing available fields
instead of silently matching empty values.

Provenance: the TUI inspector annotates each extracted field with its
method — `structured` (JSON/logfmt labelled or CEF/RFC 5424), `validated`
(parsed by a real validator), `template` (learned positional template),
`regex`, `heuristic` (RCE indicators), or `profile` (user extra pattern).

### 7.3 Timestamp formats and date interpretation

Timestamps are extracted from ISO 8601 (including fractional seconds and
offsets), Apache/Nginx (`01/Dec/2026:08:30:00 +0800`), RFC 2822
(`Mon, 01 Dec 2026 08:30:00 GMT`), syslog (`Dec  1 08:30:00`, RFC 5424
full timestamps are used as-is), generic slash/dash/dot datetimes,
date-only forms, time-only forms, and epoch values (seconds through
nanoseconds, range-validated). Candidates are **validated by parsing** —
impossible dates such as `2026-02-30` or times such as `99:99:99` are
rejected.

Ambiguity handling:

- **Slash/dot date order:** inferred per file by voting (any component
  > 12 disambiguates); override with `:date_order MDY|DMY` (§9), which is
  persisted in the source profile. Without a profile, month-first is the
  default interpretation in comparisons.
- **Year-less syslog timestamps:** anchored to the profile reference year
  (default: the log file’s modification year) and normalized to full
  dates at load, incrementing the year at Dec→Jan rollovers inside the
  file. Override with `reference_year` in the profile file (§9).

## 8. Worked examples

Errors in the last day, worst first:

```text
logs | filter level >= "ERROR" | filter timestamp >= "2026-12-01T00:00:00Z" | sort level desc, timestamp desc | limit 100
```

Which IPs produce 5xx responses, most frequent first:

```text
logs | filter http_status_codes >= 500 | group_by ip_addresses | sort count desc
```

Events that look like remote-code-execution attempts, one per source IP:

```text
logs | filter rce_indicators contains "pipe_to_shell" | unique ip_addresses
```

Failed logins from a subnet, word-matched, newest first page:

```text
logs | word "failed" | filter ip_addresses contains "192.0.2." | sort timestamp desc | limit 25
```

Page through an incident investigation without overlap:

```text
logs | filter level >= "WARNING" | sort timestamp asc | offset 100 | limit 100
```

Everything except debug chatter, reversed file order:

```text
logs | exclude level = "DEBUG" | reverse | limit 50
```

Severity distribution at a glance:

```text
logs | group_by level | sort level asc
```

## 9. Query-bar commands and source profiles

These are entered in the query box instead of a pipeline. They are not
pipeline stages.

| Command | Effect |
|---|---|
| `:open PATH` | Load a log file. |
| `:help` | Open the help overlay (also `F1`; `Esc`/`q` closes). |
| `:profile` | Show the active source profile summary in the status bar. |
| `:date_order MDY\|DMY` | Set slash-date interpretation for this source; saved to its profile and the last query re-runs. |
| `:suppress FIELD VALUE` | Hide `VALUE` from `FIELD` on every event (saved); events are re-extracted and the last query re-runs. |

Profiles are built per file on load (date-order voting, syslog reference
year, template position hints) and merged with the optional persisted
profile at `<log-file>.logscope.json` beside the log:

```json
{
  "date_order": "DMY",
  "reference_year": 2026,
  "suppressions": {"domains": ["app.py"]},
  "extra_patterns": {"phones": ["\\+?\\d[\\d\\-]{7,}\\d"]}
}
```

A `logscope.json` in the *current directory* is loaded as the base layer
under the per-log sidecar: scalar settings (`date_order`,
`reference_year`) from the sidecar win when set, while `suppressions` and
`extra_patterns` are merged per field. Generate it with
`logscope --config-gen` (add `--force` to overwrite) or
`bash scripts/install.sh --config-gen` during installation. An invalid
cwd config file is ignored.

- `suppressions`: exact values (case-insensitive) removed from the named
  field after extraction. Applied last, so they win over other extractors.
- `extra_patterns`: field name → regex list. Each match (capture group 1
  when the pattern has groups, otherwise the whole match) is appended to
  that field. Treat profile files as trusted local configuration: patterns
  are compiled as-is.
- Template position hints and inferred settings are recomputed on every
  load and are not stored in the file.

## 10. TUI interaction

- `Enter` executes the query in the query box; `Ctrl+L` clears it.
- `Up`/`Down` while the query box is focused recalls query history;
  pressing `Down` past the newest entry restores the draft you were typing.
- Clicking a results column header sorts by that column (see §4.1).
- Copy/paste: `Ctrl+C` / `Ctrl+Shift+C` / `Ctrl+Y` copies the query
  selection or the selected log line/grouped row; `Ctrl+V` /
  `Ctrl+Shift+V` pastes copied text into the query box; a terminal paste
  while results are focused moves focus to the query box and inserts the
  pasted text. `Ctrl+Q` quits.
- Hold `Shift` while dragging to select terminal text in most terminals
  (the TUI captures the mouse for clicks), then use the terminal’s copy
  shortcut.

## 11. Errors

| Error | Cause |
|---|---|
| `Query must begin with "logs"` | First stage is not `logs`/`all`. |
| `Unknown query stage: X` | Unrecognized stage name. |
| `Unknown field 'X'. Available fields: …` | Field not in built-ins, extracted fields, or the dataset. |
| `Invalid quoting: …` | Unbalanced quotes in a stage. |
| `Invalid regular expression: …` | Bad pattern in `regex`/`matches` (invalid profile extra patterns are skipped silently). |
| `Sort direction must be asc or desc` | Bad direction word in `sort`. |
| `Limit/Offset/Tail must be a non-negative integer` | Bad count for pagination stages. |
| `Stage 'X' cannot follow group_by` | Data stage used after aggregation. |
| `Unknown field 'X' for grouped result` | Row sort by a field other than the grouped field or `count`. |
| `Usage: …` | Wrong number of arguments for the stage/operator. |

## 12. Limitations

- Stages compose as AND only. There is no `OR`/parenthesized `where`
  expression stage yet; run separate queries and compare, or rely on
  `exclude`/`!=` negation within one pipeline.
- `regex` searches the raw line only; use `filter FIELD matches "…"` for
  field-scoped patterns.
- Sorting list fields uses the first present element.
- Slash-date interpretation without a profile or disambiguating evidence
  defaults to month-first; syslog timestamps without a profile reference
  year sort as if in year 2000 (files opened in the TUI get a profile
  automatically).
- `group_by` output is terminal: no further filtering after aggregation
  beyond ordering/pagination.
- Input is line-oriented: multiline stack traces are not grouped into
  single events, and whole files are loaded into memory (no streaming or
  indexed search yet).
- Extraction from unstructured free text remains heuristic by nature;
  structured formats (JSON, logfmt, access logs, CEF, RFC 5424) and
  learned per-file templates are exact by construction, and profile
  corrections persist for everything else.

## 13. Compatibility notes

- All v0.1.0 stages (`contains`, `regex`, `filter =/!=/contains`, `sort`,
  `limit`, `context`) keep their syntax. Intentional semantic fixes:
  `sort` is typed (numeric/severity/chronological instead of
  lexicographic), list-field filters match any element instead of a
  joined string, and `regex` documents its long-standing ignore-case
  default with a `case_sensitive` opt-out.
- Unknown fields now error instead of matching empty values.

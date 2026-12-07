# Proposal: Complex Querying for LogScope

- **Status:** Implemented (P0-P3) following approval on 2026-12-07. Original proposal text retained below as the record.
- **Date:** 2026-12-07
- **Baseline:** `main` plus the current uncommitted extractor improvements (`ipv6_addresses`, `ip_ports`, `url_params`, `timestamps`, `http_status_codes`, `error_codes`, `rce_indicators`, `uuids`, `cve_ids`, `mac_addresses`, `http_methods`) and the Query Examples card removal. The new fields above are what complex queries will operate on.

## 1. Goal

Turn the current single-filter pipeline into a small log-analysis language: typed sorting (including by displayed columns), richer filtering, pagination, de-duplication, and eventually aggregation — so common investigations become one reusable query line instead of manual scanning.

Target examples once implemented:

```text
logs | filter level >= "ERROR" | filter timestamp >= "2026-12-01T08:00:00Z" | sort level desc, timestamp desc | limit 100
logs | filter http_status_codes >= 500 | group_by ip_addresses | sort count desc
logs | filter rce_indicators contains "pipe_to_shell" | unique ip_addresses
logs | exclude level = "DEBUG" | sort line_number desc | offset 100 | limit 100
```

## 2. Current state (verified in `src/logscope/query.py` / `app.py`)

Existing stages: `contains` (substring, optional `ignore_case`), `regex` (Python `re`), `filter FIELD (=|==|!=|contains)`, `sort FIELD [asc|desc]`, `limit N`, `context N` (clamped 0–20). Sequential stages compose as implicit AND.

Gaps and defects:

| Area | Current behaviour | Problem |
|---|---|---|
| `sort` | `str(value).casefold()` for every field | Lexicographic: line numbers sort `10` before `2`; `level` sorts alphabetically, not by severity; timestamps only sort correctly within one format; list fields sort by space-joined string |
| `limit` | First N only | No `offset`/`skip` paging, no `tail` (last N), no `reverse` |
| `filter` | Only `=`, `==`, `!=`, `contains`, all case-folded string compares | No numeric or timestamp comparisons (`>`, `<`, `>=`, `<=`, `between`), no `in (...)` lists, no `exists`/`empty`, no regex-on-field, no word-boundary search |
| Boolean logic | Pipeline = AND only | No NOT stage (except `!=`), no OR/grouping |
| `regex` | Always `re.IGNORECASE`, undocumented | No way to request case-sensitive matching |
| Aggregation | None | No `count`/`group_by`/`unique` — top talkers, error rates, and per-IP counts must be done by eye |
| Field validation | Unknown field returns `""` via `LogEvent.get_value` | Typos silently match empty / sort as no-op instead of erroring |
| UI | Fixed columns `# TIME LEVEL SOURCE MESSAGE`; no header-click handling | "Sort by column" is query-only; there is also no sort indicator |
| Discoverability | `query_history` is stored but never recalled; `:help` is one status line | The removed examples card leaves no in-app syntax help |

Tests today: 4 query tests (contains, filter `=`, regex, unknown stage). Sort/limit/context behaviour is untested.

## 3. Proposed design

### 3.1 Typed values, comparisons, and missing-data semantics (foundation)

Introduce field-aware coercion in `query.py` used by both `filter` and `sort`:

- `line_number` / `line`: integer compare.
- `timestamp`: parse both sides with one `_parse_timestamp()` helper covering the formats the extractor emits — ISO 8601 (`fromisoformat`, `Z` handled), Apache/Nginx `%d/%b/%Y:%H:%M:%S %z`, generic `YYYY/MM/DD` and `MM/DD/YYYY` datetime, epoch seconds/ms/µs/ns numbers. Syslog (`Dec  1 08:30:00`, no year) maps to a fixed reference year so intra-year ordering/comparison works; cross-year syslog comparison is a documented limitation. Parse results cached per executed query (dict keyed by raw string) so sorts/comparisons do not re-parse per comparison.
- `level`: severity rank for ordering — `TRACE < DEBUG < INFO < NOTICE < WARNING < ERROR < CRITICAL < ALERT < EMERGENCY` (aliases `FATAL`/`SEVERE` already normalised by the extractor). Used by `sort` and by ordering comparisons when both sides are known levels; otherwise falls back to string compare.
- `http_status_codes`, `error_codes`, `line_number`: numeric compare when both sides are digits.
- List-valued extracted fields (`ip_addresses`, `url_params`, `rce_indicators`, …): `=`/`in`/`matches`/`contains` are true if **any** element matches (replacing today's joined-string approximation); ordering comparisons are true if any element satisfies them; `sort` uses the first element. Document this explicitly since `filter ip_addresses contains "192.0.2.10"` already implies any-element behaviour.
- Missing values (field absent, `""`, or `[]`): ordering/equality comparisons are false; `!=` is true (preserves current exclusion behaviour); `exists`/`empty` test presence directly. Sorting always places missing values **last**, in both directions.

### 3.2 Sorting: typed, multi-key, by column

Grammar (backward compatible):

```text
sort FIELD [asc|desc] [, FIELD [asc|desc]]*
logs | sort level desc, timestamp asc, line_number
```

- Implementation: stable sort passes from last key to first (Python sort stability gives correct multi-key semantics), precomputing each key once per event. Per pass, events with missing values are partitioned out and appended last, so direction never flips missing placement.
- Repeated `sort` stages keep working (each is a stable pass), so old queries are unaffected except for the intended correctness fixes: numeric line numbers, severity-ordered levels, chronological timestamps.
- UI (Phase 3): clicking a `DataTable` header sorts by the mapped field (`#`→`line_number`, `TIME`→`timestamp`, `LEVEL`→`level`, `SOURCE`→`source`, `MESSAGE`→`message`), toggles direction on repeat click, shows a `▲`/`▼` indicator in the header, and rewrites the sort stage of the query input so the visible query stays reproducible.

### 3.3 Pagination and ordering transforms

Pipeline-sequential semantics (order matters, documented with the paging idiom `sort … | offset 100 | limit 100`):

- `offset N` (alias `skip N`): drop the first N results. Combined with `limit`, pages are disjoint and exhaustive.
- `tail N`: last N results, original order preserved.
- `reverse`: reverse current order (cheap alternative to re-sorting by line number).
- `limit N`: unchanged, including non-negative validation.

### 3.4 Richer filtering and negation

New operators in `filter FIELD OP …`:

- Ordering: `>`, `<`, `>=`, `<=`, plus `between LOW HIGH` (inclusive) — all using §3.1 typed comparison.
- Membership/presence: `in (a, b, c)` / `in a,b,c`, `exists`, `empty`.
- Pattern: `matches "regex"` applies a regex to the (any-element) field value; case-insensitive by default like the `regex` stage.
- Negation stages (stackable, AND-NOT):
  - `exclude FIELD OP value` — exact negation of the `filter` evaluator, including the missing-value rules in §3.1.
  - `not_contains "text" [ignore_case]` — negated raw-text substring stage.
- Word search: `word "failed" [ignore_case]` — whole-word match (`\b` + escaped literal) for cases where substring `contains` over-matches.

`regex` stage gains an opt-out flag while keeping today's default: `regex "pat"` (ignore-case, unchanged) and `regex "pat" case_sensitive`.

Deferred (decision D5): a full expression stage, e.g. `where level = "ERROR" and (source contains "auth" or http_status_codes >= 500)`. This needs a hand-written recursive-descent parser (no `eval`) with `and`/`or`/`not`/parentheses. Recommended only if sequential AND/NOT stages prove insufficient.

### 3.5 Aggregation: `group_by` (Phase 2, gated)

`QueryResult` gains optional presentation rows so aggregates have somewhere to live without abusing `LogEvent`:

```python
@dataclass
class QueryResult:
    events: list[LogEvent]
    context: int = 2
    description: str = "All events"
    columns: list[str] | None = None   # e.g. ["ip_addresses", "count"]
    rows: list[list[str]] | None = None
```

- `group_by FIELD` counts occurrences per distinct value. For scalar fields, one count per event; for list fields (e.g. `ip_addresses`), an event contributes to each distinct element it contains — "top IPs" semantics.
- `group_by` is terminal for data stages except `sort`/`limit`, which the executor then applies to rows (`sort count desc` sorts numerically).
- App rendering: when `rows` is present, the results table uses `columns`/`rows` instead of events; inspector/context panels show the joined selected row instead of event context. Running any non-aggregate query returns to event mode.
- Lite alternative if table rows are deemed too invasive: `count_by FIELD` only enriches `description`/overview text (e.g. `ERROR: 12, WARNING: 3`) and leaves events untouched. Proper rows are recommended; the lite form is the fallback.

### 3.6 Field validation

`filter`/`sort`/`unique`/`group_by` on an unknown field raise `QueryError` naming the field and listing available fields, instead of silently matching `""`.

Known fields = builtins (`source`, `line`, `line_number`, `timestamp`, `timestamps`, `level`, `raw`, `message`) ∪ extractor keys ∪ keys actually present in the current dataset (so manually constructed/custom fields in tests or future extractors keep working). An empty dataset validates against builtins ∪ extractor keys.

### 3.7 UI support (Phase 3)

- Header-click sorting with direction indicators (§3.2).
- Help overlay (`F1` or `?`): a Textual screen listing stages/operators with the README examples — restoring the discoverability lost with the static examples card, in a form that can stay current with the grammar.
- Query history recall: while the query input is focused, `Up`/`Down` cycles `query_history` (already collected in `app.py`), restoring the in-progress draft after the last entry.
- Optional, separable hardening: escape log-derived text before inserting it into Textual markup in results/inspector (today raw lines containing `[` are interpreted as markup). Unrelated to querying; flag only.

## 4. Phased implementation plan

**P0 — Typed sort + field validation (small, `query.py` + tests)**
1. `_parse_timestamp()`, severity-rank map, typed sort keys, missing-last handling, multi-key `sort` grammar.
2. Known-field validation for `filter`/`sort`.
3. Tests: numeric sort (`2 < 10`), severity order, cross-format timestamp order, multi-key with missing values last in both directions, unknown-field `QueryError`, all existing README examples unchanged.

**P1 — Filter and transform power (medium, `query.py` + tests + README)**
1. Ordering/`between`/`in`/`exists`/`empty`/`matches` operators with §3.1 semantics.
2. `exclude`, `not_contains`, `word`, `regex … case_sensitive`.
3. `offset`/`skip`, `tail`, `reverse`, `unique FIELD`.
4. Tests per operator incl. list-field any-element matching, paging disjointness (`offset`+`limit` pages partition the full result), and negation on missing values.

**P2 — Aggregation (larger, gated on D1)**
1. `QueryResult.columns/rows`; `group_by` executor path; row-aware `sort`/`limit`.
2. App dynamic-column rendering + inspector fallback for rows.
3. Tests: per-level and per-IP counts, `sort count desc`, terminal-stage errors (data stages after `group_by` other than `sort`/`limit`).

**P3 — UI integration (medium, gated on D4)**
1. Header-click sort + indicators + query-input rewrite.
2. Help overlay; history recall.
3. Textual pilot tests for header-click sorting and history navigation.

Each phase: run full `pytest`, run a headless TUI pilot smoke (load sample log, filter + sort + limit), update README query-language tables in the same phase, then commit separately.

## 5. Files

| File | Change |
|---|---|
| `src/logscope/query.py` | Typed compare/sort helpers, timestamp parser, new operators/stages, field validation, `unique`, row-mode `group_by` |
| `src/logscope/app.py` | Phase 3 only: header-click sort, dynamic columns for rows, help screen, history recall |
| `src/logscope/models.py` | Only if the known-field registry/severity order is placed beside `LogEvent` (preferred home: `query.py`) |
| `tests/test_query.py` | Cases per §6; grows from 4 tests to per-stage coverage |
| `tests/test_app.py` (new) | Phase 3 pilot tests |
| `README.md` | Query-language stages/operators tables, paging and grouping examples |

No extractor changes are required beyond the already-proposed/uncommitted ones; `extract_fields` output keys are the queryable field set.

## 6. Testing strategy

Pure-function unit tests on `execute_query` with hand-built `LogEvent` lists (existing style, no mocks):

- Backward compatibility: every README example query returns the same events as today (except intended sort-order fixes in P0, called out in release notes).
- Sort: numeric line numbers; severity rank vs alphabetical; ISO vs Apache vs syslog vs epoch chronological order; multi-key tie-breaking; missing last under both `asc` and `desc`; list-field sort by first element.
- Filter: numeric `>=` on `http_status_codes`; timestamp `>=`/`between`; `level >= "ERROR"` by rank; `in`, `exists`, `empty`, `matches`; substring vs `word`.
- Negation/paging: `exclude` with missing fields; `not_contains ignore_case`; `offset`+`limit` partition; `tail`; `reverse`; `unique ip_addresses` first-occurrence retention.
- Errors: unknown field, unknown stage, malformed sort direction, negative `offset`/`limit`, bad regex, data stage after `group_by`.
- Phase 2+: group counts (scalar and list fields), row sorting by `count`, app rendering of rows.
- Phase 3: pilot header click toggles direction and rewrites the query input; history Up/Down; help overlay opens.

## 7. Risks and trade-offs

- **Intentional behaviour changes:** level sorting changes from alphabetical to severity rank; list-field `filter` changes from joined-string to any-element matching (strictly more correct, but a query relying on cross-element joined substrings would change). Both called out per phase.
- **Timestamp ambiguity:** slash dates without a 4-digit year first are assumed `MM/DD/YYYY`; syslog has no year (fixed reference year). Documented heuristics, consistent with the extractor's best-effort philosophy.
- **Aggregate rendering** touches the app's event-centric assumptions (selection, inspector, context). Isolated behind `rows is not None`; events mode remains the default path.
- **Grammar growth:** every new operator is a parsing error surface. Mitigation: strict `QueryError` messages with usage strings, per-stage tests, README tables kept in the same commit.
- **Performance:** timestamp parsing is cached per query; sorting/grouping are O(n log n)/O(n). No streaming/indexing changes in this proposal.

## 8. Decisions needed from you, sir

- **D1 — Scope:** approve P0+P1 now, and gate P2 aggregation (proper table rows vs lite `count_by`) as a follow-up? *(Recommended.)*
- **D2 — Level sort:** severity-rank order instead of alphabetical? *(Recommended; alphabetical puts `DEBUG` before `ERROR` before `WARNING`.)*
- **D3 — Regex default:** keep ignore-case default with `case_sensitive` opt-out, as today? *(Recommended for compatibility.)*
- **D4 — UI:** header-click sorting / help overlay / history recall in the same pass (P3), or query-language only first?
- **D5 — Boolean expressions:** defer the `where … and/or/not …` parser until stage composition proves insufficient? *(Recommended.)*

## 9. Out of scope

Streaming ingestion / indexed search, multiline event grouping, saved queries/bookmarks, export (CSV/JSON — note `rows` in P2 would make later export easy), multi-file correlation, SQL or any external query engine, and AI-assisted query suggestion.

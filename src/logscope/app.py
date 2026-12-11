from __future__ import annotations

import argparse
import time
from pathlib import Path
from datetime import datetime

from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Static

ASYNC_LOAD_MIN_BYTES = 8 * 1024 * 1024
COMPACT_META_MIN_BYTES = 32 * 1024 * 1024

from . import __version__
from .extractors import SourceProfile, extract_fields, save_source_profile, write_default_config
from .ingest import (_apply_syslog_years, load_events_chunked, load_events_parallel, load_events_with_profile)
from .models import LogEvent
from .query import QueryError, execute_query, parse_sort_specs, split_pipeline


CSS = """
Screen {
    background: #090D12;
    color: #E5EDF5;
}
Header {
    background: #101820;
    color: #38BDF8;
}
Footer {
    background: #101820;
    color: #94A3B8;
}
#topline {
    height: 1;
    background: #101820;
    color: #38BDF8;
    padding: 0 1;
}
#workspace {
    height: 1fr;
    padding: 0 1;
}
#results-column {
    width: 3fr;
    height: 1fr;
    border: round #344454;
    margin-right: 1;
}
#side-column {
    width: 1fr;
    min-width: 30;
    height: 1fr;
}
.panel {
    border: round #344454;
    background: #101820;
    padding: 1;
    margin-bottom: 1;
}
#results {
    height: 1fr;
    background: #090D12;
}
DataTable {
    background: #090D12;
    color: #E5EDF5;
    height: 1fr;
}
DataTable > .datatable--header {
    background: #151F29;
    color: #38BDF8;
}
DataTable > .datatable--cursor {
    background: #123B5A;
    color: #FFFFFF;
}
#overview {
    height: 1fr;
    color: #E5EDF5;
}
#details-row {
    height: 11;
    padding: 0 1;
}
#selected {
    width: 2fr;
    border: round #344454;
    background: #101820;
    padding: 1;
    margin-right: 1;
}
#context {
    width: 1fr;
    border: round #344454;
    background: #101820;
    padding: 1;
}
#query-panel {
    height: 9;
    border: round #38BDF8;
    background: #101820;
    margin: 0 1 1 1;
    padding: 1;
}
#query-label {
    color: #4ADE80;
    height: 1;
}
#query {
    border: tall #344454;
    background: #090D12;
    color: #E5EDF5;
}
#status {
    height: 1;
    color: #94A3B8;
    background: #101820;
    padding: 0 1;
}
.title {
    color: #2DD4BF;
    text-style: bold;
}
.muted {
    color: #94A3B8;
}
.error {
    color: #F87171;
}
#help-scroll {
    height: 1fr;
    padding: 1 2;
}
#help-text {
    height: auto;
    padding: 1 2;
}
"""


def severity_style(level: str | None) -> str:
    return {
        "TRACE": "#64748B", "DEBUG": "#94A3B8", "INFO": "#4ADE80",
        "NOTICE": "#38BDF8", "WARNING": "#FBBF24", "ERROR": "#F87171",
        "CRITICAL": "#EF4444", "ALERT": "#E879F9", "EMERGENCY": "#EF4444",
    }.get((level or "").upper(), "#94A3B8")


EVENT_COLUMN_FIELDS = ["line_number", "timestamp", "level", "source", "message"]
EVENT_COLUMN_LABELS = ["#", "TIME", "LEVEL", "SOURCE", "MESSAGE"]

HELP_TEXT = """LogScope Query Help

Pipeline stages run left to right; each stage narrows or transforms the result.
The first stage is always: logs

SEARCH (raw line text)
  contains "text" [ignore_case]        substring search
  not_contains "text" [ignore_case]    negated substring search
  word "text" [ignore_case]            whole-word search
  regex "pattern" [case_sensitive]     Python regex (ignore-case by default)

FILTER (on a field; pipeline stages combine as AND)
  filter FIELD OP value
  exclude FIELD OP value               negated filter
  OP: =  ==  !=  >  <  >=  <=  contains  matches "regex"
      in (a, b, c)  exists  empty  between LOW HIGH
  Typed comparisons: line_number numeric, level by severity rank,
  timestamp chronological, list fields match if any element matches.

TRANSFORM / ORDER
  sort FIELD [asc|desc] (, FIELD [asc|desc])*
  limit N / offset N / tail N / reverse
  unique FIELD                         first event per field value
  group_by FIELD                       counts per value (then only
                                       sort/limit/offset/tail/reverse)
  context N                            nearby lines in inspector (0-20)

EXAMPLES
  logs | filter level >= "ERROR" | sort timestamp desc | limit 100
  logs | filter http_status_codes >= 500 | group_by ip_addresses | sort count desc
  logs | filter rce_indicators contains "pipe_to_shell" | unique ip_addresses
  logs | exclude level = "DEBUG" | sort line_number desc | offset 100 | limit 100

FIELDS
  source  line_number  timestamp  level  message  raw
  Extracted: ip_addresses, ipv6_addresses, ip_ports, urls, url_params,
  url_param_keys, emails, hashes, domains, timestamps, http_status_codes,
  error_codes, rce_indicators, uuids, cve_ids, mac_addresses, http_methods

KEYS
  Enter run query - Ctrl+L clear - Ctrl+Q quit
  Ctrl+C / Ctrl+Shift+C / Ctrl+Y copy (query selection, or selected log line/row)
  Ctrl+V paste copied text into the query box
  Terminal paste while results are focused jumps to the query box
  :profile shows the source profile - :date_order MDY|DMY sets date order
  :suppress FIELD VALUE hides a value (saved next to the log file)
  F1 or :help toggles this help - Up/Down in the query box recalls history
  Click a results column header to sort by that column
  Hold Shift+drag to select screen text in most terminals (the TUI captures
  the mouse for clicks), then use your terminal copy shortcut
"""


class HelpScreen(Screen):
    BINDINGS = [
        Binding("escape", "dismiss_help", "Close", show=False),
        Binding("q", "dismiss_help", "Close", show=False),
    ]

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="help-scroll"):
            yield Static(Text(HELP_TEXT), id="help-text", classes="panel")

    def action_dismiss_help(self) -> None:
        self.dismiss()


class LogScopeApp(App):
    TITLE = f"LogScope v{__version__}"
    SUB_TITLE = "Format-agnostic log investigation"
    CSS = CSS
    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit"),
        Binding("ctrl+c", "copy_selection", "Copy", show=False, priority=True),
        Binding("ctrl+shift+c", "copy_selection", "Copy", show=False, priority=True),
        Binding("ctrl+y", "copy_selection", "Copy", show=False, priority=True),
        Binding("ctrl+v", "paste_to_query", "Paste", show=False, priority=True),
        Binding("ctrl+shift+v", "paste_to_query", "Paste", show=False, priority=True),
        Binding("ctrl+l", "clear_query", "Clear query"),
        Binding("f1", "toggle_help", "Help", show=False),
    ]

    def __init__(self, initial_file: str | None = None):
        super().__init__()
        self.initial_file = initial_file
        self.events: list[LogEvent] = []
        self.visible_events: list[LogEvent] = []
        self.selected_event: LogEvent | None = None
        self.context_size = 2
        self.query_history: list[str] = []
        self.source_path: str | None = None
        self.last_query = "logs"
        self.result_columns: list[str] | None = None
        self.result_rows: list[list[str]] | None = None
        self._sort_field: str | None = None
        self._sort_desc: bool = False
        self._selected_row_index: int = 0
        self._history_index: int | None = None
        self._history_draft: str = ""
        self._profile: SourceProfile | None = None
        self._loading = False
        self._load_generation = 0
        self._compact_meta = False

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("  > LogScope  |  No file loaded", id="topline")
        with Horizontal(id="workspace"):
            with Vertical(id="results-column"):
                yield Static("  LOG RESULTS", classes="title")
                yield DataTable(id="results", cursor_type="row", zebra_stripes=True)
            with Vertical(id="side-column"):
                yield Static("  LOG OVERVIEW\n\n  Load a file to begin.", id="overview", classes="panel")
        with Horizontal(id="details-row"):
            yield Static("  SELECTED EVENT\n\n  No event selected.", id="selected")
            yield Static("  CONTEXT\n\n  Select an event to inspect nearby lines.", id="context")
        with Vertical(id="query-panel"):
            yield Static("  > QUERY TERMINAL   (Enter to execute · Ctrl+L to clear)", id="query-label")
            yield Input(value="logs", placeholder='logs | contains "failed" | limit 100', id="query")
        yield Static("  Ready  |  Ctrl+Q Quit  |  Enter Run  |  Tab Navigate  |  F1 Help", id="status")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#results", DataTable)
        table.add_columns("#", "TIME", "LEVEL", "SOURCE", "MESSAGE")
        table.focus()
        if self.initial_file:
            self.load_file(self.initial_file)
        else:
            self.refresh_display()

    def action_clear_query(self) -> None:
        self.query_one("#query", Input).value = ""

    def _set_status(self, text: str) -> None:
        try:
            self.query_one("#status", Static).update(text)
        except Exception:
            pass

    def action_copy_selection(self) -> None:
        text = ""
        focused = getattr(self, "focused", None)
        if focused is not None and getattr(focused, "id", None) == "query" and isinstance(focused, Input):
            text = focused.selected_text or focused.value
        elif self.result_rows is not None:
            if self.result_rows and 0 <= self._selected_row_index < len(self.result_rows):
                text = "\t".join(self.result_rows[self._selected_row_index])
        elif self.selected_event is not None:
            text = self.selected_event.raw
        else:
            try:
                text = self.query_one("#query", Input).value
            except Exception:
                text = ""
        if not text:
            self._set_status("  Nothing to copy")
            return
        self.copy_to_clipboard(text)
        self._set_status(f"  Copied {len(text):,} chars to clipboard")

    def action_paste_to_query(self) -> None:
        try:
            input_widget = self.query_one("#query", Input)
        except Exception:
            return
        text = self.clipboard
        if not text:
            self._set_status("  Clipboard empty — copy with Ctrl+C first, or paste from your terminal")
            input_widget.focus()
            return
        input_widget.focus()
        start, end = input_widget.selection
        input_widget.replace(text, start, end)
        try:
            input_widget.cursor_position = len(input_widget.value)
        except Exception:
            pass

    def _handle_external_paste(self, event: events.Paste) -> bool:
        """Insert a terminal paste into the query box. Returns True if handled."""
        control = getattr(event, "control", None)
        if control is not None and getattr(control, "id", None) == "query":
            return False  # Delivered to the Input itself; Textual handles it.
        try:
            input_widget = self.query_one("#query", Input)
        except Exception:
            return False  # e.g. help screen is active; let the event pass.
        if not event.text:
            return True
        line = event.text.splitlines()[0]
        input_widget.focus()
        selection = input_widget.selection
        if selection.is_empty:
            input_widget.insert_text_at_cursor(line)
        else:
            input_widget.replace(line, *selection)
        return True

    async def on_event(self, event: events.Event) -> None:
        # Textual's App.on_event forwards Paste straight to the focused widget,
        # bypassing App.on_paste. Intercept it here when the query box is not
        # focused so a terminal paste still lands in the query box (and focuses it).
        if isinstance(event, events.Paste) and not event.is_forwarded:
            focused = getattr(self, "focused", None)
            if focused is None or getattr(focused, "id", None) != "query":
                if self._handle_external_paste(event):
                    return
        await super().on_event(event)

    def action_toggle_help(self) -> None:
        if isinstance(self.screen, HelpScreen):
            self.screen.dismiss()
        else:
            self.push_screen(HelpScreen())

    def on_key(self, event: events.Key) -> None:
        if event.key not in {"up", "down"}:
            return
        focused = getattr(self, "focused", None)
        if focused is None or getattr(focused, "id", None) != "query":
            return
        if not self.query_history:
            return
        event.stop()
        event.prevent_default()
        input_widget = self.query_one("#query", Input)
        if event.key == "up":
            if self._history_index is None:
                self._history_draft = input_widget.value
                self._history_index = len(self.query_history) - 1
            elif self._history_index > 0:
                self._history_index -= 1
            input_widget.value = self.query_history[self._history_index]
        else:
            if self._history_index is None:
                return
            if self._history_index < len(self.query_history) - 1:
                self._history_index += 1
                input_widget.value = self.query_history[self._history_index]
            else:
                self._history_index = None
                input_widget.value = self._history_draft
        try:
            input_widget.cursor_position = len(input_widget.value)
        except Exception:
            pass

    def _column_fields(self) -> list[str]:
        if self.result_rows is not None:
            return [column.lower() for column in (self.result_columns or [])]
        return list(EVENT_COLUMN_FIELDS)

    def _column_labels(self) -> list[str]:
        if self.result_rows is not None:
            labels = list(self.result_columns or [])
        else:
            labels = list(EVENT_COLUMN_LABELS)
        if self._sort_field:
            for index, field in enumerate(self._column_fields()):
                if index < len(labels) and field.lower() == self._sort_field.lower():
                    arrow = "▼" if self._sort_desc else "▲"
                    labels[index] = f"{labels[index]} {arrow}"
        return labels

    def _sync_sort_from_query(self, query: str) -> None:
        self._sort_field = None
        self._sort_desc = False
        try:
            stages = split_pipeline(query)
        except Exception:
            return
        for stage in reversed(stages):
            words = stage.strip().split()
            if words and words[0].lower() == "sort":
                try:
                    specs = parse_sort_specs(stage)
                except QueryError:
                    return
                if specs:
                    field, descending = specs[0]
                    self._sort_field = field.lower()
                    self._sort_desc = descending
                return

    def _apply_header_sort(self, column_index: int) -> None:
        fields = self._column_fields()
        if column_index < 0 or column_index >= len(fields):
            return
        field = fields[column_index]
        if self._sort_field is not None and self._sort_field.lower() == field.lower():
            descending = not self._sort_desc
        else:
            descending = False
        input_widget = self.query_one("#query", Input)
        base_query = input_widget.value.strip() or self.last_query or "logs"
        try:
            stages = split_pipeline(base_query)
        except Exception:
            stages = []
        if not stages or stages[0].lower() not in {"logs", "all"}:
            kept = ["logs"]
        else:
            kept = [stages[0]] + [
                stage for stage in stages[1:]
                if not (stage.strip().split() and stage.strip().split()[0].lower() == "sort")
            ]
        new_query = " | ".join(kept + [f"sort {field} {'desc' if descending else 'asc'}"])
        input_widget.value = new_query
        try:
            input_widget.cursor_position = len(new_query)
        except Exception:
            pass
        self._run_query_string(new_query)

    def on_data_table_header_selected(self, event: DataTable.HeaderSelected) -> None:
        self._apply_header_sort(event.column_index)

    def on_data_table_header_clicked(self, event) -> None:
        # Older Textual versions name this message HeaderClicked.
        self._apply_header_sort(event.column_index)

    def _save_profile(self) -> None:
        if self._profile is not None and self.source_path:
            try:
                save_source_profile(Path(self.source_path), self._profile)
            except Exception:
                pass

    def _reextract_events(self) -> None:
        if self._profile is None or not self.events:
            return
        rebuilt = []
        for event in self.events:
            meta: dict[str, str] = {}
            ts, lvl, fields = extract_fields(event.raw, profile=self._profile, meta=meta)
            rebuilt.append(LogEvent(
                event_id=event.event_id,
                source=event.source,
                line_number=event.line_number,
                raw=event.raw,
                timestamp=ts,
                level=lvl,
                fields=fields,
                field_meta=meta if not self._compact_meta else {},
            ))
        _apply_syslog_years(rebuilt, self._profile)
        self.events = rebuilt

    def load_file(self, path: str) -> None:
        try:
            size = Path(path).stat().st_size
        except OSError:
            size = 0
        if size >= ASYNC_LOAD_MIN_BYTES:
            self._load_generation += 1
            generation = self._load_generation
            self._loading = True
            self._set_status(
                f"  [#4ADE80]Loading[/] {Path(path).name} ({size / 1024 / 1024:.1f} MB)..."
            )
            self.run_worker(
                lambda: self._load_in_worker(path, generation),
                thread=True,
                exclusive=True,
            )
            return
        self._load_sync(path)

    def _load_sync(self, path: str) -> None:
        try:
            loaded, profile = load_events_with_profile(path)
        except Exception as exc:
            self._loading = False
            self.query_one("#status", Static).update(f"  [#F87171]Load failed:[/] {exc}")
            return
        self._loading = False
        self._apply_load(path, loaded, profile)

    def _load_in_worker(self, path: str, generation: int) -> None:
        last_update = [0.0]

        def report(done: int, total: int) -> None:
            if generation != self._load_generation:
                return
            now = time.monotonic()
            if done != total and now - last_update[0] < 0.25:
                return
            last_update[0] = now
            self.call_from_thread(self._load_progress, generation, path, done, total)

        try:
            store_meta = Path(path).stat().st_size < COMPACT_META_MIN_BYTES
        except OSError:
            store_meta = True
        try:
            loaded, profile = load_events_parallel(
                path, progress=report, store_meta=store_meta
            )
        except Exception:
            loaded, profile = load_events_chunked(
                path, progress=report, store_meta=store_meta
            )
        self.call_from_thread(self._load_applied, generation, path, loaded, profile)
        self.call_from_thread(self._load_applied, generation, path, loaded, profile)

    def _load_progress(self, generation: int, path: str, done: int, total: int) -> None:
        if generation != self._load_generation:
            return
        percent = (done * 100 / total) if total else 0
        self._set_status(
            f"  [#4ADE80]Loading[/] {Path(path).name} — "
            f"{done:,}/{total:,} lines ({percent:.0f}%)..."
        )

    def _load_failed(self, generation: int, exc: Exception) -> None:
        if generation != self._load_generation:
            return
        self._loading = False
        self.query_one("#status", Static).update(f"  [#F87171]Load failed:[/] {exc}")

    def _load_applied(self, generation: int, path: str, loaded, profile) -> None:
        if generation != self._load_generation:
            return
        self._loading = False
        self._apply_load(path, loaded, profile)

    def _apply_load(self, path: str, loaded, profile) -> None:
        self._profile = profile
        self._compact_meta = False
        try:
            self._compact_meta = Path(path).stat().st_size >= COMPACT_META_MIN_BYTES
        except OSError:
            pass
        self.events = loaded
        self.visible_events = list(loaded)
        self.source_path = str(Path(path).expanduser().resolve())
        self.selected_event = loaded[0] if loaded else None
        self.result_columns = None
        self.result_rows = None
        self._sort_field = None
        self._sort_desc = False
        self._selected_row_index = 0
        self._history_index = None
        self._history_draft = ""
        self.query_one("#topline", Static).update(
            f"  > LogScope v{__version__}  |  Analyzing: {self.source_path}  |  {len(loaded):,} events"
        )
        self.query_one("#query", Input).value = "logs"
        self.refresh_display()
        self.query_one("#status", Static).update(
            f"  [#4ADE80]Ready[/]  |  {len(loaded):,} lines loaded  |  Source: {Path(path).name}"
        )

    @on(Input.Submitted, "#query")
    def run_query(self, event: Input.Submitted) -> None:
        self._run_query_string(event.value)

    def _run_query_string(self, query_text: str) -> None:
        query = query_text.strip()
        if not query:
            return
        if self._loading:
            self._set_status("  Still loading — please wait.")
            return
        if query.startswith(":open "):
            self.load_file(query[6:].strip().strip('"').strip("'"))
            return
        if query == ":profile":
            if self._profile is None:
                self._set_status("  No source profile loaded")
            else:
                hints = sum(len(v) for v in self._profile.position_hints.values())
                suppressed = sum(len(v) for v in self._profile.suppressions.values())
                extras = sum(len(v) for v in self._profile.extra_patterns.values())
                self._set_status(
                    f"  Profile: date_order={self._profile.date_order or 'auto'} "
                    f"reference_year={self._profile.reference_year} "
                    f"template_hints={len(self._profile.position_hints)}({hints}) "
                    f"suppressions={suppressed} extra_patterns={extras}"
                )
            return
        if query.startswith(":date_order "):
            value = query.split(None, 1)[1].strip().upper()
            if value not in {"MDY", "DMY"}:
                self._set_status("  Usage: :date_order MDY|DMY")
                return
            if self._profile is None:
                self._set_status("  No source profile loaded — open a log file first")
                return
            self._profile.date_order = value
            self._save_profile()
            self._run_query_string(self.last_query)
            return
        if query.startswith(":suppress "):
            parts = query.split(None, 2)
            if len(parts) < 3:
                self._set_status("  Usage: :suppress FIELD VALUE")
                return
            if self._profile is None:
                self._set_status("  No source profile loaded — open a log file first")
                return
            field_name = parts[1].lower()
            suppressed_value = parts[2].strip().strip('"').strip("'")
            self._profile.suppressions.setdefault(field_name, set()).add(suppressed_value)
            self._save_profile()
            self._reextract_events()
            self._run_query_string(self.last_query)
            return
        if query == ":help":
            self.action_toggle_help()
            return
        if query not in self.query_history:
            self.query_history.append(query)
        self._history_index = None
        self._history_draft = ""
        self.last_query = query
        try:
            result = execute_query(
                self.events,
                query,
                date_order=self._profile.date_order if self._profile else None,
                reference_year=self._profile.reference_year if self._profile else None,
            )
        except QueryError as exc:
            self.query_one("#status", Static).update(f"  [#F87171]Query error:[/] {exc}")
            return
        self.visible_events = result.events
        self.result_columns = result.columns
        self.result_rows = result.rows
        self._selected_row_index = 0
        self.context_size = result.context
        self.selected_event = self.visible_events[0] if self.visible_events else None
        self._sync_sort_from_query(query)
        self.refresh_display()
        if result.rows is not None:
            matched_text = f"{len(result.rows):,} groups"
        else:
            matched_text = f"{len(self.visible_events):,} matched"
        self.query_one("#status", Static).update(
            f"  [#4ADE80]Query complete[/]  |  {len(self.events):,} scanned  |  "
            f"{matched_text}  |  {result.description}"
        )

    def refresh_display(self) -> None:
        table = self.query_one("#results", DataTable)
        table.clear(columns=True)
        labels = self._column_labels()
        if labels:
            table.add_columns(*labels)
        if self.result_rows is not None:
            for index, row in enumerate(self.result_rows[:5000]):
                values = (list(row) + [""] * len(labels))[:len(labels)]
                table.add_row(*values, key=f"row:{index}")
            if self.result_rows:
                self._selected_row_index = max(0, min(self._selected_row_index, len(self.result_rows) - 1))
                try:
                    table.move_cursor(row=self._selected_row_index)
                except Exception:
                    pass
        else:
            for event in self.visible_events[:5000]:
                level = event.level or "—"
                message = event.raw.replace("\t", " ").strip()
                if len(message) > 150:
                    message = message[:147] + "..."
                table.add_row(
                    str(event.line_number),
                    event.timestamp or "—",
                    f"[{severity_style(event.level)}]{level}[/]",
                    Path(event.source).name,
                    message,
                    key=str(event.event_id),
                )
            if self.visible_events:
                if self.selected_event not in self.visible_events:
                    self.selected_event = self.visible_events[0]
                try:
                    table.move_cursor(row=self.visible_events.index(self.selected_event))
                except Exception:
                    pass
        self.update_overview()
        self.update_inspector()

    def update_overview(self) -> None:
        overview = self.query_one("#overview", Static)
        if not self.events:
            overview.update("  [#2DD4BF]LOG OVERVIEW[/]\n\n  No file loaded.")
            return
        levels: dict[str, int] = {}
        ips: dict[str, int] = {}
        for event in self.events:
            if event.level:
                levels[event.level] = levels.get(event.level, 0) + 1
            for ip in event.fields.get("ip_addresses", []):
                ips[ip] = ips.get(ip, 0) + 1
        top_ips = sorted(ips.items(), key=lambda item: item[1], reverse=True)[:5]
        level_text = "\n".join(f"  {k:<10} {v:>7,}" for k, v in sorted(levels.items())) or "  No levels detected"
        ip_text = "\n".join(f"  {ip:<20} {count:>6,}" for ip, count in top_ips) or "  No IPs detected"
        try:
            size = Path(self.source_path).stat().st_size if self.source_path else 0
        except OSError:
            size = 0
        overview.update(
            "[#2DD4BF]  LOG OVERVIEW[/]\n\n"
            f"  Total lines   {len(self.events):,}\n"
            f"  File size     {size / 1024:.1f} KB\n"
            f"  Source        {Path(self.source_path).name if self.source_path else '—'}\n\n"
            "[#38BDF8]  SEVERITY COUNTS[/]\n" + level_text + "\n\n"
            "[#38BDF8]  TOP IP ADDRESSES[/]\n" + ip_text
        )

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self.result_rows is not None:
            self._selected_row_index = getattr(event, "cursor_row", 0) or 0
            self.update_inspector()
            return
        if event.row_key is None:
            return
        try:
            event_id = int(str(event.row_key.value))
            self.selected_event = next(e for e in self.visible_events if e.event_id == event_id)
            self.update_inspector()
        except (ValueError, StopIteration):
            return

    def _update_row_inspector(self, selected: Static, context: Static) -> None:
        rows = self.result_rows or []
        labels = self.result_columns or []
        if not rows or not (0 <= self._selected_row_index < len(rows)):
            selected.update("  [#2DD4BF]SELECTED ROW[/]\n\n  No matching row.")
            context.update("  [#E879F9]CONTEXT[/]\n\n  Aggregate result — no row selected.")
            return
        row = rows[self._selected_row_index]
        lines = []
        for index, label in enumerate(labels):
            value = row[index] if index < len(row) else ""
            lines.append(f"  {label:<16} {value}")
        selected.update("[#2DD4BF]  SELECTED ROW[/]\n\n" + "\n".join(lines))
        context.update(
            "[#E879F9]  CONTEXT[/]\n\n"
            f"  Aggregate result\n  {len(rows):,} groups\n  {len(self.visible_events):,} events grouped"
        )

    def update_inspector(self) -> None:
        try:
            selected = self.query_one("#selected", Static)
            context = self.query_one("#context", Static)
        except Exception:
            # Widgets can be gone while queued highlight messages drain during teardown.
            return
        if self.result_rows is not None:
            self._update_row_inspector(selected, context)
            return
        event = self.selected_event
        if event is None:
            selected.update("  [#2DD4BF]SELECTED EVENT[/]\n\n  No matching event.")
            context.update("  [#E879F9]CONTEXT[/]\n\n  No context available.")
            return
        fields = event.fields
        meta = event.field_meta
        if not meta and self._profile is not None:
            meta = {}
            extract_fields(event.raw, profile=self._profile, meta=meta)
        extracted = []
        for key, values in fields.items():
            if values:
                method = meta.get(key) if meta else None
                label = f"{key} [{method}]" if method else key
                extracted.append(f"  {label}: {', '.join(values[:5])}")
        selected.update(
            "[#2DD4BF]  SELECTED EVENT[/]\n\n"
            f"  Source      {Path(event.source).name}\n"
            f"  Line        {event.line_number}\n"
            f"  Timestamp   {event.timestamp or '—'}\n"
            f"  Level       [{severity_style(event.level)}]{event.level or '—'}[/]\n\n"
            f"  Raw line    {event.raw[:500]}\n\n"
            "[#38BDF8]  EXTRACTED FIELDS[/]\n" +
            ("\n".join(extracted) if extracted else "  No indicators extracted")
        )
        source_events = self.events
        index = event.line_number - 1
        start = max(0, index - self.context_size)
        end = min(len(source_events), index + self.context_size + 1)
        lines = []
        for item in source_events[start:end]:
            marker = "▶" if item.event_id == event.event_id else " "
            color = "#38BDF8" if item.event_id == event.event_id else "#94A3B8"
            raw = item.raw[:110]
            lines.append(f"[{color}]{marker} {item.line_number:>6}  {raw}[/]")
        context.update("[#E879F9]  CONTEXT[/]\n\n" + ("\n".join(lines) or "  No context available"))


def main() -> None:
    parser = argparse.ArgumentParser(description="LogScope interactive log investigation TUI")
    parser.add_argument("file", nargs="?", help="Text-based log file to inspect")
    parser.add_argument(
        "--config-gen",
        action="store_true",
        help="Generate a starter logscope.json config in the current directory and exit",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing logscope.json with --config-gen",
    )
    args = parser.parse_args()
    if args.config_gen:
        config_path = Path.cwd() / "logscope.json"
        try:
            write_default_config(config_path, force=args.force)
        except FileExistsError:
            parser.error(f"config already exists: {config_path} (use --force to overwrite)")
        print(f"Wrote {config_path}")
        return
    LogScopeApp(initial_file=args.file).run()

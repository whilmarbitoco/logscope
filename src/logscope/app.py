from __future__ import annotations

import argparse
from pathlib import Path
from datetime import datetime

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import DataTable, Footer, Header, Input, Static
from textual.binding import Binding
from textual import on

from . import __version__
from .ingest import load_events
from .models import LogEvent
from .query import execute_query, QueryError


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
    height: 2fr;
    color: #E5EDF5;
}
#tips {
    height: 1fr;
    color: #94A3B8;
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
"""


def severity_style(level: str | None) -> str:
    return {
        "TRACE": "#64748B", "DEBUG": "#94A3B8", "INFO": "#4ADE80",
        "NOTICE": "#38BDF8", "WARNING": "#FBBF24", "ERROR": "#F87171",
        "CRITICAL": "#EF4444", "ALERT": "#E879F9", "EMERGENCY": "#EF4444",
    }.get((level or "").upper(), "#94A3B8")


class LogScopeApp(App):
    TITLE = f"LogScope v{__version__}"
    SUB_TITLE = "Format-agnostic log investigation"
    CSS = CSS
    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit"),
        Binding("ctrl+q", "quit", "Quit", show=False),
        Binding("ctrl+l", "clear_query", "Clear query"),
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

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("  > LogScope  |  No file loaded", id="topline")
        with Horizontal(id="workspace"):
            with Vertical(id="results-column"):
                yield Static("  LOG RESULTS", classes="title")
                yield DataTable(id="results", cursor_type="row", zebra_stripes=True)
            with Vertical(id="side-column"):
                yield Static("  LOG OVERVIEW\n\n  Load a file to begin.", id="overview", classes="panel")
                yield Static(
                    "  QUERY EXAMPLES\n\n"
                    '  logs | contains "failed"\n'
                    '  logs | regex "192\\\\.168"\n'
                    '  logs | filter level = "ERROR"\n'
                    "  logs | sort line_number desc\n"
                    "  logs | contains \"root\" | context 3",
                    id="tips", classes="panel"
                )
        with Horizontal(id="details-row"):
            yield Static("  SELECTED EVENT\n\n  No event selected.", id="selected")
            yield Static("  CONTEXT\n\n  Select an event to inspect nearby lines.", id="context")
        with Vertical(id="query-panel"):
            yield Static("  > QUERY TERMINAL   (Enter to execute · Ctrl+L to clear)", id="query-label")
            yield Input(value="logs", placeholder='logs | contains "failed" | limit 100', id="query")
        yield Static("  Ready  |  Ctrl+C Quit  |  Enter Run  |  Tab Navigate", id="status")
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

    def load_file(self, path: str) -> None:
        try:
            loaded = load_events(path)
        except Exception as exc:
            self.query_one("#status", Static).update(f"  [#F87171]Load failed:[/] {exc}")
            return
        self.events = loaded
        self.visible_events = list(loaded)
        self.source_path = str(Path(path).expanduser().resolve())
        self.selected_event = loaded[0] if loaded else None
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
        query = event.value.strip()
        if not query:
            return
        if query.startswith(":open "):
            self.load_file(query[6:].strip().strip('"').strip("'"))
            return
        if query == ":help":
            self.query_one("#status", Static).update(
                '  Commands: :open PATH | :help  ·  Query: logs | contains "text" | regex "pattern" | filter FIELD = "value"'
            )
            return
        if query not in self.query_history:
            self.query_history.append(query)
        self.last_query = query
        try:
            result = execute_query(self.events, query)
        except QueryError as exc:
            self.query_one("#status", Static).update(f"  [#F87171]Query error:[/] {exc}")
            return
        self.visible_events = result.events
        self.context_size = result.context
        self.selected_event = self.visible_events[0] if self.visible_events else None
        self.refresh_display()
        self.query_one("#status", Static).update(
            f"  [#4ADE80]Query complete[/]  |  {len(self.events):,} scanned  |  "
            f"{len(self.visible_events):,} matched  |  {result.description}"
        )

    def refresh_display(self) -> None:
        table = self.query_one("#results", DataTable)
        table.clear()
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
        if event.row_key is None:
            return
        try:
            event_id = int(str(event.row_key.value))
            self.selected_event = next(e for e in self.visible_events if e.event_id == event_id)
            self.update_inspector()
        except (ValueError, StopIteration):
            return

    def update_inspector(self) -> None:
        selected = self.query_one("#selected", Static)
        context = self.query_one("#context", Static)
        event = self.selected_event
        if event is None:
            selected.update("  [#2DD4BF]SELECTED EVENT[/]\n\n  No matching event.")
            context.update("  [#E879F9]CONTEXT[/]\n\n  No context available.")
            return
        fields = event.fields
        extracted = []
        for key, values in fields.items():
            if values:
                extracted.append(f"  {key}: {', '.join(values[:5])}")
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
    args = parser.parse_args()
    LogScopeApp(initial_file=args.file).run()

import json
import asyncio

from textual import events
from textual.widgets import DataTable, Input, Static

from logscope.app import HelpScreen, LogScopeApp, main

SAMPLE = (
    "2026-12-01T08:00:00Z INFO ok from 192.168.1.5\n"
    "2026-12-01T08:01:00Z ERROR failed login\n"
    "2026-12-01T07:59:00Z WARNING failed check\n"
    "2026-12-01T08:02:00Z ERROR failed again\n"
)


def make_app(tmp_path):
    log_path = tmp_path / "sample.log"
    log_path.write_text(SAMPLE)
    return LogScopeApp(initial_file=str(log_path))


async def submit(app, pilot, text):
    inp = app.query_one("#query", Input)
    inp.value = text
    inp.focus()
    await pilot.pause()
    await pilot.press("enter")
    await pilot.pause()
    return inp


def column_labels(app):
    table = app.query_one("#results", DataTable)
    return [str(column.label) for column in table.columns.values()]


def test_manual_sort_syncs_indicator(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await submit(app, pilot, "logs | sort line_number desc")
            await pilot.pause()
            assert [e.line_number for e in app.visible_events] == [4, 3, 2, 1]
            assert app._sort_field == "line_number"
            assert app._sort_desc is True
            assert "# ▼" in column_labels(app)
    asyncio.run(run())


def test_header_click_sorts_and_toggles(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            inp = app.query_one("#query", Input)
            await pilot.click("#results", offset=(30, 0))
            await pilot.pause()
            assert app._sort_field == "level"
            assert inp.value == "logs | sort level asc"
            assert "LEVEL ▲" in column_labels(app)
            assert app.visible_events[0].level == "INFO"

            await pilot.click("#results", offset=(30, 0))
            await pilot.pause()
            assert inp.value == "logs | sort level desc"
            assert "LEVEL ▼" in column_labels(app)
            assert app.visible_events[0].level == "ERROR"
    asyncio.run(run())


def test_group_by_rendering(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await submit(app, pilot, "logs | group_by level | sort count desc")
            await pilot.pause()
            assert app.result_rows == [["ERROR", "2"], ["INFO", "1"], ["WARNING", "1"]]
            table = app.query_one("#results", DataTable)
            assert table.row_count == 3
            assert "count ▼" in column_labels(app)
    asyncio.run(run())


def test_history_recall_up_down(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            inp = await submit(app, pilot, 'logs | contains "failed"')
            draft = "logs | sort line_number asc"
            inp.value = draft
            inp.focus()
            await pilot.pause()
            await pilot.press("up")
            await pilot.pause()
            assert inp.value == 'logs | contains "failed"'
            await pilot.press("down")
            await pilot.pause()
            assert inp.value == draft
    asyncio.run(run())


def test_help_overlay_f1_and_escape(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.press("f1")
            await pilot.pause()
            assert isinstance(app.screen, HelpScreen)
            assert app.query_one("#help-text") is not None
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, HelpScreen)
    asyncio.run(run())


def test_ctrl_c_copies_selected_line_without_quitting(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert app.clipboard.startswith("2026-12-01T08:00:00Z INFO ok")
            assert not isinstance(app.screen, HelpScreen)
    asyncio.run(run())


def test_paste_action_pastes_clipboard_and_focuses_query(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            app.copy_to_clipboard("logs | tail 1")
            inp = app.query_one("#query", Input)
            inp.value = ""
            table = app.query_one("#results", DataTable)
            table.focus()
            await pilot.pause()
            await pilot.press("ctrl+v")
            await pilot.pause()
            assert inp.value == "logs | tail 1"
            assert getattr(app.focused, "id", None) == "query"
    asyncio.run(run())


def test_input_selection_copy(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            inp = app.query_one("#query", Input)
            inp.value = 'logs | contains "failed"'
            inp.focus()
            await pilot.pause()
            inp.selection = (0, 5)
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert app.clipboard == "logs "
    asyncio.run(run())


def test_external_paste_focuses_query(tmp_path):
    async def run():
        app = make_app(tmp_path)
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            inp = app.query_one("#query", Input)
            inp.value = ""
            table = app.query_one("#results", DataTable)
            table.focus()
            await pilot.pause()
            # Driver-originated pastes enter via App.on_event; post the same way.
            app.post_message(events.Paste("logs | tail 1"))
            await pilot.pause()
            await pilot.pause()
            assert inp.value == "logs | tail 1"
            assert getattr(app.focused, "id", None) == "query"
    asyncio.run(run())


def test_profile_commands_suppress_and_date_order(tmp_path):
    async def run():
        log = tmp_path / "custom.log"
        log.write_text(
            "2026-12-01T08:00:00Z INFO visited example.com\n"
            "2026-12-01T08:01:00Z INFO visited other.org\n"
        )
        app = LogScopeApp(initial_file=str(log))
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await submit(app, pilot, ":suppress domains example.com")
            await pilot.pause()
            assert app._profile is not None
            assert app._profile.suppressions.get("domains") == {"example.com"}
            for event in app.events:
                assert "example.com" not in event.fields.get("domains", [])
            sidecar = tmp_path / "custom.log.logscope.json"
            assert sidecar.is_file()
            assert json.loads(sidecar.read_text())["suppressions"] == {"domains": ["example.com"]}

            await submit(app, pilot, ":date_order DMY")
            await pilot.pause()
            assert app._profile.date_order == "DMY"
            assert json.loads(sidecar.read_text())["date_order"] == "DMY"

            await submit(app, pilot, ":profile")
            await pilot.pause()
            status = app.query_one("#status", Static)
            assert "date_order=DMY" in repr(status.render())
    asyncio.run(run())


def test_config_gen_cli(tmp_path, monkeypatch):
    import sys

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["logscope", "--config-gen"])
    main()
    generated = tmp_path / "logscope.json"
    assert generated.is_file()
    assert json.loads(generated.read_text())["extra_patterns"] == {}
    try:
        main()
        assert False, "expected SystemExit on existing config"
    except SystemExit as exc:
        assert exc.code == 2


def test_large_file_loads_in_worker(tmp_path, monkeypatch):
    import logscope.app as app_module

    monkeypatch.setattr(app_module, "ASYNC_LOAD_MIN_BYTES", 1)
    lines = SAMPLE.splitlines(keepends=True)
    log_path = tmp_path / "big.log"
    log_path.write_text("".join(lines * 50))
    app = LogScopeApp(initial_file=str(log_path))

    async def run():
        async with app.run_test(size=(140, 45)) as pilot:
            for _ in range(200):
                await pilot.pause(0.02)
                if not app._loading:
                    break
            assert not app._loading
            assert len(app.events) == len(lines) * 50
            assert app.visible_events == app.events

    asyncio.run(run())

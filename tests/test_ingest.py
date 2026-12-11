import json
from datetime import datetime

from logscope.ingest import (
    load_events,
    load_events_chunked,
    load_events_parallel,
    load_events_with_profile,
)


def test_syslog_year_rollover(tmp_path):
    log = tmp_path / "syslog.log"
    log.write_text("Dec 31 23:59:00 host app: old year\nJan  1 00:01:00 host app: new year\n")
    events, profile = load_events_with_profile(log)
    base_year = datetime.fromtimestamp(log.stat().st_mtime).year
    assert profile.reference_year == base_year
    assert events[0].timestamp == f"{base_year}-12-31 23:59:00"
    assert events[1].timestamp == f"{base_year + 1}-01-01 00:01:00"


def test_saved_profile_suppression_applies_on_load(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("INFO visited example.com and other.org\n")
    (tmp_path / "app.log.logscope.json").write_text(
        json.dumps({"suppressions": {"domains": ["example.com"]}})
    )
    events = load_events(log)
    assert events[0].fields["domains"] == ["other.org"]


def test_date_order_voting_from_file(tmp_path):
    log = tmp_path / "dates.log"
    log.write_text("13/01/2026 10:00:00 INFO a\n02/01/2026 10:00:00 INFO b\n")
    _, profile = load_events_with_profile(log)
    assert profile.date_order == "DMY"


def test_template_profile_applied_on_load(tmp_path):
    log = tmp_path / "custom.log"
    log.write_text(
        "2026.12.01 event NOTICE peer=10.0.0.1 session opened\n"
        "2026.12.01 event NOTICE peer=10.0.0.2 session opened\n"
        "2026.12.01 event NOTICE peer=10.0.0.3 session closed\n"
        "2026.12.01 event NOTICE peer=10.0.0.4 session opened\n"
    )
    events, profile = load_events_with_profile(log)
    assert profile.position_hints
    assert events[0].timestamp == "2026.12.01"
    assert events[0].field_meta.get("timestamps") == "template"


def test_cwd_config_applies_as_base_layer(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "logscope.json").write_text(json.dumps({
        "date_order": "DMY",
        "suppressions": {"domains": ["example.com"]},
    }))
    log = tmp_path / "app.log"
    log.write_text("INFO visited example.com and other.org\n13/01/2026 INFO dated\n")
    events, profile = load_events_with_profile(log)
    assert profile.date_order == "DMY"
    assert events[0].fields["domains"] == ["other.org"]


def test_chunked_load_matches_bulk_load(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text(
        "2026-12-01T08:00:00Z INFO ok from 192.168.1.5\n"
        "2026-12-01T08:01:00Z ERROR failed login\n"
        "2026-12-01T07:59:00Z WARNING failed check\n"
        "2026-12-01T08:02:00Z ERROR failed again\n"
    )
    chunked, _ = load_events_chunked(log, chunk_size=2)
    bulk, _ = load_events_with_profile(log)
    assert [event.event_id for event in chunked] == [event.event_id for event in bulk]
    for left, right in zip(chunked, bulk):
        assert (left.raw, left.timestamp, left.level) == (
            right.raw,
            right.timestamp,
            right.level,
        )
        assert left.fields == right.fields
        assert left.field_meta == right.field_meta


def test_chunked_progress_reaches_total(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text(
        "".join(f"2026-12-01T08:00:{i % 60:02d}Z INFO line {i}\n" for i in range(100))
    )
    seen = []
    events, _ = load_events_chunked(
        log, chunk_size=10, progress=lambda done, total: seen.append((done, total))
    )
    assert len(events) == 100
    assert seen[0] == (10, 100)
    assert seen[-1] == (100, 100)


def test_parallel_load_matches_bulk_load(tmp_path):
    log = tmp_path / "sample.log"
    lines = [
        "2026-12-01T08:00:00Z INFO ok from 192.168.1.5",
        "2026-12-01T08:01:00Z ERROR failed login from 10.0.0.2",
        "2026-12-01T07:59:00Z WARNING slow check",
        "2026-12-01T08:02:00Z ERROR failed again",
    ]
    log.write_text("".join(line + "\n" for line in lines for _ in range(20)))
    parallel, _ = load_events_parallel(log, workers=2, chunk_size=37)
    bulk, _ = load_events_with_profile(log)
    assert [event.event_id for event in parallel] == [event.event_id for event in bulk]
    for left, right in zip(parallel, bulk):
        assert (left.raw, left.timestamp, left.level, left.fields, left.field_meta) == (
            right.raw,
            right.timestamp,
            right.level,
            right.fields,
            right.field_meta,
        )


def test_parallel_with_one_worker_falls_back_to_chunked(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text("".join(f"2026-12-01T08:00:00Z INFO line {i}\n" for i in range(50)))
    parallel, _ = load_events_parallel(log, workers=1)
    bulk, _ = load_events_with_profile(log)
    assert [event.event_id for event in parallel] == [event.event_id for event in bulk]


def test_parallel_can_omit_field_meta(tmp_path):
    log = tmp_path / "sample.log"
    lines = [
        "2026-12-01T08:00:00Z INFO ok from 192.168.1.5",
        "2026-12-01T08:01:00Z ERROR failed login from 10.0.0.2",
        "2026-12-01T07:59:00Z WARNING slow check",
        "2026-12-01T08:02:00Z ERROR failed again",
    ]
    log.write_text("".join(line + "\n" for line in lines for _ in range(20)))
    compact, _ = load_events_parallel(log, workers=2, chunk_size=37, store_meta=False)
    bulk, _ = load_events_with_profile(log)
    assert all(event.field_meta == {} for event in compact)
    for left, right in zip(compact, bulk):
        assert left.fields == right.fields
        assert left.timestamp == right.timestamp
        assert left.level == right.level

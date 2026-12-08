import json
from datetime import datetime

from logscope.ingest import load_events, load_events_with_profile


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

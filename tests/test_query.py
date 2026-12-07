from logscope.models import LogEvent
from logscope.query import execute_query, QueryError

def make_events():
    return [
        LogEvent(1, "a.log", 1, "INFO successful login from 192.0.2.1", "08:00:00", "INFO",
                 {"ip_addresses": ["192.0.2.1"]}),
        LogEvent(2, "a.log", 2, "WARNING failed login from 192.0.2.2", "08:01:00", "WARNING",
                 {"ip_addresses": ["192.0.2.2"]}),
        LogEvent(3, "a.log", 3, "ERROR failed login from 192.0.2.2", "08:02:00", "ERROR",
                 {"ip_addresses": ["192.0.2.2"]}),
    ]

def test_contains_pipeline():
    result = execute_query(make_events(), 'logs | contains "failed"')
    assert [e.line_number for e in result.events] == [2, 3]

def test_filter_pipeline():
    result = execute_query(make_events(), 'logs | filter level = "ERROR"')
    assert [e.line_number for e in result.events] == [3]

def test_regex_pipeline():
    result = execute_query(make_events(), r'logs | regex "192\\.0\\.2\\.2"')
    assert [e.line_number for e in result.events] == [2, 3]

def test_invalid_stage():
    try:
        execute_query(make_events(), "logs | explode")
    except QueryError:
        assert True
    else:
        assert False


def make_rich_events():
    return [
        LogEvent(1, "a.log", 1, "INFO ok from 192.0.2.1", "2026-12-01T08:00:00Z", "INFO",
                 {"ip_addresses": ["192.0.2.1"], "http_status_codes": ["200"]}),
        LogEvent(2, "a.log", 2, "WARNING failed login", "2026-12-01T08:01:00Z", "WARNING",
                 {"ip_addresses": ["192.0.2.2"], "http_status_codes": ["403"]}),
        LogEvent(3, "a.log", 3, "ERROR failed login", "2026-12-01T08:02:00Z", "ERROR",
                 {"ip_addresses": ["192.0.2.2"], "http_status_codes": ["500"]}),
        LogEvent(10, "a.log", 10, "ERROR later failedness", None, "ERROR",
                 {"ip_addresses": ["192.0.2.3"], "http_status_codes": ["503"]}),
        LogEvent(11, "a.log", 11, "DEBUG trace", None, "DEBUG", {}),
    ]

def lines(result):
    return [e.line_number for e in result.events]

def test_sort_line_number_is_numeric():
    assert lines(execute_query(make_rich_events(), "logs | sort line_number asc")) == [1, 2, 3, 10, 11]
    assert lines(execute_query(make_rich_events(), "logs | sort line_number desc")) == [11, 10, 3, 2, 1]

def test_sort_level_uses_severity_rank():
    result = execute_query(make_rich_events(), "logs | sort level asc")
    assert [e.level for e in result.events] == ["DEBUG", "INFO", "WARNING", "ERROR", "ERROR"]

def test_sort_multi_key():
    result = execute_query(make_rich_events(), "logs | sort level desc, line_number asc")
    assert lines(result) == [3, 10, 2, 1, 11]

def test_sort_timestamp_missing_last_both_directions():
    asc = execute_query(make_rich_events(), "logs | sort timestamp asc")
    desc = execute_query(make_rich_events(), "logs | sort timestamp desc")
    assert lines(asc) == [1, 2, 3, 10, 11]
    assert lines(desc) == [3, 2, 1, 10, 11]

def test_filter_numeric_and_between():
    assert lines(execute_query(make_rich_events(), 'logs | filter http_status_codes >= 500')) == [3, 10]
    assert lines(execute_query(make_rich_events(), "logs | filter line_number between 2 10")) == [2, 3, 10]
    assert lines(execute_query(make_rich_events(), 'logs | filter level >= "ERROR"')) == [3, 10]

def test_filter_timestamp_comparison():
    result = execute_query(make_rich_events(), 'logs | filter timestamp >= "2026-12-01T08:01:00Z"')
    assert lines(result) == [2, 3]

def test_filter_in_exists_empty():
    assert lines(execute_query(make_rich_events(), "logs | filter level in (ERROR, WARNING)")) == [2, 3, 10]
    assert lines(execute_query(make_rich_events(), "logs | filter ip_addresses exists")) == [1, 2, 3, 10]
    assert lines(execute_query(make_rich_events(), "logs | filter ip_addresses empty")) == [11]

def test_filter_list_any_and_not_equal():
    result = execute_query(make_rich_events(), 'logs | filter ip_addresses = "192.0.2.2"')
    assert lines(result) == [2, 3]
    result = execute_query(make_rich_events(), 'logs | filter ip_addresses != "192.0.2.2"')
    assert lines(result) == [1, 10, 11]

def test_filter_matches_operator():
    result = execute_query(make_rich_events(), 'logs | filter message matches "log.n"')
    assert lines(result) == [2, 3]

def test_exclude_and_not_contains():
    assert lines(execute_query(make_rich_events(), 'logs | exclude level = "DEBUG"')) == [1, 2, 3, 10]
    assert lines(execute_query(make_rich_events(), 'logs | not_contains "failed"')) == [1, 11]

def test_word_boundary_search():
    assert lines(execute_query(make_rich_events(), 'logs | word "failed"')) == [2, 3]

def test_regex_case_sensitive_opt_out():
    assert lines(execute_query(make_rich_events(), 'logs | regex "FAILED"')) == [2, 3, 10]
    assert lines(execute_query(make_rich_events(), 'logs | regex "FAILED" case_sensitive')) == []

def test_pagination_and_ordering_transforms():
    assert lines(execute_query(make_rich_events(), "logs | offset 1 | limit 2")) == [2, 3]
    assert lines(execute_query(make_rich_events(), "logs | tail 2")) == [10, 11]
    assert lines(execute_query(make_rich_events(), "logs | tail 0")) == []
    assert lines(execute_query(make_rich_events(), "logs | reverse")) == [11, 10, 3, 2, 1]

def test_unique_by_field():
    result = execute_query(make_rich_events(), "logs | unique ip_addresses")
    assert lines(result) == [1, 2, 10, 11]

def test_group_by_level():
    result = execute_query(make_rich_events(), "logs | group_by level")
    assert result.columns == ["level", "count"]
    assert result.rows == [["INFO", "1"], ["WARNING", "1"], ["ERROR", "2"], ["DEBUG", "1"]]

def test_group_by_ip_sort_count_desc():
    result = execute_query(make_rich_events(), "logs | group_by ip_addresses | sort count desc")
    assert result.rows[0] == ["192.0.2.2", "2"]
    assert ["192.0.2.1", "1"] in result.rows

def test_unknown_field_raises():
    for query in ['logs | filter nope = "x"', "logs | sort nope", "logs | unique nope"]:
        try:
            execute_query(make_rich_events(), query)
            assert False, query
        except QueryError as exc:
            assert "Unknown field" in str(exc)

def test_stage_after_group_by_raises():
    try:
        execute_query(make_rich_events(), 'logs | group_by level | contains "x"')
        assert False
    except QueryError as exc:
        assert "cannot follow group_by" in str(exc)


def test_sort_timestamp_mixed_formats():
    events = [
        LogEvent(1, "a.log", 1, "INFO rfc", "Mon, 01 Dec 2026 07:00:00 GMT", "INFO", {}),
        LogEvent(2, "a.log", 2, "INFO iso", "2026-12-01T08:00:00Z", "INFO", {}),
    ]
    result = execute_query(events, "logs | sort timestamp asc")
    assert lines(result) == [1, 2]


def test_date_order_dmy_sort():
    events = [
        LogEvent(1, "a.log", 1, "INFO a", "01/12/2026 08:00:00", "INFO", {}),
        LogEvent(2, "a.log", 2, "INFO b", "12/01/2026 08:00:00", "INFO", {}),
    ]
    assert lines(execute_query(events, "logs | sort timestamp asc", date_order="DMY")) == [2, 1]
    assert lines(execute_query(events, "logs | sort timestamp asc", date_order="MDY")) == [1, 2]

def test_reference_year_syslog_sort():
    events = [
        LogEvent(1, "a.log", 1, "INFO dec", "Dec  1 08:00:00", "INFO", {}),
        LogEvent(2, "a.log", 2, "INFO jun", "2026-06-01T08:00:00Z", "INFO", {}),
    ]
    result = execute_query(events, "logs | sort timestamp asc", reference_year=2026)
    assert lines(result) == [2, 1]

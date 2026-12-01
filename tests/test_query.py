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

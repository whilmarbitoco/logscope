from logscope.extractors import extract_fields

def test_extracts_common_indicators():
    timestamp, level, fields = extract_fields(
        "2026-12-01T08:30:00Z WARNING login from 192.0.2.10 https://example.com/a admin@example.com"
    )
    assert timestamp == "2026-12-01T08:30:00Z"
    assert level == "WARNING"
    assert "192.0.2.10" in fields["ip_addresses"]
    assert "https://example.com/a" in fields["urls"]
    assert "admin@example.com" in fields["emails"]

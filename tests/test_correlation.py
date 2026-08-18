from sdet_log_analyzer.analyzers import correlate_records
from sdet_log_analyzer.models import LogRecord


def test_correlate_records_matches_trace_id():
    records = [
        LogRecord(raw="a", timestamp="2026-01-01 00:00:01", trace_id="abc", service="auth"),
        LogRecord(raw="b", timestamp="2026-01-01 00:00:02", trace_id="xyz", service="cart"),
        LogRecord(raw="c", timestamp="2026-01-01 00:00:03", trace_id="abc", service="payment"),
    ]

    matches = correlate_records(records, "abc")
    assert len(matches) == 2
    assert [r.service for r in matches] == ["auth", "payment"]

from sdet_log_analyzer.analyzers import build_summary
from sdet_log_analyzer.models import LogRecord


def test_summary_counts_levels_and_services():
    records = [
        LogRecord(raw="1", level="INFO", service="auth"),
        LogRecord(raw="2", level="ERROR", service="payment"),
        LogRecord(raw="3", level="ERROR", service="payment"),
    ]

    summary = build_summary(records)

    assert summary["total_records"] == 3
    assert summary["levels"]["ERROR"] == 2
    assert summary["services"]["payment"] == 2

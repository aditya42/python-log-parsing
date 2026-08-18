from sdet_log_analyzer.parsers import ApplicationLogParser


def test_application_parser_extracts_fields():
    parser = ApplicationLogParser()
    record = parser.parse_line(
        "2026-08-13 10:01:03 ERROR [payment] traceId=abc123 Payment authorization failed"
    )

    assert record is not None
    assert record.level == "ERROR"
    assert record.service == "payment"
    assert record.trace_id == "abc123"
    assert "Payment authorization failed" in record.message

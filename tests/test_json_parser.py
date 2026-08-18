from sdet_log_analyzer.parsers import JsonLogParser


def test_json_parser_extracts_http_fields():
    parser = JsonLogParser()
    record = parser.parse_line(
        '{"timestamp":"2026-08-13T10:00:00Z","level":"ERROR",'
        '"service":"checkout","traceId":"abc","status":500,'
        '"method":"POST","endpoint":"/orders","message":"failed"}'
    )

    assert record is not None
    assert record.level == "ERROR"
    assert record.status_code == 500
    assert record.http_method == "POST"
    assert record.endpoint == "/orders"

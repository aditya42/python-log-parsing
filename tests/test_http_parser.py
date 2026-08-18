from sdet_log_analyzer.parsers import HttpAccessLogParser


def test_http_parser_classifies_5xx_as_error():
    parser = HttpAccessLogParser()
    record = parser.parse_line(
        '10.0.0.8 - - [13/Aug/2026:10:01:03 +0000] '
        '"POST /api/payment HTTP/1.1" 500 384'
    )

    assert record is not None
    assert record.status_code == 500
    assert record.level == "ERROR"
    assert record.endpoint == "/api/payment"

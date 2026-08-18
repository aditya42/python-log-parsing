from sdet_log_analyzer.security import find_sensitive_data, sanitize_text


def test_sanitizer_redacts_sensitive_values():
    source = (
        "email=qa.user@example.com "
        "password=Secret123 "
        "Authorization: Bearer abcdefghijklmnopqrstuv"
    )

    result = sanitize_text(source)

    assert "qa.user@example.com" not in result
    assert "Secret123" not in result
    assert "abcdefghijklmnopqrstuv" not in result
    assert "[REDACTED" in result


def test_sensitive_data_scanner_finds_email():
    findings = find_sensitive_data("Contact qa.user@example.com")
    assert any(item["type"] == "EMAIL" for item in findings)

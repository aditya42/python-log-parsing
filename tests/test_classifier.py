from sdet_log_analyzer.analyzers import FailureClassifier


def test_timeout_classification():
    classifier = FailureClassifier()
    assert classifier.classify_text("locator.click: TimeoutException") == "TIMEOUT"


def test_authentication_classification():
    classifier = FailureClassifier()
    assert classifier.classify_text("401 Unauthorized invalid token") == "AUTHENTICATION"


def test_unknown_classification():
    classifier = FailureClassifier()
    assert classifier.classify_text("normal informational line") == "UNKNOWN"

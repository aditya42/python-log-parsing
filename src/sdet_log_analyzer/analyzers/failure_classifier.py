from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from sdet_log_analyzer.models import LogRecord


DEFAULT_RULES = {
    "TIMEOUT": ["TimeoutException", "timed out", "waiting for locator"],
    "AUTOMATION_DEFECT": [
        "NoSuchElementException",
        "StaleElementReferenceException",
        "strict mode violation",
        "ElementClickInterceptedException",
    ],
    "AUTHENTICATION": [
        "Unauthorized",
        "invalid token",
        "expired token",
        "authentication failed",
    ],
    "TEST_DATA": ["test data", "user not found", "duplicate test user"],
    "NETWORK": ["ECONNRESET", "ENOTFOUND", "connection refused", "socket hang up"],
    "DEPENDENCY_FAILURE": ["502", "503", "504", "upstream", "dependency unavailable"],
    "APPLICATION_DEFECT": [
        "NullPointerException",
        "Internal Server Error",
        "application error",
        "Payment authorization failed",
    ],
    "ENVIRONMENT": [
        "browser failed to launch",
        "disk full",
        "out of memory",
        "environment unavailable",
    ],
}


class FailureClassifier:
    def __init__(self, rules_path: str | Path | None = None):
        self.rules = DEFAULT_RULES
        if rules_path:
            path = Path(rules_path)
            if path.exists():
                payload = json.loads(path.read_text(encoding="utf-8"))
                self.rules = payload.get("classifications", DEFAULT_RULES)

    def classify_text(self, text: str) -> str:
        lowered = text.lower()
        scores: Counter[str] = Counter()

        for category, patterns in self.rules.items():
            for pattern in patterns:
                if str(pattern).lower() in lowered:
                    scores[category] += 1

        if not scores:
            if any(code in lowered for code in ("500", "501", "505")):
                return "APPLICATION_DEFECT"
            return "UNKNOWN"

        return scores.most_common(1)[0][0]

    def classify_records(self, records: list[LogRecord]) -> dict:
        text = "\n".join(record.raw for record in records)
        category = self.classify_text(text)

        category_counts: Counter[str] = Counter()
        for record in records:
            per_record = self.classify_text(record.raw)
            if per_record != "UNKNOWN":
                category_counts[per_record] += 1

        return {
            "primary_classification": category,
            "classification_counts": dict(category_counts.most_common()),
        }

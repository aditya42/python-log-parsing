from __future__ import annotations

import re

from sdet_log_analyzer.models import LogRecord

ERROR_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bERROR\b",
        r"\bFATAL\b",
        r"\bCRITICAL\b",
        r"\bException\b",
        r"\bTraceback\b",
        r"\bAssertionError\b",
        r"\bCaused by\b",
        r"\b5\d{2}\b",
    )
]


def extract_errors(records: list[LogRecord]) -> list[LogRecord]:
    matches: list[LogRecord] = []
    for record in records:
        if record.level in {"ERROR", "FATAL", "CRITICAL"}:
            matches.append(record)
            continue

        searchable = f"{record.message or ''} {record.raw}"
        if any(pattern.search(searchable) for pattern in ERROR_PATTERNS):
            matches.append(record)

    return matches

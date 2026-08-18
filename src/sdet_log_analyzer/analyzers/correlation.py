from __future__ import annotations

from sdet_log_analyzer.models import LogRecord


def correlate_records(records: list[LogRecord], trace_id: str) -> list[LogRecord]:
    target = trace_id.strip().lower()
    matches = [
        record
        for record in records
        if record.trace_id and record.trace_id.lower() == target
    ]

    return sorted(matches, key=lambda r: r.timestamp or "")

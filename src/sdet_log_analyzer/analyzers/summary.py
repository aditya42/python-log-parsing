from __future__ import annotations

from collections import Counter

from sdet_log_analyzer.models import LogRecord


def build_summary(records: list[LogRecord]) -> dict:
    levels = Counter((record.level or "UNKNOWN") for record in records)
    services = Counter((record.service or "UNKNOWN") for record in records)
    statuses = Counter(
        str(record.status_code)
        for record in records
        if record.status_code is not None
    )
    trace_ids = {record.trace_id for record in records if record.trace_id}

    return {
        "total_records": len(records),
        "levels": dict(levels.most_common()),
        "services": dict(services.most_common()),
        "http_statuses": dict(statuses.most_common()),
        "unique_trace_ids": len(trace_ids),
    }

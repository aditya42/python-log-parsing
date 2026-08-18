from __future__ import annotations

import re

from sdet_log_analyzer.models import LogRecord
from sdet_log_analyzer.parsers.base import BaseParser


class ApplicationLogParser(BaseParser):
    """Parser for common timestamp + level + optional service application logs."""

    MAIN_PATTERN = re.compile(
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+"
        r"(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\s*"
        r"(?:\[(?P<service>[^\]]+)\])?\s*"
        r"(?P<message>.*)$",
        re.IGNORECASE,
    )
    TRACE_PATTERN = re.compile(
        r"(?:trace[_-]?id|correlation[_-]?id|request[_-]?id)\s*[=:]\s*([A-Za-z0-9._-]+)",
        re.IGNORECASE,
    )

    def parse_line(self, line: str) -> LogRecord | None:
        if not line.strip():
            return None

        match = self.MAIN_PATTERN.match(line)
        if not match:
            return LogRecord(raw=line, message=line)

        message = match.group("message").strip()
        trace_match = self.TRACE_PATTERN.search(message)

        level = match.group("level").upper()
        if level == "WARNING":
            level = "WARN"

        return LogRecord(
            raw=line,
            timestamp=match.group("timestamp"),
            level=level,
            service=(match.group("service") or None),
            message=message,
            trace_id=trace_match.group(1) if trace_match else None,
        )

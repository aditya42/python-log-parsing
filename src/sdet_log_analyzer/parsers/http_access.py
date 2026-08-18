from __future__ import annotations

import re

from sdet_log_analyzer.models import LogRecord
from sdet_log_analyzer.parsers.base import BaseParser


class HttpAccessLogParser(BaseParser):
    """Parser for Apache/Nginx combined-style access logs."""

    PATTERN = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<endpoint>\S+)(?:\s+HTTP/\d(?:\.\d)?)?"\s+'
        r'(?P<status>\d{3})\s+(?P<size>\S+)'
    )

    def parse_line(self, line: str) -> LogRecord | None:
        if not line.strip():
            return None

        match = self.PATTERN.search(line)
        if not match:
            return LogRecord(raw=line, message=line)

        status = int(match.group("status"))
        if status >= 500:
            level = "ERROR"
        elif status >= 400:
            level = "WARN"
        else:
            level = "INFO"

        endpoint = match.group("endpoint")
        method = match.group("method")

        return LogRecord(
            raw=line,
            timestamp=match.group("timestamp"),
            level=level,
            service="http",
            message=f"{method} {endpoint} -> {status}",
            http_method=method,
            endpoint=endpoint,
            status_code=status,
            metadata={"ip": match.group("ip"), "size": match.group("size")},
        )

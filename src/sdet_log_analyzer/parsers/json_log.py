from __future__ import annotations

import json

from sdet_log_analyzer.models import LogRecord
from sdet_log_analyzer.parsers.base import BaseParser


class JsonLogParser(BaseParser):
    """Parser for newline-delimited JSON logs."""

    def parse_line(self, line: str) -> LogRecord | None:
        if not line.strip():
            return None

        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            return LogRecord(raw=line, message=line)

        if not isinstance(payload, dict):
            return LogRecord(raw=line, message=str(payload), metadata={"value": payload})

        timestamp = (
            payload.get("timestamp")
            or payload.get("@timestamp")
            or payload.get("time")
        )
        level = payload.get("level") or payload.get("severity") or payload.get("logLevel")
        service = (
            payload.get("service")
            or payload.get("serviceName")
            or payload.get("component")
            or payload.get("logger")
        )
        message = payload.get("message") or payload.get("msg") or str(payload)
        trace_id = (
            payload.get("traceId")
            or payload.get("trace_id")
            or payload.get("correlationId")
            or payload.get("correlation_id")
            or payload.get("requestId")
        )
        status = payload.get("status") or payload.get("statusCode")
        method = payload.get("method") or payload.get("httpMethod")
        endpoint = payload.get("endpoint") or payload.get("path") or payload.get("url")

        status_code = None
        if status is not None:
            try:
                status_code = int(status)
            except (TypeError, ValueError):
                pass

        return LogRecord(
            raw=line,
            timestamp=str(timestamp) if timestamp is not None else None,
            level=str(level).upper() if level is not None else None,
            service=str(service) if service is not None else None,
            message=str(message),
            trace_id=str(trace_id) if trace_id is not None else None,
            http_method=str(method).upper() if method is not None else None,
            endpoint=str(endpoint) if endpoint is not None else None,
            status_code=status_code,
            metadata=payload,
        )

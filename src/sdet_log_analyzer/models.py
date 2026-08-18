from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(slots=True)
class LogRecord:
    raw: str
    timestamp: str | None = None
    level: str | None = None
    service: str | None = None
    message: str | None = None
    trace_id: str | None = None
    http_method: str | None = None
    endpoint: str | None = None
    status_code: int | None = None
    metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from sdet_log_analyzer.models import LogRecord


class BaseParser(ABC):
    @abstractmethod
    def parse_line(self, line: str) -> LogRecord | None:
        raise NotImplementedError

    def parse_file(self, path: str | Path) -> list[LogRecord]:
        records: list[LogRecord] = []
        with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                record = self.parse_line(line.rstrip("\n"))
                if record:
                    records.append(record)
        return records

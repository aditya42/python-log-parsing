from __future__ import annotations

import re

PATTERNS = {
    "BEARER_TOKEN": re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    "PASSWORD": re.compile(r"(?i)((?:password|passwd|pwd)\s*[=:]\s*)[^\s,;]+"),
    "API_KEY": re.compile(
        r"(?i)((?:api[_-]?key|apikey|client[_-]?secret)\s*[=:]\s*)[A-Za-z0-9._-]{8,}"
    ),
    "COOKIE": re.compile(r"(?i)((?:cookie|set-cookie)\s*:\s*)[^\r\n]+"),
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}

REPLACEMENTS = {
    "BEARER_TOKEN": r"\1[REDACTED]",
    "PASSWORD": r"\1[REDACTED]",
    "API_KEY": r"\1[REDACTED]",
    "COOKIE": r"\1[REDACTED]",
    "EMAIL": "[REDACTED_EMAIL]",
}


def find_sensitive_data(text: str) -> list[dict]:
    findings: list[dict] = []
    for name, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            findings.append(
                {
                    "type": name,
                    "start": match.start(),
                    "end": match.end(),
                    "preview": match.group(0)[:80],
                }
            )
    return findings


def sanitize_text(text: str) -> str:
    sanitized = text
    for name, pattern in PATTERNS.items():
        sanitized = pattern.sub(REPLACEMENTS[name], sanitized)
    return sanitized

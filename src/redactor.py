from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field


@dataclass
class RedactionFinding:
    category: str
    token: str
    span_start: int
    span_end: int


@dataclass
class RedactionResult:
    sanitized_text: str
    findings: list[RedactionFinding] = field(default_factory=list)
    token_map: dict[str, str] = field(default_factory=dict)

    @property
    def categories_detected(self) -> list[str]:
        return sorted({f.category for f in self.findings})

    @property
    def total_redactions(self) -> int:
        return len(self.findings)


PATTERNS: dict[str, re.Pattern[str]] = {
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "MRN": re.compile(r"\b(?:MRN|PAT)[-_]?\d{6,10}\b", re.IGNORECASE),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "ACCOUNT_NO": re.compile(r"\b(?:ACCT|IBAN|ROUTING)[-_:]?\s*[A-Z0-9]{6,18}\b", re.IGNORECASE),
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
    "API_KEY": re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|gsk_[A-Za-z0-9]{20,})\b"),
}


class PIIRedactor:
    def __init__(self, salt: str | None = None) -> None:
        self.salt = salt or os.getenv("REDACTION_SALT", "dev-local-salt-change-in-prod")

    def _tokenize(self, category: str, raw_value: str) -> str:
        digest = hashlib.sha256(f"{self.salt}:{category}:{raw_value}".encode("utf-8")).hexdigest()[:8]
        return f"[TOKEN_{category}_{digest}]"

    def redact(self, text: str) -> RedactionResult:
        matches: list[tuple[int, int, str, str]] = []

        for category, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                matches.append((match.start(), match.end(), category, match.group(0)))

        # Sort by start offset, then longer span first to handle overlaps cleanly
        matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))

        filtered: list[tuple[int, int, str, str]] = []
        last_end = -1
        for start, end, category, raw in matches:
            if start >= last_end:
                filtered.append((start, end, category, raw))
                last_end = end

        sanitized_parts: list[str] = []
        findings: list[RedactionFinding] = []
        token_map: dict[str, str] = {}
        cursor = 0

        for start, end, category, raw in filtered:
            sanitized_parts.append(text[cursor:start])
            token = self._tokenize(category, raw)
            sanitized_parts.append(token)
            token_map[token] = raw
            findings.append(
                RedactionFinding(
                    category=category,
                    token=token,
                    span_start=start,
                    span_end=end,
                )
            )
            cursor = end

        sanitized_parts.append(text[cursor:])

        return RedactionResult(
            sanitized_text="".join(sanitized_parts),
            findings=findings,
            token_map=token_map,
        )


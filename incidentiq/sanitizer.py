"""Sensitive information redaction and log sanitization utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Tuple


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9\-._~+/]+=*)")
_KNOWN_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_DSN_CREDS_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://)"
    r"([^:/\s]+):([^@\s]+)@"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api_?key|access_?token|refresh_?token|"
    r"auth_?token|client_?secret|private_?key|session_?id|cookie|authorization)"
    r"(\s*[:=]\s*)(['\"]?)([^\s,;\"'\]\}]{4,})\3"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")


@dataclass
class RedactionReport:
    """Tracks redaction counts by sensitive category."""

    counts: Dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def add(self, category: str, count: int = 1) -> None:
        if count > 0:
            self.counts[category] = self.counts.get(category, 0) + count

    def merge(self, other: "RedactionReport") -> None:
        for k, v in other.counts.items():
            self.add(k, v)


def sanitize_text(text: str, mask_ips: bool = False) -> Tuple[str, RedactionReport]:
    """Redact credentials, tokens, PII, and secrets from arbitrary log text.

    Always safe to run prior to UI rendering, local analytics, report export,
    or sending summarized context to an external LLM.
    """
    report = RedactionReport()
    if not text:
        return text, report

    out = text

    out, n = _DSN_CREDS_RE.subn(r"\1[REDACTED_USER]:[REDACTED_PASS]@", out)
    report.add("db_credentials", n)

    out, n = _JWT_RE.subn("[REDACTED_JWT]", out)
    report.add("jwt_tokens", n)

    out, n = _BEARER_RE.subn(r"\1 [REDACTED_TOKEN]", out)
    report.add("auth_headers", n)

    out, n = _KNOWN_KEY_RE.subn("[REDACTED_API_KEY]", out)
    report.add("api_keys", n)

    def _mask_kv(match: re.Match) -> str:
        key, sep, quote, val = match.groups()
        if val.startswith("[REDACTED"):
            return match.group(0)
        report.add("secret_fields", 1)
        return f"{key}{sep}{quote}[REDACTED]{quote}"

    out = _KV_SECRET_RE.sub(_mask_kv, out)

    out, n = _SSN_RE.subn("[REDACTED_SSN]", out)
    report.add("ssn", n)

    def _mask_card(match: re.Match) -> str:
        raw = match.group(0)
        digits = re.sub(r"[^\d]", "", raw)
        if _luhn_valid(digits):
            report.add("payment_cards", 1)
            return f"[REDACTED_CARD_*{digits[-4:]}]"
        return raw

    out = _CARD_CANDIDATE_RE.sub(_mask_card, out)

    out, n = _EMAIL_RE.subn("[REDACTED_EMAIL]", out)
    report.add("emails", n)

    if mask_ips:
        out, n = _IPV4_RE.subn("[REDACTED_IP]", out)
        report.add("ip_addresses", n)

    return out, report

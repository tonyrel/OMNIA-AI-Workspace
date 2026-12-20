"""Secret redaction for logs and error messages."""
from __future__ import annotations

import logging
import re
import threading

REDACTED = "[REDACTED]"

_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}"),            # Anthropic-style
    re.compile(r"sk-or-[A-Za-z0-9_\-]{8,}"),             # OpenRouter-style
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),               # OpenAI-style
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),              # Google API key style
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-~+/]{8,}=*"),
]
_KV = re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd|authorization)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)")

_lock = threading.Lock()
_literals: set[str] = set()


def register_secret(value: str) -> None:
    """Redact this exact string wherever it appears (ignored if shorter than 6 chars)."""
    if value and len(value) >= 6:
        with _lock:
            _literals.add(value)


def clear_registered() -> None:
    with _lock:
        _literals.clear()


def redact(text: str) -> str:
    if not text:
        return text
    with _lock:
        literals = sorted(_literals, key=len, reverse=True)
    for lit in literals:
        text = text.replace(lit, REDACTED)
    for pat in _PATTERNS:
        text = pat.sub(lambda m: (m.group(1) + " " + REDACTED) if m.lastindex and m.group(1).lower() == "bearer" else REDACTED, text)
    return _KV.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


class RedactingFilter(logging.Filter):
    """Attach to handlers or loggers. Redacts the final formatted message and exception text."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        if record.exc_info and record.exc_info[1] is not None and not record.exc_text:
            import traceback
            record.exc_text = redact("".join(traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        return True

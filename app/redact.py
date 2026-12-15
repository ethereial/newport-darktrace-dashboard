"""Strip secrets out of log lines."""

from __future__ import annotations

import logging
import re

_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
_FORM = re.compile(
    r"(?i)(client_secret|access_token|refresh_token|id_token|code)=([^&\s]+)"
)
_JSON = re.compile(
    r'(?i)("?(?:client_secret|access_token|refresh_token|id_token)"?\s*[:=]\s*"?)([^"&\s,}]+)'
)


def redact_text(text: str) -> str:
    text = _BEARER.sub("Bearer [redacted]", text)
    text = _FORM.sub(r"\1=[redacted]", text)
    text = _JSON.sub(r"\1[redacted]", text)
    return text


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_text(item) if isinstance(item, str) else item for item in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                key: redact_text(value) if isinstance(value, str) else value
                for key, value in record.args.items()
            }
        return True


_installed = False


def install_redaction() -> None:
    global _installed
    if _installed:
        return
    _installed = True
    redactor = RedactFilter()
    for name in ("", "uvicorn", "uvicorn.access", "uvicorn.error", "httpx", "httpcore", "app"):
        logging.getLogger(name).addFilter(redactor)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone

NAMESPACE = 'chromium_audit'
_STANDARD = set(logging.LogRecord('', 0, '', 0, '', (), None).__dict__) | {'message', 'asctime', 'taskName'}
_MARK = '_chromium_audit_handler'


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {'ts': datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                   'level': record.levelname, 'logger': record.name, 'msg': record.getMessage()}
        payload.update({k: v for k, v in record.__dict__.items() if k not in _STANDARD})
        if record.exc_info:
            payload['exc'] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str | None = None, json_format: bool = False) -> logging.Logger:
    """Configure only the chromium_audit logger; logs go to stderr (stdout carries MCP stdio)."""
    name = (level or os.environ.get('CHROMIUM_AUDIT_LOG_LEVEL') or 'WARNING').upper()
    resolved = logging.getLevelName(name)
    if not isinstance(resolved, int):
        resolved = logging.WARNING
    use_json = json_format or os.environ.get('CHROMIUM_AUDIT_LOG_FORMAT', '').lower() == 'json'
    logger = logging.getLogger(NAMESPACE)
    for handler in [h for h in logger.handlers if getattr(h, _MARK, False)]:
        logger.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    setattr(handler, _MARK, True)
    handler.setFormatter(JsonFormatter() if use_json else
                         logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s'))
    logger.addHandler(handler)
    logger.setLevel(resolved)
    logger.propagate = False
    return logger

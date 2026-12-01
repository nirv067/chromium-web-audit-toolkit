import io
import json
import logging
import threading
from urllib.request import Request, urlopen

import pytest

from chromium_audit.bridge import Bus, make_server
from chromium_audit.logging_setup import NAMESPACE, configure_logging


@pytest.fixture(autouse=True)
def clean_logger(monkeypatch):
    monkeypatch.delenv('CHROMIUM_AUDIT_LOG_LEVEL', raising=False)
    monkeypatch.delenv('CHROMIUM_AUDIT_LOG_FORMAT', raising=False)
    logger = logging.getLogger(NAMESPACE)
    handlers, level, propagate = list(logger.handlers), logger.level, logger.propagate
    yield logger
    logger.handlers[:] = handlers
    logger.setLevel(level)
    logger.propagate = propagate


def test_default_level_is_warning():
    assert configure_logging().level == logging.WARNING


def test_level_from_env_and_arg_precedence(monkeypatch):
    monkeypatch.setenv('CHROMIUM_AUDIT_LOG_LEVEL', 'debug')
    assert configure_logging().level == logging.DEBUG
    assert configure_logging('error').level == logging.ERROR


def test_invalid_level_falls_back_to_warning():
    assert configure_logging('nonsense').level == logging.WARNING


def test_json_format_parseable_with_extra(capsys):
    configure_logging('INFO', json_format=True)
    logging.getLogger('chromium_audit.test').info('hello', extra={'run_id': 'abc'})
    line = capsys.readouterr().err.strip().splitlines()[-1]
    data = json.loads(line)
    assert {'ts', 'level', 'logger', 'msg'} <= set(data)
    assert data['msg'] == 'hello' and data['run_id'] == 'abc' and data['level'] == 'INFO'


def test_json_format_from_env(monkeypatch, capsys):
    monkeypatch.setenv('CHROMIUM_AUDIT_LOG_FORMAT', 'json')
    configure_logging('INFO')
    logging.getLogger('chromium_audit.test').info('x')
    assert json.loads(capsys.readouterr().err.strip())['msg'] == 'x'


def test_logs_go_to_stderr_not_stdout(capsys):
    configure_logging('INFO')
    logging.getLogger('chromium_audit.test').warning('to-stderr')
    captured = capsys.readouterr()
    assert 'to-stderr' in captured.err
    assert captured.out == ''


def test_idempotent_and_namespace_only():
    configure_logging('INFO')
    configure_logging('INFO', json_format=True)
    logger = logging.getLogger(NAMESPACE)
    assert len(logger.handlers) == 1
    assert logger.propagate is False
    assert not any(getattr(h, '_chromium_audit_handler', False) for h in logging.getLogger().handlers)


def test_bridge_token_never_logged():
    token = 'super-secret-bridge-token-123'
    configure_logging('DEBUG', json_format=True)
    buffer = io.StringIO()
    logging.getLogger(NAMESPACE).addHandler(logging.StreamHandler(buffer))
    server = make_server(token, 0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        headers = {'Host': '127.0.0.1:0', 'Authorization': f'Bearer {token}'}
        with urlopen(Request(f'http://127.0.0.1:{port}/health', headers=headers)):
            pass
        server.bus.call({'type': 'click'}, timeout=0.01)
    finally:
        server.shutdown()
        server.server_close()
    output = buffer.getvalue()
    assert 'bridge server bound' in output and 'command timed out' in output
    assert token not in output
    assert 'Authorization' not in output


def test_bus_timeout_logs_warning():
    configure_logging('WARNING')
    buffer = io.StringIO()
    logging.getLogger(NAMESPACE).addHandler(logging.StreamHandler(buffer))
    Bus().call({'type': 'click'}, timeout=0.001)
    assert 'command timed out' in buffer.getvalue()

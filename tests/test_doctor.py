import json
import logging
import socket

import pytest

from chromium_audit.cli import format_doctor, main


@pytest.fixture
def restore_logger():
    logger = logging.getLogger('chromium_audit')
    handlers, level, propagate = list(logger.handlers), logger.level, logger.propagate
    yield
    logger.handlers[:] = handlers
    logger.setLevel(level)
    logger.propagate = propagate


def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def test_doctor_without_bridge_points_to_bridge_not_doctor(tmp_path, capsys, restore_logger):
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    (state / 'config.json').write_text(json.dumps({'token': 't' * 43, 'port': _free_port()}))
    code = main(['--state-dir', str(state), '--output-dir', str(tmp_path / 'out'), 'doctor'])
    result = json.loads(capsys.readouterr().out)
    assert code == 1
    assert result['code'] == 'bridge_unreachable'
    assert 'doctor' not in result['message']
    assert 'chromium-audit bridge' in result['message']


@pytest.mark.parametrize('result', [
    {'ready': True},
    {'ready': False, 'bridge': {'ok': True}},
    {'ready': False, 'message': 'Local bridge is not running.'},
])
def test_doctor_text_commands_work_outside_a_checkout(result):
    assert 'uv run' not in format_doctor(result)

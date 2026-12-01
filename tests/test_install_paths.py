import json
import logging
import socket
import sys
from pathlib import Path

import pytest

from chromium_audit import install
from chromium_audit.cli import main


def _args(tmp_path):
    return tmp_path / 'state', tmp_path / 'out'


def test_checkout_with_venv_uses_venv_script(tmp_path):
    script = tmp_path / '.venv' / 'bin' / 'chromium-audit'
    script.parent.mkdir(parents=True)
    script.touch()
    cmd = install.get_chromium_audit_command(tmp_path, *_args(tmp_path))
    assert cmd['command'] == str(script.resolve())
    assert cmd['args'][-1] == 'serve'


def test_checkout_without_venv_uses_uv_run(tmp_path):
    (tmp_path / 'pyproject.toml').write_text('[project]\nname = "x"\n')
    cmd = install.get_chromium_audit_command(tmp_path, *_args(tmp_path))
    assert cmd['command'] == 'uv'
    assert cmd['args'][:4] == ['--directory', str(tmp_path.resolve()), 'run', 'chromium-audit']


def test_installed_package_uses_running_environment_script(tmp_path, monkeypatch):
    bindir = tmp_path / 'tool' / 'bin'
    bindir.mkdir(parents=True)
    (bindir / 'chromium-audit').touch()
    monkeypatch.setattr(sys, 'executable', str(bindir / 'python'))
    site = tmp_path / 'lib' / 'python3.12'
    site.mkdir(parents=True)
    cmd = install.get_chromium_audit_command(site, *_args(tmp_path))
    assert cmd['command'] == str(bindir / 'chromium-audit')
    assert cmd['args'] == ['--state-dir', str((tmp_path / 'state').resolve()),
                           '--output-dir', str((tmp_path / 'out').resolve()), 'serve']


def test_installed_package_without_script_uses_module(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, 'executable', str(tmp_path / 'python'))
    cmd = install.get_chromium_audit_command(tmp_path / 'nowhere', *_args(tmp_path))
    assert cmd['command'] == str(tmp_path / 'python')
    assert cmd['args'][:2] == ['-m', 'chromium_audit.cli']


def test_skill_source_prefers_checkout_then_package(tmp_path):
    skill = tmp_path / 'skills' / 'chromium-web-audit' / 'SKILL.md'
    skill.parent.mkdir(parents=True)
    skill.write_text('skill')
    assert install.skill_source(tmp_path) == skill
    packaged = install.skill_source(tmp_path / 'site-packages')
    assert packaged == Path(install.__file__).resolve().parent / 'skills' / 'chromium-web-audit' / 'SKILL.md'


@pytest.fixture
def restore_logger():
    logger = logging.getLogger('chromium_audit')
    handlers, level, propagate = list(logger.handlers), logger.level, logger.propagate
    yield
    logger.handlers[:] = handlers
    logger.setLevel(level)
    logger.propagate = propagate


def test_bridge_reports_port_conflict_without_claiming_to_listen(tmp_path, capsys, restore_logger):
    busy = socket.socket()
    busy.bind(('127.0.0.1', 0))
    busy.listen()
    try:
        state = tmp_path / 'state'
        state.mkdir(mode=0o700)
        (state / 'config.json').write_text(json.dumps({'token': 't' * 43, 'port': busy.getsockname()[1]}))
        code = main(['--state-dir', str(state), '--output-dir', str(tmp_path / 'out'), 'bridge'])
    finally:
        busy.close()
    out = capsys.readouterr().out
    assert code == 1
    assert 'listening' not in out
    assert json.loads(out.strip().splitlines()[-1])['code'] == 'port_conflict'

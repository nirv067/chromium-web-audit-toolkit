import json
import logging
import sys

import pytest

from chromium_audit import install
from chromium_audit.cli import main


@pytest.fixture(autouse=True)
def _restore_logger():
    logger = logging.getLogger('chromium_audit')
    handlers, level, propagate = list(logger.handlers), logger.level, logger.propagate
    yield
    logger.handlers[:] = handlers
    logger.setLevel(level)
    logger.propagate = propagate


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'home'
    h.mkdir()
    monkeypatch.setenv('HOME', str(h))
    monkeypatch.setenv('USERPROFILE', str(h))
    return h


def _install_cursor(tmp_path):
    return install.install_cursor(tmp_path, tmp_path / 's', tmp_path / 'o')


def test_empty_client_config_is_treated_as_new(home, tmp_path):
    cfg = home / '.cursor' / 'mcp.json'
    cfg.parent.mkdir()
    cfg.write_text('  \n')
    _install_cursor(tmp_path)
    assert 'chromium-audit' in json.loads(cfg.read_text())['mcpServers']


def test_malformed_client_config_names_file_and_is_untouched(home, tmp_path):
    cfg = home / '.cursor' / 'mcp.json'
    cfg.parent.mkdir()
    cfg.write_text('{bad')
    with pytest.raises(ValueError, match='mcp.json'):
        _install_cursor(tmp_path)
    assert cfg.read_text() == '{bad'


@pytest.mark.parametrize('content', ['[1]', '{"mcpServers": []}', '{"mcpServers": "x"}'])
def test_wrong_shape_client_config_is_a_clear_error(home, tmp_path, content):
    cfg = home / '.cursor' / 'mcp.json'
    cfg.parent.mkdir()
    cfg.write_text(content)
    with pytest.raises(ValueError):
        _install_cursor(tmp_path)
    assert cfg.read_text() == content


def test_claude_desktop_path_is_platform_specific(home, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.delenv('XDG_CONFIG_HOME', raising=False)
    result = install.install_claude(tmp_path, tmp_path / 's', tmp_path / 'o')
    assert result['mcp_config'] == str(home / '.config' / 'Claude' / 'claude_desktop_config.json')


def test_offline_commands_do_not_create_state(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    spec = tmp_path / 'spec.json'
    assert main(['quickstart', 'https://example.com', '--output', str(spec)]) == 0
    assert main(['preview', str(spec)]) == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == ['spec.json']


def test_tilde_state_dir_is_expanded(home, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(['--state-dir', '~/st', '--output-dir', '~/out', 'runs']) == 0
    assert (home / 'st' / 'config.json').is_file()
    assert not (tmp_path / '~').exists()


def test_corrupt_state_config_is_json_error_not_traceback(tmp_path, capsys):
    state = tmp_path / 'st'
    state.mkdir()
    (state / 'config.json').write_text('{bad')
    assert main(['--state-dir', str(state), '--output-dir', str(tmp_path / 'o'), 'runs']) == 1
    assert json.loads(capsys.readouterr().out)['error'] is True

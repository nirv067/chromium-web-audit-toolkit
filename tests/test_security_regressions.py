import json
from pathlib import Path

import pytest
from PIL import Image
from pydantic import ValidationError

from chromium_audit.browser import cumulative_layout_shift
from chromium_audit.models import Action, AuditSpec, Journey
from chromium_audit.storage import AuditError, clean_url, ensure_network_target, sha256


def test_private_hosts_need_explicit_opt_in():
    for url in ['http://127.0.0.1:8080/', 'http://localhost/', 'http://192.168.1.2/', 'https://dev.test/']:
        with pytest.raises(AuditError, match='allow_private_network'):
            ensure_network_target(url)
        ensure_network_target(url, allow_private=True)


def test_clean_url_redacts_path_tokens_and_query_values():
    result = clean_url('https://app.example/password-reset/AbcDef0123456789XYZ?access_token=abc&view=home')
    assert 'AbcDef0123456789XYZ' not in result
    assert 'access_token=abc' not in result
    assert 'view=home' in result


def test_inspector_never_reads_input_values():
    script = (Path(__file__).parents[1] / 'src/chromium_audit/assets/inspect.js').read_text()
    assert 'e.value' not in script
    assert 'item.valuenow' not in script


def test_run_records_are_stored_outside_shareable_outputs(toolkit):
    engine, _, store = toolkit
    rid = engine.start(AuditSpec(url='https://app.test/', allow_private_network=True))['run_id']
    assert store.runtime_path(rid).is_file()
    assert not (store.directory(rid) / 'run.json').exists()
    assert store.runtime_path(rid).stat().st_mode & 0o077 == 0
    engine.finish(rid)


def test_legacy_output_run_record_migrates_to_private_state(toolkit):
    engine, _, store = toolkit
    rid = 'a' * 32
    old_dir = store.directory(rid)
    old_dir.mkdir(parents=True)
    old_run = {'id': rid, 'status': 'completed', 'spec': {'journeys': []}}
    (old_dir / 'run.json').write_text(json.dumps(old_run))
    assert store.load(rid) == old_run
    assert store.runtime_path(rid).is_file()
    assert not (old_dir / 'run.json').exists()


def test_purge_only_removes_completed_runs(toolkit):
    engine, _, store = toolkit
    rid = engine.start(AuditSpec(url='https://app.test/', allow_private_network=True))['run_id']
    with pytest.raises(AuditError, match='active run'):
        engine.purge(rid)
    engine.finish(rid)
    assert engine.purge(rid) == {'run_id': rid, 'purged': True}
    with pytest.raises(AuditError, match='does not exist'):
        store.load(rid)


def test_unscoped_tab_list_is_rejected_and_scoped_list_works(toolkit):
    engine, _, _ = toolkit
    with pytest.raises(AuditError, match='scope'):
        engine.pages()
    pages = engine.pages(target_url='https://app.test/', allow_private_network=True)
    assert len(pages) == 1
    assert pages[0]['url'].startswith('https://app.test')


def test_form_input_requires_cleanup_even_if_flag_is_false():
    with pytest.raises(ValidationError, match='cleanup'):
        Journey(id='input', title='Input', steps=[Action(action='fill', target='#name', value='test')])


def test_live_form_submit_requires_cleanup_even_if_target_name_is_generic(toolkit):
    engine, browser, store = toolkit
    rid = engine.start(AuditSpec(url='https://app.test/', allow_private_network=True,
                                 journeys=[Journey(id='form', title='Form',
                                                   steps=[Action(action='click', target='#go')])]))['run_id']
    browser.element_info = lambda run, target: {'submit': True, 'inForm': True}
    with pytest.raises(AuditError, match='mutating journey'):
        engine.act(rid, Action(action='click', target='#go'), 'form', 0)
    assert browser.calls == []
    assert store.load(rid)['status'] == 'blocked'
    engine.finish(rid)


def test_private_start_requires_explicit_flag(toolkit):
    engine, _, _ = toolkit
    with pytest.raises(AuditError, match='allow_private_network'):
        engine.start(AuditSpec(url='https://app.test/'))


def test_cwv_ttfb_and_cls_logic():
    assert cumulative_layout_shift([
        {'startTime': 100, 'value': 0.1, 'hadRecentInput': False},
        {'startTime': 800, 'value': 0.2, 'hadRecentInput': False},
        {'startTime': 1100, 'value': 0.4, 'hadRecentInput': False},
        {'startTime': 6000, 'value': 0.3, 'hadRecentInput': False},
        {'startTime': 6500, 'value': 0.9, 'hadRecentInput': True},
    ]) == 0.7
    script = (Path(__file__).parents[1] / 'src/chromium_audit/browser.py').read_text()
    assert 'nav.responseStart - nav.startTime' in script


def test_dimension_mismatch_is_not_resized_or_compared(toolkit):
    engine, _, store = toolkit
    one = engine.start(AuditSpec(url='https://app.test/', allow_private_network=True))['run_id']
    engine.capture(one, label='home')
    engine.finish(one)
    two = engine.start(AuditSpec(url='https://app.test/', allow_private_network=True))['run_id']
    engine.capture(two, label='home')
    run = store.load(two)
    shot = next(e for e in run['evidence'] if e['kind'] == 'screenshot')
    path = store.directory(two) / shot['path']
    Image.new('RGB', (3, 3), 'white').save(path)
    shot['sha256'] = sha256(path.read_bytes())
    store.save(run)
    engine.finish(two)
    result = engine.compare(one, two)
    pair = result['screenshot_pairs'][0]
    assert pair['comparable'] is False
    assert pair['diff_ratio'] is None
    assert not result['visual_regressions']


def test_link_checker_reports_head_405_as_inconclusive(toolkit):
    engine, browser, store = toolkit
    rid = engine.start(AuditSpec(url='https://app.test/', allow_private_network=True))['run_id']
    snapshot = browser.inspect
    browser.inspect = lambda run: {**snapshot(run), 'links': [{'url': 'https://app.test/submit', 'text': 'Submit'}]}
    browser.evaluate = lambda run, expression, timeout=30: {'ok': False, 'status': 405}
    result = engine.check_links(rid)
    assert result['broken'] == 0
    assert result['inconclusive'] == 1
    assert result['results'][0]['result'] == 'inconclusive'
    engine.finish(rid)


def test_network_record_cap_and_command_log_redaction():
    source = (Path(__file__).parents[1] / 'extension/background.js').read_text()
    assert 'MAX_NETWORK_RECORDS = 1000' in source
    assert 'while (net.size > MAX_NETWORK_RECORDS)' in source
    assert "Executing command:', cmd.type, cmd" not in source
    assert "Fetch.requestPaused" in source
    assert "Fetch.failRequest" in source


def test_installer_preserves_valid_toml_and_fails_closed_on_malformed_config(tmp_path):
    from chromium_audit.install import update_codex_toml

    path = tmp_path / 'config.toml'
    path.write_text('[features]\nsearch = true\n')
    update_codex_toml(path, '[mcp_servers.chromium-audit]\ncommand = "chromium-audit"\nargs = ["serve"]\n')
    updated = path.read_text()
    assert '[features]\nsearch = true' in updated
    assert 'mcp_servers.chromium-audit' in updated
    before = '[mcp_servers\ninvalid'
    path.write_text(before)
    with pytest.raises(Exception):
        update_codex_toml(path, '[mcp_servers.chromium-audit]\ncommand = "x"\n')
    assert path.read_text() == before


def test_json_installer_fails_closed_and_preserves_other_keys(tmp_path):
    from chromium_audit.install import update_json_file

    path = tmp_path / 'client.json'
    path.write_text('{"other": {"keep": true}}')
    update_json_file(path, lambda data: {**data, 'mcpServers': {'chromium-audit': {'command': 'x'}}})
    assert json.loads(path.read_text())['other']['keep'] is True
    path.write_text('{invalid')
    with pytest.raises(json.JSONDecodeError):
        update_json_file(path, lambda data: data)
    assert path.read_text() == '{invalid'


def test_codex_installer_is_global_idempotent_and_copies_canonical_skill(tmp_path, monkeypatch):
    import tomllib
    from chromium_audit.install import install_codex

    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    project = Path(__file__).parents[1]
    config = tmp_path / '.codex/config.toml'
    config.parent.mkdir(parents=True)
    config.write_text('[features]\nsearch = true\n')
    install_codex(project, tmp_path / 'state', tmp_path / 'audits')
    first = config.read_text()
    install_codex(project, tmp_path / 'state', tmp_path / 'audits')
    second = config.read_text()
    parsed = tomllib.loads(second)
    assert parsed['features']['search'] is True
    assert parsed['mcp_servers']['chromium-audit']['args'][-1] == 'serve'
    assert second.count('[mcp_servers.chromium-audit]') == 1
    assert first == second
    installed = tmp_path / '.agents/skills/chromium-web-audit/SKILL.md'
    assert installed.read_text() == (project / 'skills/chromium-web-audit/SKILL.md').read_text()

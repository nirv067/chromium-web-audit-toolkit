"""Comprehensive tests for main audit flows and recently-fixed bugs."""
from __future__ import annotations

import os
import time

import pytest
from pydantic import ValidationError

from chromium_audit.bridge import _RateLimiter
from chromium_audit.models import Action, Assertion, AuditSpec, Finding, Journey
from chromium_audit.storage import AuditError, Store, atomic_json, ensure_network_target, sha256

PNG = bytes.fromhex(
    '89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c02'
    '0000000b49444154789c636000020000050001a5f645400000000049454e44ae426082'
)


def start(engine, **kwargs):
    kwargs.setdefault('allow_private_network', True)
    return engine.start(AuditSpec(url='https://app.test/', **kwargs))['run_id']


# ---------------------------------------------------------------------------
# Full audit lifecycle
# ---------------------------------------------------------------------------

def test_full_audit_happy_path(toolkit):
    engine, _, store = toolkit
    rid = start(engine)
    inspect = engine.inspect(rid)
    assert inspect['title'] == 'Fixture'

    capture = engine.capture(rid, label='home')
    snapshot_id = capture['snapshot']['id']

    finding = Finding(
        title='Missing alt text', description='Images lack alt attributes',
        claim_type='observation', severity='high', confidence='high',
        evidence_ids=[snapshot_id],
        expected_result='All images have alt text',
        actual_result='No alt attributes found',
        recommendation='Add alt attributes to all img elements',
        check_key='a11y:image-alt',
    )
    engine.record_finding(rid, finding)

    finished = engine.finish(rid)
    assert finished['status'] == 'completed'

    run = store.load(rid)
    assert len(run['findings']) == 1
    assert len(run['evidence']) >= 1
    assert store.active() is None


# ---------------------------------------------------------------------------
# Purge
# ---------------------------------------------------------------------------

def test_purge_completed_run(toolkit):
    engine, _, store = toolkit
    rid = start(engine)
    engine.finish(rid)

    result = engine.purge(rid)
    assert result['purged'] is True
    assert not store.runtime_path(rid).exists()


def test_purge_active_run_raises(toolkit):
    engine, _, _ = toolkit
    rid = start(engine)
    with pytest.raises(AuditError) as exc:
        engine.purge(rid)
    assert exc.value.code == 'active_run'


# ---------------------------------------------------------------------------
# atomic_json
# ---------------------------------------------------------------------------

def test_atomic_json_leaves_no_tmp_on_success(tmp_path):
    path = tmp_path / 'out.json'
    atomic_json(path, {'key': 'value'})
    assert path.exists()
    leftovers = list(tmp_path.glob('.tmp-*'))
    assert leftovers == []


def test_atomic_json_leaves_no_tmp_on_error(tmp_path, monkeypatch):
    path = tmp_path / 'out.json'
    original_replace = os.replace

    def exploding_replace(src, dst):
        raise OSError('simulated disk full')

    monkeypatch.setattr(os, 'replace', exploding_replace)
    with pytest.raises(OSError):
        atomic_json(path, {'key': 'value'})
    monkeypatch.setattr(os, 'replace', original_replace)
    leftovers = list(tmp_path.glob('.tmp-*'))
    assert leftovers == []

    # After restore, write succeeds cleanly
    atomic_json(path, {'key': 'value'})
    assert path.exists()
    assert list(tmp_path.glob('.tmp-*')) == []


# ---------------------------------------------------------------------------
# Evidence atomicity
# ---------------------------------------------------------------------------

def test_store_evidence_is_atomic(toolkit):
    engine, _, store = toolkit
    rid = start(engine)
    run = store.load(rid)
    record = store.evidence(run, 'screenshot', PNG, {})
    store.save(run)

    ev_path = store.directory(rid) / record['path']
    assert ev_path.exists()
    assert sha256(ev_path.read_bytes()) == record['sha256']

    ev_dir = store.directory(rid) / 'evidence'
    leftovers = list(ev_dir.glob('.tmp-ev-*'))
    assert leftovers == []


# ---------------------------------------------------------------------------
# invoke() catches Exception → ToolError
# ---------------------------------------------------------------------------

async def test_invoke_wraps_unexpected_exception_as_tool_error(toolkit):
    from fastmcp import Client
    from fastmcp.exceptions import ToolError
    from chromium_audit.server import create_server

    engine, _, _ = toolkit

    # Monkeypatch one engine method to raise RuntimeError
    original_inspect = engine.inspect
    def boom(run_id):
        raise RuntimeError('unexpected boom')
    engine.inspect = boom

    async with Client(create_server(engine)) as client:
        rid = (await client.call_tool('audit_start', {
            'spec': {'url': 'https://app.test/', 'allow_private_network': True}
        })).data['run_id']
        with pytest.raises(Exception) as exc:
            await client.call_tool('audit_inspect', {'run_id': rid})
        assert 'internal_error' in str(exc.value).lower() or 'boom' in str(exc.value).lower()

    engine.inspect = original_inspect


# ---------------------------------------------------------------------------
# has_cleanup validator
# ---------------------------------------------------------------------------

def test_has_cleanup_validator_requires_cleanup_for_fill():
    with pytest.raises(ValidationError, match='cleanup'):
        Journey(id='form', title='Form',
                steps=[Action(action='fill', target='#email', value='test@test.com')])

    # With cleanup it succeeds
    j = Journey(id='form', title='Form',
                steps=[Action(action='fill', target='#email', value='test@test.com')],
                cleanup=[Action(action='navigate', target='https://app.test/')])
    assert j.id == 'form'


def test_has_cleanup_does_not_trigger_on_bare_selector_tokens():
    # 'button.submit' is a CSS selector token — no quotes around 'submit', should not trigger
    j = Journey(id='nav', title='Nav',
                steps=[Action(action='click', target='button.submit')])
    assert j.id == 'nav'


# ---------------------------------------------------------------------------
# ensure_network_target
# ---------------------------------------------------------------------------

def test_ensure_network_target_blocks_private_without_flag():
    with pytest.raises(AuditError) as exc:
        ensure_network_target('http://192.168.1.1/')
    assert exc.value.code == 'private_network_blocked'

    # With flag: no error
    ensure_network_target('http://192.168.1.1/', allow_private=True)


def test_ensure_network_target_dns_failure_raises():
    with pytest.raises(AuditError) as exc:
        ensure_network_target('http://this-host-does-not-exist-xyz.invalid/')
    assert exc.value.code in {'dns_unverified', 'private_network_blocked'}


# ---------------------------------------------------------------------------
# _RateLimiter
# ---------------------------------------------------------------------------

def test_bridge_rate_limiter():
    rl = _RateLimiter(max_requests=5, window=60.0)
    for _ in range(5):
        assert rl.allow('1.2.3.4') is True
    assert rl.allow('1.2.3.4') is False

    # Different IP is unaffected
    assert rl.allow('10.0.0.1') is True

    # After window expires, same IP is allowed again
    past = time.monotonic() - 61.0
    rl._counts['1.2.3.4'] = [past] * 5
    assert rl.allow('1.2.3.4') is True


# ---------------------------------------------------------------------------
# Engine save failure detaches browser
# ---------------------------------------------------------------------------

def test_engine_save_failure_detaches_browser(toolkit, monkeypatch):
    engine, browser, store = toolkit

    detach_calls = []
    original_call = None

    class TrackingBridge:
        def ensure(self):
            return {'extension_connected': True, 'identity': {'client_id': 'fixture'}}

        def call(self, cmd, **kwargs):
            detach_calls.append(cmd)

    browser.bridge = TrackingBridge()

    call_count = [0]
    original_save = store.save

    def failing_save(run):
        call_count[0] += 1
        if call_count[0] == 1:
            raise OSError('disk full')
        return original_save(run)

    monkeypatch.setattr(store, 'save', failing_save)

    with pytest.raises((OSError, AuditError)):
        start(engine)

    assert any(c.get('type') == 'detach' for c in detach_calls), \
        f'Expected detach call but got: {detach_calls}'


# ---------------------------------------------------------------------------
# History / trend
# ---------------------------------------------------------------------------

def test_history_returns_trend_data(toolkit):
    engine, _, store = toolkit
    rid1 = start(engine)
    engine.finish(rid1)

    rid2 = start(engine)
    engine.finish(rid2)

    trend = store.history('https://app.test/')
    assert trend['runs_analyzed'] >= 1
    assert trend['target_origin'] == 'https://app.test'

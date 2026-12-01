import threading

import pytest

from chromium_audit.bridge import Bus
from chromium_audit.browser import Browser
from chromium_audit.models import Action, Journey
from chromium_audit.storage import AuditError
from conftest import FakeBrowser
from test_engine import start


class RestoredBridge:
    """Bridge stub whose extension reports a worker restart."""

    def __init__(self, restored=True):
        self.restored = restored

    def call(self, cmd, timeout=30):
        out = {'requests': []} if cmd['type'] == 'network' else {'entries': []}
        if self.restored:
            out |= {'restored': True, 'restoredAt': 1700000000000}
        return out


class RestoredDiagnosticsBrowser(FakeBrowser):
    def __init__(self, restored=True):
        super().__init__()
        self.real = Browser(RestoredBridge(restored))

    def diagnostics(self, run):
        return self.real.diagnostics(run)


def test_restored_diagnostics_add_one_limitation():
    run = {'tab_id': 7, 'origin': 'https://app.test', 'limitations': []}
    browser = Browser(RestoredBridge())
    browser.diagnostics(run)
    browser.diagnostics(run)
    assert len(run['limitations']) == 1
    assert 'incomplete' in run['limitations'][0]


def test_unrestored_diagnostics_add_nothing():
    run = {'tab_id': 7, 'origin': 'https://app.test', 'limitations': []}
    Browser(RestoredBridge(restored=False)).diagnostics(run)
    assert run['limitations'] == []


def test_capture_records_restore_limitation(toolkit):
    engine, _, store = toolkit
    engine.browser = RestoredDiagnosticsBrowser()
    rid = start(engine)
    engine.capture(rid, label='home')
    assert any('restarted' in text for text in store.load(rid)['limitations'])


def test_bus_unanswered_command_is_not_ok():
    bus = Bus()
    poller = threading.Thread(target=lambda: bus.poll('c', {}, wait=1))
    poller.start()
    result = bus.call({'type': 'eval'}, timeout=0.5)
    poller.join()
    assert result['ok'] is False and result['code'] in {'uncertain', 'timeout'}


def test_uncertain_blocks_run_and_resume_does_not_replay(toolkit):
    engine, browser, store = toolkit
    journey = Journey(id='j', title='J', steps=[Action(action='click', target='#save')],
                      changes_application_data=True,
                      cleanup=[Action(action='click', target='#cleanup')])
    rid = start(engine, journeys=[journey])
    browser.fail_action = True
    with pytest.raises(AuditError):
        engine.act(rid, journey.steps[0], 'j', 0)
    assert store.load(rid)['status'] == 'blocked'
    browser.fail_action = False
    assert engine.status(rid, resume=True)['status'] == 'running'
    with pytest.raises(AuditError, match='no replay'):
        engine.act(rid, journey.steps[0], 'j', 0)
    assert len(browser.calls) == 1

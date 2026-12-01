import threading
import time

import pytest
from pydantic import ValidationError

from chromium_audit.models import Action, Assertion, AuditSpec, Finding, Journey, Limits
from chromium_audit.storage import AuditError


def start(engine, **kwargs):
    kwargs.setdefault('allow_private_network', True)
    return engine.start(AuditSpec(url='https://app.test/', **kwargs))['run_id']


def test_run_id_cannot_escape_lock_directory(toolkit):
    engine, _, store = toolkit
    with pytest.raises(AuditError):
        engine.inspect('../../escape')
    assert not list(store.state.parent.rglob('escape.lock'))


def test_undeclared_cleanup_phase_does_not_bypass_step_limit(toolkit):
    engine, _, _ = toolkit
    rid = start(engine, limits=Limits(steps=1))
    engine.act(rid, Action(action='scroll'))
    with pytest.raises(AuditError) as e:
        engine.act(rid, Action(action='scroll'), phase='cleanup')
    assert e.value.code == 'step_limit'


def test_finish_waits_for_in_flight_run_operation(toolkit):
    engine, _, _ = toolkit
    rid = start(engine)
    done = threading.Event()
    with engine.exclusive(rid):
        t = threading.Thread(target=lambda: (engine.finish(rid), done.set()))
        t.start()
        time.sleep(0.4)
        assert not done.is_set()
    t.join(10)
    assert done.is_set()


def test_failed_assertion_with_many_steps_and_long_expected(toolkit):
    engine, _, store = toolkit
    journey = Journey(id='j', title='Long', steps=[Action(action='wait') for _ in range(60)],
                      assertions=[Assertion(id='a', kind='text_present', expected='x' * 2048)])
    rid = start(engine, journeys=[journey])
    engine.capture(rid, journey_id='j')
    finding = store.load(rid)['findings'][0]
    assert len(finding['reproduction_steps']) == 50
    assert len(finding['expected_result']) <= 2000


def test_annotate_resolves_axe_json_target(toolkit):
    engine, browser, _ = toolkit
    rid = start(engine)
    cap = engine.capture(rid)
    engine.record_finding(rid, Finding(
        title='t', description='d', claim_type='inference', severity='low', confidence='low',
        evidence_ids=[cap['snapshot']['id']], expected_result='e', actual_result='a', recommendation='r',
        check_key='k', selector='["#main"]', verification_status='needs_review'))
    seen = []

    def bounds(run, sel):
        seen.append(sel)
        return {'x': 1, 'y': 20, 'width': 10, 'height': 10} if sel == '#main' else None

    browser.element_bounds = bounds
    assert engine.annotate_screenshot(rid)['annotated'] is True
    assert seen == ['#main']


def test_url_with_invalid_port_rejected():
    with pytest.raises(ValidationError):
        AuditSpec(url='https://app.test:99999/')


def test_evidence_and_run_record_store_redacted_url(toolkit):
    engine, browser, store = toolkit
    browser.url = 'https://app.test/p?token=abc'
    rid = engine.start(AuditSpec(url='https://app.test/p?token=abc', allow_private_network=True))['run_id']
    engine.capture(rid)
    run = store.load(rid)
    assert run['evidence']
    assert all('abc' not in e['url'] for e in run['evidence'])
    assert all('abc' not in c['coverage_key'] for c in run['checks'])
    assert 'abc' not in run['spec']['url']

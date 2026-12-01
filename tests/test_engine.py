import json

import pytest
from pydantic import ValidationError

from chromium_audit.models import Action, Assertion, AuditSpec, Finding, Journey, Limits
from chromium_audit.storage import AuditError


def start(engine, **kwargs):
    kwargs.setdefault('allow_private_network', True)
    return engine.start(AuditSpec(url='https://app.test/', **kwargs))['run_id']


def test_conflicting_run_and_explicit_page(toolkit):
    engine, _, store = toolkit
    rid = start(engine)
    # With connection pooling, a second concurrent run is allowed.
    rid2 = start(engine)
    assert store.is_active(rid)
    assert store.is_active(rid2)
    with pytest.raises(AuditError, match='Tab is closed'):
        engine.select(rid, 999)
    assert engine.status(rid)['tab_id'] == 7
    assert engine.status(rid)['status'] == 'blocked'


def test_timeout_is_not_replayed_and_survives_resume(toolkit):
    engine, browser, store = toolkit
    journey = Journey(id='test', title='Test', steps=[Action(action='click', target='#save')],
                      changes_application_data=True,
                      cleanup=[Action(action='click', target='#cleanup')])
    rid = start(engine, journeys=[journey])
    browser.fail_action = True
    with pytest.raises(AuditError, match='timed out'):
        engine.act(rid, journey.steps[0], 'test', 0)
    assert len(browser.calls) == 1
    assert store.load(rid)['cursors']['test']['steps'] == 1
    browser.fail_action = False
    engine.status(rid, resume=True)
    with pytest.raises(AuditError, match='no replay'):
        engine.act(rid, journey.steps[0], 'test', 0)
    assert len(browser.calls) == 1


def test_assertion_evidence_and_exports(toolkit):
    engine, _, store = toolkit
    journey = Journey(id='search', title='Find results', assertions=[
        Assertion(id='has_result', kind='text_present', expected='missing result')])
    rid = start(engine, journeys=[journey])
    result = engine.capture(rid, label='results', journey_id='search')
    assert store.verify(store.load(rid)) == []
    finished = engine.finish(rid)
    context = json.loads(open(finished['context']).read())
    assert context['findings'][0]['verification_status'] == 'observed'
    assert any(c['status'] == 'failed' and c['key'].startswith('journey:') for c in context['checks'])
    assert context['findings'][0]['evidence_ids'][0] == result['snapshot']['id']
    assert '## Data' in open(finished['report']).read()
    assert store.active() is None


def test_evidence_tampering_blocks_export(toolkit):
    engine, _, store = toolkit
    rid = start(engine)
    capture = engine.capture(rid)
    (store.directory(rid) / capture['snapshot']['path']).write_text('changed')
    with pytest.raises(AuditError, match='changed evidence'):
        engine.export(rid)


def test_cleanup_even_when_step_budget_exhausted(toolkit):
    engine, browser, store = toolkit
    step = Action(action='click', target='#create')
    journey = Journey(id='create', title='Create', steps=[step], changes_application_data=True,
                      cleanup=[Action(action='click', target='#cleanup')])
    rid = start(engine, journeys=[journey], limits={'steps': 1})
    engine.act(rid, step, 'create', 0)
    browser.cleanup_failure = True
    result = engine.finish(rid)
    assert len(browser.calls) == 2
    assert browser.restored
    assert result['status'] == 'completed_with_limitations'
    assert result['cleanup_errors'][0]['journey_id'] == 'create'
    assert store.active() is None


def test_unknown_evidence_and_unsupported_observed_claim(toolkit):
    engine, _, _ = toolkit
    rid = start(engine)
    finding = Finding(title='Concern', description='Needs review', claim_type='inference', severity='low',
        confidence='low', evidence_ids=['not-real'], expected_result='expected', actual_result='actual',
        recommendation='review', check_key='visual:review')
    with pytest.raises(AuditError, match='belong to this run'):
        engine.record_finding(rid, finding)
    engine.status(rid, resume=True)
    e = engine.capture(rid)['snapshot']
    finding.evidence_ids = [e['id']]
    finding.verification_status = 'observed'
    with pytest.raises(AuditError, match='matching state'):
        engine.record_finding(rid, finding)


def test_comparison_keeps_missing_coverage_unknown(toolkit):
    engine, browser, _ = toolkit
    browser.overflow = True
    first = start(engine)
    engine.capture(first, label='home')
    engine.finish(first)
    browser.overflow = False
    second = start(engine)
    engine.capture(second, label='different-state')
    engine.finish(second)
    comparison = engine.compare(first, second)
    assert len(comparison['not_rechecked']) == 1
    assert not comparison['resolved']
    third = start(engine)
    engine.capture(third, label='home')
    engine.finish(third)
    assert len(engine.compare(first, third)['resolved']) == 1


def test_comparison_persistent_and_new(toolkit):
    engine, browser, _ = toolkit
    browser.overflow = True
    first = start(engine)
    engine.capture(first, label='home')
    engine.finish(first)
    second = start(engine)
    engine.capture(second, label='home')
    engine.capture(second, label='other')
    engine.finish(second)
    c = engine.compare(first, second)
    assert len(c['persistent']) == 1
    assert len(c['new']) == 1
    assert len(c['screenshot_pairs']) == 1


def test_a11y_incomplete_is_not_a_pass(toolkit):
    engine, browser, store = toolkit
    browser.incomplete = [{'id': 'color-contrast', 'description': 'Needs review', 'nodes': []}]
    rid = start(engine)
    engine.accessibility(rid)
    assert next(c for c in store.load(rid)['checks'] if c['key'] == 'a11y:color-contrast')['status'] == 'blocked'


def test_limits_and_input_validation():
    with pytest.raises(ValidationError):
        AuditSpec(url='file:///private/file')
    with pytest.raises(ValidationError):
        AuditSpec(url='https://user:secret@app.test/')
    with pytest.raises(ValidationError, match='cleanup'):
        Journey(id='edit', title='Edit', changes_application_data=True)
    with pytest.raises(ValidationError):
        AuditSpec(url='https://app.test/', viewports=[(0, 0)])


def test_export_omits_fill_values(toolkit):
    engine, _, store = toolkit
    j = Journey(id='input', title='Input', steps=[Action(action='fill', target='#q', value='private-test-value')],
                changes_application_data=True, cleanup=[Action(action='navigate', target='https://app.test/')])
    rid = start(engine, journeys=[j])
    engine.finish(rid)
    context = (store.directory(rid) / 'context.json').read_text()
    assert 'private-test-value' not in context
    assert '[input value omitted]' in context


def test_page_and_time_budgets(toolkit):
    engine, browser, store = toolkit
    rid = start(engine, limits={'pages': 1})
    browser.url = 'https://app.test/second'
    with pytest.raises(AuditError, match='limit'):
        engine.inspect(rid)
    run = store.load(rid)
    run['active_seconds'] = 10000
    store.save(run)
    with pytest.raises(AuditError, match='time limit'):
        engine.select(rid, 7)
    engine.finish(rid)


async def test_mcp_schema_and_error_surface(toolkit):
    from fastmcp import Client
    from chromium_audit.server import create_server
    engine, _, _ = toolkit
    async with Client(create_server(engine)) as client:
        tools = await client.list_tools()
        assert len(tools) == 20
        tool_names = {t.name for t in tools}
        assert {'audit_check_links', 'audit_generate_journeys', 'audit_compile_journey', 'audit_performance', 'audit_annotate_screenshot', 'audit_design_tokens', 'audit_trend'}.issubset(tool_names)
        assert all(t.description and t.inputSchema for t in tools)
        r = await client.call_tool('audit_start', {'spec': {'url': 'https://app.test/', 'allow_private_network': True}})
        rid = r.data['run_id']
        await client.call_tool('audit_capture', {'run_id': rid, 'label': 'home'})
        r = await client.call_tool('audit_finish', {'run_id': rid})
        assert r.data['status'] == 'completed'


def test_partially_incomplete_rule_cannot_resolve_other_nodes(toolkit):
    engine, browser, store = toolkit
    violation = {'id': 'label', 'help': 'Label inputs', 'description': 'Missing label', 'impact': 'serious',
                 'helpUrl': 'https://example.test/rule', 'nodes': [{'target': ['#first'], 'failureSummary': 'Missing label'}]}
    browser.violations = [violation]
    first = start(engine)
    engine.accessibility(first)
    engine.finish(first)
    browser.violations[0]['nodes'][0]['target'] = ['#second']
    browser.incomplete = [{'id': 'label', 'description': 'Partial rule coverage', 'nodes': []}]
    second = start(engine)
    engine.accessibility(second)
    engine.finish(second)
    result = engine.compare(first, second)
    assert not result['resolved']
    assert len(result['not_rechecked']) == 1
    assert next(c for c in store.load(second)['checks'] if c['key'] == 'a11y:label')['coverage_complete'] is False


def test_expanded_limits_and_sitemap():
    spec = AuditSpec(url='https://app.test/', limits=Limits(pages=500, steps=2000))
    assert spec.limits.pages == 500
    assert spec.limits.steps == 2000
    assert spec.crawl_sitemap is True


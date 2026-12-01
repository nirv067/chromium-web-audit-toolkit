import json

import pytest

from chromium_audit.report import public_context
from chromium_audit.storage import AuditError, Store, clean_url

RID = 'a' * 32


def _run(rid=RID, url='https://app.test/'):
    return {'id': rid, 'origin': 'https://app.test', 'created_at': '2026-01-01T00:00:00+00:00',
            'status': 'completed', 'spec': {'url': url}, 'visited': [], 'findings': [], 'checks': [],
            'evidence': []}


def test_clean_url_redacts_api_key_and_password_variants():
    out = clean_url('https://x.test/a?api_key=S1&apikey=S2&pwd=S3&passwd=S4&jwt=S5&view=1')
    for secret in ('S1', 'S2', 'S3', 'S4', 'S5'):
        assert secret not in out
    assert 'view=1' in out


def test_clean_url_redacts_code_in_fragment():
    assert 'ZZZ9' not in clean_url('https://x.test/cb#code=ZZZ9&state=1')
    assert 'ZZZ9' not in clean_url('https://x.test/#/cb?code=ZZZ9')
    assert clean_url('https://x.test/#section-2').endswith('#section-2')


def test_history_does_not_migrate_or_overwrite_runs(tmp_path):
    store = Store(tmp_path / 'state', tmp_path / 'out')
    newer = _run()
    newer['status'] = 'completed_with_limitations'
    store.save(newer)
    legacy = store.directory(RID) / 'run.json'
    stale = _run()
    stale['status'] = 'running'
    legacy.write_text(json.dumps(stale))
    result = store.history('https://app.test')
    assert legacy.exists()
    assert store.load(RID)['status'] == 'completed_with_limitations'
    assert result['runs_analyzed'] == 1


@pytest.mark.parametrize('n', [0, -1, 1001])
def test_history_rejects_bad_limit(tmp_path, n):
    store = Store(tmp_path / 'state', tmp_path / 'out')
    with pytest.raises(AuditError):
        store.history('https://app.test', n)


def test_public_context_redacts_evidence_urls():
    run = _run()
    run['spec'].update(journeys=[])
    run['evidence'] = [{'id': 'e', 'url': 'https://app.test/p?access_token=SECRET'}]
    assert 'SECRET' not in json.dumps(public_context(run))


def test_export_report_md_redacts_evidence_urls(tmp_path):
    from chromium_audit.report import export
    store = Store(tmp_path / 'state', tmp_path / 'out')
    run = _run()
    run.update(steps=0, environment={}, limitations=[])
    run['spec'].update(journeys=[])
    store.save(run)
    store.evidence(run, 'page_snapshot', {'a': 1},
                   {'url': 'https://app.test/p?access_token=SECRET', 'state': 'page', 'viewport': 'desktop'})
    export(store, run)
    assert 'SECRET' not in (store.directory(RID) / 'report.md').read_text()

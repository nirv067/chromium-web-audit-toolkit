import pytest
from pydantic import ValidationError

from chromium_audit.models import AuditSpec, Limits


def index(*locs):
    return '<sitemapindex>' + ''.join(f'<sitemap><loc>{loc}</loc></sitemap>' for loc in locs) + '</sitemapindex>'


def urlset(*locs):
    return '<urlset>' + ''.join(f'<url><loc>{loc}</loc></url>' for loc in locs) + '</urlset>'


def setup(toolkit, docs, **limits):
    engine, browser, store = toolkit
    fetched = []
    known = list(docs) + ['https://app.test/sitemap_index.xml', 'https://app.test/sitemap']

    def evaluate(run, expression, timeout=30):
        for url in known:
            if f'fetch("{url}"' in expression:
                fetched.append(url)
                if url in docs:
                    return {'ok': True, 'text': docs[url]}
                break
        return {'ok': False, 'status': 404}

    browser.evaluate = evaluate
    spec = AuditSpec(url='https://app.test/', limits=Limits(**limits))
    run = {'spec': spec.model_dump(mode='json'), 'limitations': []}
    return engine, run, fetched


A, B, C = 'https://app.test/a.xml', 'https://app.test/b.xml', 'https://app.test/c.xml'
ROOT = 'https://app.test/sitemap.xml'


def test_nested_index_beyond_depth_not_fetched(toolkit):
    docs = {ROOT: index(A), A: index(B), B: index(C), C: urlset('https://app.test/deep')}
    engine, run, fetched = setup(toolkit, docs, sitemap_depth=1)
    assert engine._fetch_sitemap(run, 'https://app.test/') == []
    assert B not in fetched and C not in fetched and A in fetched
    assert any('depth limit 1 reached (1 nested sitemaps not fetched)' in note for note in run['limitations'])


def test_depth_zero_root_only(toolkit):
    docs = {ROOT: index(A), A: urlset('https://app.test/x')}
    engine, run, fetched = setup(toolkit, docs, sitemap_depth=0)
    assert engine._fetch_sitemap(run, 'https://app.test/') == []
    assert A not in fetched


def test_within_depth_collected(toolkit):
    docs = {ROOT: index(A), A: urlset('https://app.test/x')}
    engine, run, _ = setup(toolkit, docs)
    assert engine._fetch_sitemap(run, 'https://app.test/') == ['https://app.test/x']
    assert run['limitations'] == []


def test_loops_terminate(toolkit):
    docs = {ROOT: index(ROOT, A), A: index(B), B: index(A, ROOT)}
    engine, run, fetched = setup(toolkit, docs, sitemap_depth=5)
    engine._fetch_sitemap(run, 'https://app.test/')
    assert fetched.count(ROOT) == 1 and fetched.count(A) == 1 and fetched.count(B) == 1


def test_off_origin_nested_not_fetched(toolkit):
    evil = 'https://evil.test/s.xml'
    docs = {ROOT: index(evil, A), A: urlset('https://app.test/ok'), evil: urlset('https://app.test/bad')}
    engine, run, fetched = setup(toolkit, docs)
    assert engine._fetch_sitemap(run, 'https://app.test/') == ['https://app.test/ok']
    assert evil not in fetched


def test_fetch_cap_honored(toolkit):
    kids = [f'https://app.test/s{i}.xml' for i in range(6)]
    docs = {ROOT: index(*kids), **{k: urlset(k + '/p') for k in kids}}
    engine, run, fetched = setup(toolkit, docs, sitemap_fetches=3)
    engine._fetch_sitemap(run, 'https://app.test/')
    assert len(fetched) == 3
    assert any('fetch limit 3 reached' in note for note in run['limitations'])


def test_deep_paths_dropped(toolkit):
    deep = 'https://app.test/' + '/'.join(['a'] * 5)
    docs = {ROOT: urlset(deep, 'https://app.test/a/b')}
    engine, run, _ = setup(toolkit, docs, max_path_depth=3)
    assert engine._fetch_sitemap(run, 'https://app.test/') == ['https://app.test/a/b']
    assert any('deeper than 3 path segments' in note for note in run['limitations'])


@pytest.mark.parametrize('kw', [
    {'sitemap_depth': -1}, {'sitemap_depth': 6}, {'sitemap_fetches': 0}, {'sitemap_fetches': 51},
    {'max_path_depth': 0}, {'max_path_depth': 33},
])
def test_models_reject_out_of_range(kw):
    with pytest.raises(ValidationError):
        Limits(**kw)


def test_defaults():
    limits = Limits()
    assert (limits.sitemap_depth, limits.sitemap_fetches, limits.max_path_depth) == (2, 10, 8)

from chromium_audit.models import AuditSpec, Finding


def start(engine, **kwargs):
    kwargs.setdefault('allow_private_network', True)
    return engine.start(AuditSpec(url='https://app.test/', **kwargs))['run_id']


def test_multi_user_role_spec(toolkit):
    engine, _, store = toolkit
    # Multi-role testing support: declare multiple roles in a single spec
    rid = start(engine, roles=['anonymous', 'member', 'admin'], account_role='member')
    run = store.load(rid)
    assert run['spec']['roles'] == ['anonymous', 'member', 'admin']
    assert run['spec']['account_role'] == 'member'
    engine.finish(rid)


def test_design_tokens_and_typography(toolkit):
    engine, browser, store = toolkit
    rid = start(engine)

    # Mock browser design_tokens_and_typography
    browser.design_tokens_and_typography = lambda run: {
        'tokens_count': 4,
        'declared_tokens': {
            '--primary-color': '#2563eb',
            '--bg-color': '#f8fafc',
            '--spacing-md': '16px',
            '--font-base': 'Inter, sans-serif',
        },
        'categories': {
            'color': {'--primary-color': '#2563eb', '--bg-color': '#f8fafc'},
            'spacing': {'--spacing-md': '16px'},
            'typography': {'--font-base': 'Inter, sans-serif'},
            'radius': {},
            'shadow': {},
            'other': {},
        },
        'hardcoded_color_instances': 12,  # > 5 instances should trigger finding
        'palette': [
            {'color': 'rgb(37, 99, 235)', 'frequency': 15},
            {'color': 'rgb(248, 250, 252)', 'frequency': 12},
        ],
        'typography': {
            'body_font_families': ['Inter', 'Roboto'],
            'font_family_count': 2,
            'monospace_issues': [
                {'tag': 'code', 'selector': 'code.snippet', 'fontFamily': 'Arial, sans-serif', 'snippet': 'const x = 1;'}
            ],
            'line_height_issues': [
                {'selector': 'p.lead', 'fontSize': 16, 'lineHeight': 18, 'ratio': 1.12, 'snippet': 'This is cramped paragraph text...'}
            ],
        }
    }

    result = engine.design_tokens(rid)
    assert result['evidence_id'] is not None
    assert result['tokens_count'] == 4
    assert '--primary-color' in result['categories']['color']

    run = store.load(rid)
    findings = run['findings']

    # 1. Hardcoded colors finding
    hc_f = next(f for f in findings if f['check_key'] == 'tokens:hardcoded_colors')
    assert hc_f is not None
    assert '12 instances' in hc_f['title']
    assert hc_f['severity'] == 'low'

    # 2. Non-monospace code element finding
    mono_f = next(f for f in findings if f['check_key'] == 'typography:code_monospace')
    assert mono_f is not None
    assert 'non-monospace' in mono_f['title']
    assert mono_f['severity'] == 'medium'

    # 3. Low line-height readability finding
    lh_f = next(f for f in findings if f['check_key'] == 'typography:line_height')
    assert lh_f is not None
    assert 'Low line-height' in lh_f['title']
    assert lh_f['severity'] == 'low'

    # 4. Check token discovery check
    chk = next(c for c in run['checks'] if c['key'] == 'tokens:discovered')
    assert chk['status'] == 'passed'


def test_audit_trend(toolkit):
    engine, _, store = toolkit

    # Create run 1 (older run with 1 passed, 1 failed check, 1 finding)
    r1 = start(engine)
    engine.capture(r1, label='page')
    engine.record_finding(r1, Finding(
        title='Finding 1',
        description='Defect 1',
        claim_type='observation',
        severity='high',
        confidence='high',
        evidence_ids=[store.load(r1)['evidence'][0]['id']],
        expected_result='Pass',
        actual_result='Fail',
        recommendation='Fix',
        check_key='layout:horizontal_overflow',
        verification_status='needs_review',
    ))
    # Add a failed check manually
    run1 = store.load(r1)
    run1['checks'].append({'key': 'chk:1', 'status': 'failed', 'coverage_key': 'cov1', 'evidence_ids': []})
    run1['created_at'] = '2026-11-20T10:00:00Z'
    store.save(run1)
    engine.finish(r1)

    # Create run 2 (newer run with all checks passed, 0 findings)
    r2 = start(engine)
    engine.capture(r2, label='page')
    run2 = store.load(r2)
    run2['created_at'] = '2026-11-26T10:00:00Z'
    store.save(run2)
    engine.finish(r2)

    # Query trend for https://app.test/
    trend = engine.trend('https://app.test/')
    assert trend['target_origin'] == 'https://app.test'
    assert trend['runs_analyzed'] >= 2
    assert 'pass_rate_delta' in trend
    assert 'findings_count_delta' in trend
    assert trend['quality_direction'] in {'improving', 'stable', 'degrading'}

import io
from PIL import Image

from chromium_audit.models import AuditSpec, Finding
from chromium_audit.report import compare


def start(engine, **kwargs):
    kwargs.setdefault('allow_private_network', True)
    return engine.start(AuditSpec(url='https://app.test/', **kwargs))['run_id']


def test_network_profile_applied(toolkit):
    engine, browser, _ = toolkit
    # Track network profile calls
    called_profiles = []
    browser.set_network_profile = lambda run, p: called_profiles.append(p)

    rid = start(engine, network_profile='4g_fast')
    assert '4g_fast' in called_profiles
    engine.finish(rid)
    assert browser.restored is True


def test_performance_profiling(toolkit):
    engine, browser, store = toolkit
    rid = start(engine)

    # Mock performance metrics with an LCP regression (> 2500ms) and CLS regression (> 0.1)
    browser.performance = lambda run: {
        'ttfb_ms': 120,
        'fcp_ms': 1200,
        'lcp_ms': 3200,   # High (fails good threshold of 2500ms)
        'cls': 0.15,      # High (fails good threshold of 0.1)
        'dom_interactive_ms': 800,
        'load_time_ms': 1500,
        'long_task_count': 3,
        'long_task_duration_ms': 250,
        'js_heap_used_bytes': 15000000,
        'js_heap_total_bytes': 30000000,
        'dom_nodes': 450,
    }

    result = engine.performance(rid, label='home')
    assert result['evidence_id'] is not None
    assert result['metrics']['lcp_ms'] == 3200

    run = store.load(rid)
    perf_findings = [f for f in run['findings'] if f['check_key'].startswith('perf:')]
    assert len(perf_findings) == 2  # LCP and CLS
    lcp_finding = next(f for f in perf_findings if f['check_key'] == 'perf:lcp')
    assert lcp_finding['severity'] == 'medium'  # 3200 <= 4000
    assert '3200ms' in lcp_finding['title']

    # Also verify passed checks
    passed_checks = [c for c in run['checks'] if c['key'].startswith('perf:') and c['status'] == 'passed']
    assert len(passed_checks) == 2  # TTFB and FCP passed


def test_annotate_screenshot(toolkit):
    engine, browser, store = toolkit
    rid = start(engine)

    # Create a real 200x200 PNG for screenshot
    img = Image.new('RGB', (200, 200), color=(240, 240, 240))
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    browser.screenshot = lambda run: buf.getvalue()

    # Capture normal screenshot
    capture = engine.capture(rid, label='home')
    screenshot_ev_id = capture['screenshot']['id']

    # Record a finding with a selector
    engine.record_finding(rid, Finding(
        title='Contrast issue on submit button',
        description='Button text has low contrast',
        claim_type='observation',
        severity='high',
        confidence='high',
        evidence_ids=[screenshot_ev_id],
        expected_result='Contrast >= 4.5:1',
        actual_result='Contrast is 2.1:1',
        recommendation='Increase font contrast',
        check_key='layout:horizontal_overflow',
        selector='button.submit',
        verification_status='needs_review',
    ))

    # Mock browser element_bounds
    browser.element_bounds = lambda run, sel: {'x': 20, 'y': 30, 'width': 80, 'height': 30}

    ann_res = engine.annotate_screenshot(rid, screenshot_evidence_id=screenshot_ev_id)
    assert ann_res['annotated'] is True
    assert ann_res['count'] == 1

    run = store.load(rid)
    ann_ev = next(e for e in run['evidence'] if e['kind'] == 'screenshot_annotated')
    assert ann_ev is not None

    # Verify the annotated screenshot file is valid PNG and same dimensions
    ann_path = store.directory(rid) / ann_ev['path']
    ann_img = Image.open(ann_path)
    assert ann_img.size == (200, 200)


def test_visual_regression_in_compare(toolkit):
    engine, browser, store = toolkit

    # Run 1: baseline
    img1 = Image.new('RGB', (100, 100), color=(255, 255, 255))
    buf1 = io.BytesIO()
    img1.save(buf1, format='PNG')
    browser.screenshot = lambda run: buf1.getvalue()
    r1 = start(engine)
    engine.capture(r1, label='page')
    engine.finish(r1)

    # Run 2: after run with a large black rectangle drawn (pixel drift > 0.5%)
    img2 = Image.new('RGB', (100, 100), color=(255, 255, 255))
    for x in range(30, 70):
        for y in range(30, 70):
            img2.putpixel((x, y), (0, 0, 0))
    buf2 = io.BytesIO()
    img2.save(buf2, format='PNG')
    browser.screenshot = lambda run: buf2.getvalue()
    r2 = start(engine)
    engine.capture(r2, label='page')
    engine.finish(r2)

    # Compare runs
    comparison = compare(store, store.load(r1), store.load(r2))
    assert 'visual_regressions' in comparison
    assert len(comparison['visual_regressions']) == 1
    vr = comparison['visual_regressions'][0]
    assert vr['diff_ratio'] >= 0.15  # 40x40 = 1600 / 10000 = 16% diff
    assert vr['diff_image'] is not None

    pair = comparison['screenshot_pairs'][0]
    assert pair['drift_detected'] is True

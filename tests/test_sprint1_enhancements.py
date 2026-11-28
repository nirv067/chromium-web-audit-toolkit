from chromium_audit.models import AuditSpec


def start(engine, **kwargs):
    kwargs.setdefault('allow_private_network', True)
    return engine.start(AuditSpec(url='https://app.test/', **kwargs))['run_id']


def test_console_auto_classification(toolkit):
    engine, browser, store = toolkit
    rid = start(engine)

    # Mock console error in browser diagnostics
    browser.diagnostics = lambda run: {
        'network': {'requests': []},
        'console': {
            'entries': [
                {'level': 'error', 'text': 'Uncaught TypeError: Cannot read properties of undefined (reading "name")'},
                {'level': 'warning', 'text': 'Deprecated feature used in app.js'},
                {'level': 'error', 'text': 'Failed to load resource from google-analytics.com/collect'}, # Noise: should be ignored
                {'level': 'info', 'text': 'Application initialized'}, # Info: not elevated
            ]
        }
    }

    result = engine.capture(rid, label='home')
    assert result['diagnostics'] is not None

    run = store.load(rid)
    console_findings = [f for f in run['findings'] if f['check_key'].startswith('console:')]
    # Should elevate the uncaught type error and deprecated warning, but ignore google-analytics noise and info
    assert len(console_findings) == 2

    error_finding = next(f for f in console_findings if 'Uncaught TypeError' in f['title'])
    assert error_finding['severity'] == 'high'
    assert error_finding['verification_status'] == 'observed'
    assert error_finding['claim_type'] == 'observation'

    warning_finding = next(f for f in console_findings if 'Deprecated feature' in f['title'])
    assert warning_finding['severity'] == 'medium'


def test_check_links(toolkit):
    engine, browser, store = toolkit
    rid = start(engine)

    # Mock inspect returning links
    browser.inspect = lambda run: {
        'url': 'https://app.test/',
        'title': 'Test Page',
        'text': 'Hello world',
        'viewport': {'width': 1440, 'height': 900},
        'elements': [],
        'links': [
            {'url': 'https://app.test/about', 'text': 'About Us'},
            {'url': 'https://app.test/broken', 'text': 'Broken Page'},
            {'url': 'https://app.test/logout', 'text': 'Logout'},  # Unsafe path should be skipped
            {'url': 'https://other-origin.com/docs', 'text': 'External Docs'},  # Different origin skipped
        ],
        'frames': [],
        'headings': [],
        'horizontal_overflow': False,
    }

    # Mock evaluate returning responses for link probes
    def mock_eval(run, js, timeout=10):
        if 'https://app.test/broken' in js:
            return {'ok': False, 'status': 404}
        if 'https://app.test/about' in js:
            return {'ok': True, 'status': 200}
        return {'ok': True, 'status': 200}

    browser.evaluate = mock_eval

    # Initial capture to store a page snapshot evidence
    engine.capture(rid, label='home')

    result = engine.check_links(rid)
    assert result['checked'] == 2  # about + broken
    assert result['broken'] == 1   # broken (404)
    assert result['skipped'] == 1  # logout

    run = store.load(rid)
    link_findings = [f for f in run['findings'] if f['check_key'].startswith('link:http_status:')]
    assert len(link_findings) == 1
    assert 'HTTP 404' in link_findings[0]['title']
    assert link_findings[0]['severity'] == 'medium'


def test_generate_journeys(toolkit):
    engine, browser, _ = toolkit
    rid = start(engine)

    # Mock evaluate returning structured forms and navigation
    def mock_eval(run, js, timeout=10):
        if 'page_struct' in js or 'forms' in js:
            return {
                'forms': [
                    {
                        'id': 'contact-form',
                        'fields': [
                            {'tag': 'input', 'type': 'text', 'name': 'username'},
                            {'tag': 'input', 'type': 'email', 'name': 'email'},
                            {'tag': 'select', 'type': None, 'name': 'topic'},
                        ],
                        'submitLabel': 'Send Message',
                    }
                ],
                'navs': [
                    {
                        'label': 'Main Menu',
                        'links': [
                            {'text': 'Products', 'href': 'https://app.test/products'},
                            {'text': 'Pricing', 'href': 'https://app.test/pricing'},
                        ],
                    }
                ],
                'tabs': [
                    {
                        'tabs': [
                            {'ref': 'tab1', 'text': 'Overview'},
                            {'ref': 'tab2', 'text': 'Details'},
                        ]
                    }
                ],
                'accordions': [],
            }
        return True

    browser.evaluate = mock_eval

    res = engine.generate_journeys(rid)
    assert res['generated'] >= 3  # Form + Nav + Tab
    journeys = res['journeys']

    form_j = next(j for j in journeys if j['_source'] == 'generated:form')
    assert any(s['action'] == 'fill' and s['target'] == '[name="username"]' for s in form_j['steps'])
    assert any(s['action'] == 'fill' and s['target'] == '[name="email"]' for s in form_j['steps'])
    assert any(s['action'] == 'click' and s['target'] == '[type="submit"]' for s in form_j['steps'])

    nav_j = next(j for j in journeys if j['_source'] == 'generated:navigation')
    assert len(nav_j['steps']) == 2
    assert nav_j['steps'][0]['action'] == 'navigate'
    assert nav_j['steps'][0]['target'] == 'https://app.test/products'


def test_compile_journey(toolkit):
    engine, browser, _ = toolkit
    rid = start(engine)

    browser.inspect = lambda run: {
        'url': 'https://app.test/checkout',
        'title': 'Checkout Page',
        'text': 'Order summary',
        'viewport': {'width': 1440, 'height': 900},
        'elements': [
            {'ref': 'ref-1', 'tag': 'button', 'name': 'Place Order', 'role': 'button'},
            {'ref': 'ref-2', 'tag': 'input', 'name': 'Promo Code', 'type': 'text'},
        ],
        'links': [],
        'frames': [],
        'headings': [{'level': 1, 'text': 'Checkout'}],
        'horizontal_overflow': False,
    }

    result = engine.compile_journey(rid, goal='Apply discount and place order')
    assert result['goal'] == 'Apply discount and place order'
    assert 'schema' in result
    assert 'context' in result
    assert result['context']['title'] == 'Checkout Page'
    assert len(result['context']['interactive_elements']) == 2
    assert 'instructions' in result

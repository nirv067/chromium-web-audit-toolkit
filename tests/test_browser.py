from chromium_audit.browser import Browser
from chromium_audit.storage import AuditError, origin
import pytest


def test_new_tab_waits_for_its_url_without_creating_twice():
    class Bridge:
        def __init__(self):
            self.calls = []
            self.polls = 0

        def call(self, cmd, timeout=30):
            self.calls.append(cmd['type'])
            if cmd['type'] == 'create_tab':
                return {'tabId': 10}
            self.polls += 1
            return ([{'tabId': 5, 'url': 'https://app.test/'}] if self.polls == 1 else
                    [{'tabId': 10, 'url': 'https://app.test/'}])

    bridge = Bridge()
    assert Browser(bridge).create('https://app.test/')['tabId'] == 10
    assert bridge.calls.count('create_tab') == 1


def test_javascript_undefined_result_is_not_a_transport_error():
    class Bridge:
        def call(self, cmd, timeout=30):
            return {}

    browser = Browser(Bridge())
    assert browser.evaluate({'tab_id': 7, 'origin': 'https://app.test'}, 'document.body.focus()') is None


def test_authentication_expectation_blocks_visible_signin():
    b = Browser(None)
    b.evaluate = lambda *args, **kwargs: {'url': 'https://app.test/login', 'elements': [{'type': 'password'}],
                              'links': [], 'frames': []}
    with pytest.raises(AuditError) as e:
        b.inspect({'spec': {'requires_authentication': True}})
    assert e.value.code == 'authentication_required'
    assert b.inspect({'spec': {'requires_authentication': False}})['url'].endswith('/login')


def test_origin_normalizes_default_ports_and_ipv6():
    assert origin('https://APP.test:443/path') == 'https://app.test'
    assert origin('http://APP.test:80/path') == 'http://app.test'
    assert origin('http://[::1]:8766/') == 'http://[::1]:8766'


def test_inspection_waits_through_navigation_without_replaying_actions():
    b = Browser(None)
    results = iter([{'pending': True}, {'url': 'https://app.test/', 'elements': [], 'links': [], 'frames': []}])
    b.evaluate = lambda *args, **kwargs: next(results)
    assert b.inspect({'spec': {}})['url'] == 'https://app.test/'

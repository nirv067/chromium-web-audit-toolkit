import copy

import pytest

from chromium_audit.engine import Engine
from chromium_audit.storage import AuditError, Store


PNG = bytes.fromhex('89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c020000000b49444154789c636000020000050001a5f645400000000049454e44ae426082')


class FakeBridge:
    def ensure(self):
        return {'extension_connected': True, 'identity': {'client_id': 'fixture'}}


class FakeBrowser:
    def __init__(self):
        self.bridge = FakeBridge()
        self.url = 'https://app.test/'
        self.width, self.height = 1440, 900
        self.overflow = False
        self.fail_action = False
        self.cleanup_failure = False
        self.restored = False
        self.calls = []
        self.text = 'Fixture application'
        self.violations = []
        self.incomplete = []

    def create(self, url, allow_private_network=False):
        self.url = url
        return {'tabId': 7, 'url': url}

    def pages(self):
        return [{'tabId': 7, 'url': self.url, 'title': 'Fixture', 'active': True}]

    def select(self, tab, expected_origin, allow_private_network=False):
        if tab != 7:
            raise AuditError('tab_missing', 'Tab is closed')
        return self.pages()[0]

    def wait_ready(self, run):
        pass

    def inspect(self, run):
        return {'url': self.url, 'title': 'Fixture', 'text': self.text,
                'viewport': {'width': self.width, 'height': self.height}, 'elements': [],
                'links': [], 'frames': [], 'headings': [], 'horizontal_overflow': self.overflow}

    def screenshot(self, run):
        return PNG

    def diagnostics(self, run):
        return {'network': {'requests': []}, 'console': {'entries': []}}

    def viewport(self, run, width, height):
        self.width, self.height = width, height

    def act(self, run, action, declared=False, changes_application_data=False):
        self.calls.append(action.model_dump())
        if self.fail_action:
            raise AuditError('uncertain', 'Dispatched command timed out')
        if self.cleanup_failure and action.target == '#cleanup':
            raise AuditError('cleanup_error', 'Cleanup failed')
        if action.action == 'navigate':
            self.url = action.target
        return {'ok': True}

    def restore(self, run):
        self.restored = True
        return []

    def accessibility(self, run):
        return {'url': self.url, 'engine': {'name': 'axe-core', 'version': 'fixture'},
                'violations': copy.deepcopy(self.violations), 'incomplete': copy.deepcopy(self.incomplete),
                'passes': ['document-title'], 'inapplicable': [], 'frame_limitations': []}

    def evaluate(self, run, expression):
        return True


@pytest.fixture
def toolkit(tmp_path):
    store = Store(tmp_path / 'state', tmp_path / 'outputs')
    browser = FakeBrowser()
    return Engine(store, browser), browser, store

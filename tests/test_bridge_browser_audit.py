import socket
import threading
from unittest import mock

import pytest

from chromium_audit.bridge import BridgeClient, make_server
from chromium_audit.browser import Browser
from chromium_audit.models import Action
from chromium_audit.storage import AuditError


def _raw(port, lines, body=b''):
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.sendall(b'\r\n'.join(lines) + b'\r\n\r\n' + body)
    data = b''
    try:
        while chunk := s.recv(4096):
            data += chunk
    except OSError:
        pass
    s.close()
    return data


@pytest.fixture
def server():
    srv = make_server('test-token', 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_non_ascii_credential_headers_get_a_response(server):
    port = server.server_address[1]
    for header in (b'Authorization: Bearer \xe9', b'X-Audit-Extension: \xe9'):
        data = _raw(port, [b'GET /health HTTP/1.0', b'Host: 127.0.0.1:0', header])
        assert data.startswith(b'HTTP/1.'), header
        assert b' 401 ' in data.split(b'\r\n')[0]
    data = _raw(port, [b'GET /pair/' + b'a' * 32 + b' HTTP/1.0', b'Host: 127.0.0.1:0', b'X-Audit-Extension: \xe9'])
    assert b' 403 ' in data.split(b'\r\n')[0]


def test_result_before_any_poll_is_forbidden_not_invalid_json(server):
    port = server.server_address[1]
    body = b'{"id":"x"}'
    data = _raw(port, [b'POST /result HTTP/1.0', b'Host: 127.0.0.1:0', b'Authorization: Bearer test-token',
                       b'X-Audit-Client: c', b'Content-Length: ' + str(len(body)).encode()], body)
    assert b' 403 ' in data.split(b'\r\n')[0]


def test_nan_timeout_cannot_hang_forever(server):
    port = server.server_address[1]
    body = b'{"cmd":{"type":"click"},"timeout":NaN}'
    data = _raw(port, [b'POST /request HTTP/1.0', b'Host: 127.0.0.1:0', b'Authorization: Bearer test-token',
                       b'Content-Length: ' + str(len(body)).encode()], body)
    assert b' 400 ' in data.split(b'\r\n')[0]


def test_non_json_service_on_port_is_port_conflict():
    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *a):
            return b'<html>not json</html>'

    client = BridgeClient('t', 1)
    with mock.patch('chromium_audit.bridge.urlopen', return_value=Resp()):
        with pytest.raises(AuditError) as e:
            client.ensure()
    assert e.value.code == 'port_conflict'


class _Rec:
    def __init__(self):
        self.calls = []

    def call(self, cmd, timeout=30):
        self.calls.append(cmd)
        return {'result': {}, 'value': {'x': 1, 'y': 1, 'tag': 'input', 'type': 'text', 'disabled': False,
                          'submit': False, 'role': None, 'expanded': False}}


@pytest.mark.parametrize('combo', ['Control+Enter', 'Shift+Enter', 'Meta+Enter', 'Ctrl+Return'])
def test_enter_chords_need_cleanup_journey(combo):
    b = Browser(_Rec())
    run = {'tab_id': 1, 'origin': 'https://app.test', 'spec': {}}
    with pytest.raises(AuditError) as e:
        b.act(run, Action(action='press_key', value=combo), declared=True, changes_application_data=False)
    assert e.value.code == 'cleanup_required'


def test_decimal_drag_offset_is_not_treated_as_selector():
    rec = _Rec()
    b = Browser(rec)
    run = {'tab_id': 1, 'origin': 'https://app.test', 'spec': {}}
    res = b.act(run, Action(action='drag', target='#a', value='10.5,20'), declared=True)
    assert res['dragged'] is True
    assert sum(1 for c in rec.calls if c['type'] == 'eval') == 1


def test_restore_detach_after_failed_reattach_carries_tab_id():
    class Bridge:
        def __init__(self):
            self.calls = []

        def call(self, cmd, timeout=30):
            self.calls.append(cmd)
            if cmd['type'] == 'list_tabs':
                return []
            return {}

    bridge = Bridge()
    errors = Browser(bridge).restore({'tab_id': 7, 'origin': 'https://app.test', 'spec': {}})
    assert errors[0]['code'] == 'tab_missing'
    detach = [c for c in bridge.calls if c['type'] == 'detach']
    assert detach and all(c.get('tabId') == 7 for c in detach)

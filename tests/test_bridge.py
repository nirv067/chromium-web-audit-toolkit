import json
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from chromium_audit.bridge import Bus, make_server


def test_expired_queued_command_never_executes():
    bus = Bus()
    result = bus.call({'type': 'click'}, timeout=0.001)
    assert result['code'] == 'timeout'
    assert bus.poll('client', {}, wait=0.001) is None
    assert not bus.pending


def test_dispatched_timeout_reports_uncertain_without_replay():
    bus = Bus()
    results = []
    thread = threading.Thread(target=lambda: results.append(bus.call({'type': 'click'}, 0.1)))
    thread.start()
    cmd = bus.poll('client', {}, wait=0.1)
    assert cmd['type'] == 'click'
    thread.join()
    assert results[0]['code'] == 'uncertain'
    bus.result({'id': cmd['id'], 'ok': True})
    assert not bus.pending
    assert bus.poll('client', {}, wait=0.001) is None


def test_authenticated_bridge_rejects_unpaired_and_web_origins():
    server = make_server('test-token', 0)
    port = server.server_address[1]
    # Handler validates the configured Host; use explicit Host for this ephemeral test listener.
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f'http://127.0.0.1:{port}/health'
        with pytest.raises(HTTPError) as e:
            urlopen(Request(url, headers={'Host': '127.0.0.1:0'}))
        assert e.value.code == 401
        with pytest.raises(HTTPError) as e:
            urlopen(Request(url, headers={'Host': '127.0.0.1:0', 'Authorization': 'Bearer test-token', 'Origin': 'https://evil.test'}))
        assert e.value.code == 403
        with urlopen(Request(url, headers={'Host': '127.0.0.1:0', 'Authorization': 'Bearer test-token'})) as r:
            assert json.load(r)['service'] == 'chromium-audit'
    finally:
        server.shutdown()
        server.server_close()


def test_pairing_preflight_and_extension_header_work_without_origin_on_get():
    server = make_server('test-token', 0)
    port = server.server_address[1]
    extension_id = 'a' * 32
    origin = f'chrome-extension://{extension_id}'
    url = f'http://127.0.0.1:{port}/pair/{extension_id}'
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        host = f'127.0.0.1:0'
        preflight = Request(url, method='OPTIONS', headers={
            'Host': host,
            'Origin': origin,
            'Access-Control-Request-Method': 'GET',
            'Access-Control-Request-Headers': 'x-audit-extension',
        })
        with urlopen(preflight) as response:
            assert response.status == 204
            assert response.headers['Access-Control-Allow-Origin'] == origin
            assert 'x-audit-extension' in response.headers['Access-Control-Allow-Headers'].lower()

        with pytest.raises(HTTPError) as e:
            urlopen(Request(url, headers={'Host': host}))
        assert e.value.code == 403

        request = Request(url, headers={'Host': host, 'X-Audit-Extension': extension_id})
        with urlopen(request) as response:
            assert response.headers['Access-Control-Allow-Origin'] == origin
            assert json.load(response)['token'] == 'test-token'
    finally:
        server.shutdown()
        server.server_close()


def test_rate_limit_skips_authenticated_requests(monkeypatch):
    from chromium_audit import bridge
    small = bridge._RateLimiter
    monkeypatch.setattr(bridge, '_RateLimiter', lambda: small(max_requests=3, window=60.0))
    server = bridge.make_server('test-token', 0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f'http://127.0.0.1:{port}/health'
        for _ in range(10):
            with urlopen(Request(url, headers={'Host': '127.0.0.1:0', 'Authorization': 'Bearer test-token'})) as r:
                assert r.status == 200
        codes = []
        for _ in range(5):
            with pytest.raises(HTTPError) as e:
                urlopen(Request(url, headers={'Host': '127.0.0.1:0', 'Authorization': 'Bearer wrong'}))
            codes.append(e.value.code)
        assert codes == [401, 401, 401, 429, 429]
    finally:
        server.shutdown()
        server.server_close()

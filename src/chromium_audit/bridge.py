"""Authenticated loopback command bus, adapted from dia-mcp (vendor/provenance.json)."""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import math
import re
import threading
import time
import uuid
from collections import deque
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .storage import AuditError

_log = logging.getLogger(__name__)


def _same(a: str, b: str) -> bool:
    # compare_digest rejects non-ASCII str; request headers are latin-1 decoded and attacker controlled.
    return hmac.compare_digest(a.encode('utf-8'), b.encode('utf-8'))


class _RateLimiter:
    def __init__(self, max_requests: int = 300, window: float = 60.0):
        self._max = max_requests
        self._window = window
        self._counts: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            times = self._counts.get(ip, [])
            times = [t for t in times if now - t < self._window]
            if len(times) >= self._max:
                self._counts[ip] = times
                return False
            times.append(now)
            self._counts[ip] = times
            return True


class Bus:
    def __init__(self):
        self.condition = threading.Condition()
        self.queue = deque()
        self.pending = {}
        self.client = None
        self.last_poll = 0.0
        self.identity = {}

    def call(self, cmd: dict, timeout: float) -> dict:
        item = {'id': uuid.uuid4().hex, 'cmd': cmd, 'deadline': time.monotonic() + timeout,
                'dispatched': False, 'result': None}
        with self.condition:
            self.pending[item['id']] = item
            self.queue.append(item)
            self.condition.notify_all()
            while item['result'] is None:
                left = item['deadline'] - time.monotonic()
                if left <= 0:
                    self.pending.pop(item['id'], None)
                    _log.warning('command timed out', extra={'cmd_type': cmd.get('type'), 'dispatched': item['dispatched']})
                    return {'ok': False, 'code': 'uncertain' if item['dispatched'] else 'timeout',
                            'error': 'Command timed out; inspect current state before retrying. No replay occurred.'}
                self.condition.wait(left)
            self.pending.pop(item['id'], None)
            return item['result']

    def poll(self, client: str, identity: dict, wait: float = 20) -> dict | None:
        with self.condition:
            if self.client and client != self.client and time.monotonic() - self.last_poll < 60:
                raise AuditError('profile_conflict', 'Another paired extension profile is active')
            if client != self.client or time.monotonic() - self.last_poll > 45:
                _log.info('extension connected')
            self.client, self.last_poll, self.identity = client, time.monotonic(), identity
            until = time.monotonic() + wait
            while True:
                while self.queue:
                    item = self.queue.popleft()
                    if item['id'] not in self.pending or item['deadline'] <= time.monotonic():
                        continue
                    item['dispatched'] = True
                    return {'id': item['id'], 'expiresAt': time.time() * 1000 +
                            max(0, item['deadline'] - time.monotonic()) * 1000, **item['cmd']}
                left = until - time.monotonic()
                if left <= 0:
                    return None
                self.condition.wait(left)

    def result(self, payload):
        with self.condition:
            item = self.pending.get(payload.get('id'))
            if item is not None and item['dispatched']:
                item['result'] = payload
                self.condition.notify_all()


def make_server(token: str, port: int) -> ThreadingHTTPServer:
    bus = Bus()
    limiter = _RateLimiter()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, code: int, payload=None, cors_origin: str | None = None):
            body = b'' if payload is None else json.dumps(payload).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            if cors_origin:
                self.send_header('Access-Control-Allow-Origin', cors_origin)
                self.send_header('Vary', 'Origin')
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def rate_limited(self) -> bool:
            # All legitimate traffic shares 127.0.0.1, so only throttle requests without the token.
            if _same(self.headers.get('Authorization', ''), 'Bearer ' + token):
                return False
            if not limiter.allow(self.client_address[0]):
                self.reply(429, {'error': 'Too many requests'})
                return True
            return False

        def authorized(self):
            if self.headers.get('Host') not in {f'127.0.0.1:{port}', f'localhost:{port}'}:
                self.reply(403, {'error': 'Invalid host'})
                return False
            if not _same(self.headers.get('Authorization', ''), 'Bearer ' + token):
                self.reply(401, {'error': 'Extension authorization expired; automatic pairing is required'})
                return False
            request_origin = self.headers.get('Origin', '')
            if request_origin and not request_origin.startswith('chrome-extension://'):
                self.reply(403, {'error': 'Web page origins cannot access the bridge'})
                return False
            return True

        def pair_origin(self):
            """Return the expected origin for a loopback extension pairing request."""
            match = re.fullmatch(r'/pair/([a-p]{32})', self.path)
            if not match or self.headers.get('Host') not in {f'127.0.0.1:{port}', f'localhost:{port}'}:
                return None
            try:
                if not ipaddress.ip_address(self.client_address[0]).is_loopback:
                    return None
            except ValueError:
                return None
            origin = f'chrome-extension://{match.group(1)}'
            if not _same(self.headers.get('X-Audit-Extension', ''), match.group(1)):
                return None
            request_origin = self.headers.get('Origin', '')
            return origin if not request_origin or _same(request_origin, origin) else None

        def pair_preflight_origin(self):
            match = re.fullmatch(r'/pair/([a-p]{32})', self.path)
            if not match or self.headers.get('Host') not in {f'127.0.0.1:{port}', f'localhost:{port}'}:
                return None
            try:
                if not ipaddress.ip_address(self.client_address[0]).is_loopback:
                    return None
            except ValueError:
                return None
            origin = f'chrome-extension://{match.group(1)}'
            requested_headers = {name.strip().lower() for name in
                                 self.headers.get('Access-Control-Request-Headers', '').split(',')}
            if (not _same(self.headers.get('Origin', ''), origin) or
                    self.headers.get('Access-Control-Request-Method', '').upper() != 'GET' or
                    'x-audit-extension' not in requested_headers):
                return None
            return origin

        def do_OPTIONS(self):
            origin = self.pair_preflight_origin()
            if not origin:
                return self.reply(403, {'error': 'Pairing preflight is available only to the requesting browser extension'})
            self.send_response(204)
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Access-Control-Allow-Methods', 'GET, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'X-Audit-Extension')
            self.send_header('Access-Control-Max-Age', '600')
            self.send_header('Vary', 'Origin, Access-Control-Request-Headers')
            if self.headers.get('Access-Control-Request-Private-Network') == 'true':
                self.send_header('Access-Control-Allow-Private-Network', 'true')
            self.send_header('Content-Length', '0')
            self.end_headers()

        def do_GET(self):
            if self.rate_limited():
                return
            if self.path.startswith('/pair/'):
                origin = self.pair_origin()
                if not origin:
                    return self.reply(403, {'error': 'Pairing is available only to the requesting browser extension'})
                return self.reply(200, {'token': token}, cors_origin=origin)
            if not self.authorized():
                return
            if self.path == '/health':
                age = time.monotonic() - bus.last_poll if bus.last_poll else None
                return self.reply(200, {'ok': True, 'service': 'chromium-audit', 'protocol': 1,
                                        'extension_connected': age is not None and age < 45,
                                        'last_poll_seconds_ago': age, 'identity': bus.identity})
            if self.path == '/cmd':
                client = self.headers.get('X-Audit-Client', '')
                if not client or len(client) > 100:
                    return self.reply(400, {'error': 'Missing extension identity'})
                try:
                    cmd = bus.poll(client, {'client_id': client, 'extension_id':
                                           self.headers.get('X-Audit-Extension'), 'user_agent': self.headers.get('User-Agent')})
                    return self.reply(200 if cmd else 204, cmd)
                except AuditError as e:
                    return self.reply(409, {'code': e.code, 'error': str(e)})
            self.reply(404, {'error': 'Not found'})

        def do_POST(self):
            if self.rate_limited():
                return
            if not self.authorized():
                return
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 12_000_000:
                    return self.reply(413, {'error': 'Invalid payload size'})
                payload = json.loads(self.rfile.read(size))
                if not isinstance(payload, dict):
                    raise ValueError('Expected object')
                if self.path == '/result':
                    if not _same(self.headers.get('X-Audit-Client', ''), bus.client or ''):
                        return self.reply(403, {'error': 'Different extension profile'})
                    bus.result(payload)
                    return self.reply(200, {'ok': True})
                if self.path == '/request':
                    cmd = payload['cmd']
                    if not isinstance(cmd, dict) or not isinstance(cmd.get('type'), str):
                        raise ValueError('Invalid command')
                    timeout = float(payload.get('timeout', 30))
                    if math.isnan(timeout):
                        raise ValueError('Invalid timeout')
                    timeout = min(max(timeout, 0.05), 60)
                    return self.reply(200, bus.call(cmd, timeout))
                self.reply(404, {'error': 'Not found'})
            except (ValueError, KeyError, TypeError):
                self.reply(400, {'error': 'Invalid JSON request'})

    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    server.daemon_threads = True
    server.bus = bus
    _log.info('bridge server bound', extra={'port': server.server_address[1]})
    return server


class BridgeClient:
    def __init__(self, token: str, port: int):
        self.token, self.port = token, port
        self.lock = threading.Lock()
        self.server = None

    def request(self, path, payload=None, timeout=5):
        req = Request(f'http://127.0.0.1:{self.port}{path}',
                      data=None if payload is None else json.dumps(payload).encode(),
                      headers={'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})
        try:
            with urlopen(req, timeout=timeout) as response:
                data = json.load(response)
            if not isinstance(data, dict):
                raise ValueError('Expected object')
            return data
        except HTTPError as e:
            raise AuditError('bridge_auth' if e.code in {401, 403} else 'bridge_error',
                             f'Bridge returned HTTP {e.code}; check local pairing and port') from e
        except (ValueError, HTTPException) as e:
            raise AuditError('port_conflict', 'A different service uses the configured port') from e
        except (URLError, TimeoutError, OSError) as e:
            raise AuditError('bridge_unreachable', 'Local bridge is not running. Start your MCP client (its chromium-audit server runs the bridge) or run: chromium-audit bridge') from e

    def ensure(self):
        with self.lock:
            try:
                health = self.request('/health')
                if health.get('service') != 'chromium-audit':
                    raise AuditError('port_conflict', 'A different service uses the configured port')
                return health
            except AuditError as e:
                if e.code != 'bridge_unreachable':
                    raise
                try:
                    self.server = make_server(self.token, self.port)
                except OSError as exc:
                    raise AuditError('port_conflict', 'Cannot bind bridge port; check running processes') from exc
                threading.Thread(target=self.server.serve_forever, daemon=True).start()
                return self.request('/health')

    def require_extension(self, wait: float = 2.0):
        """Ensure the bridge is serving and wait briefly for the extension poll loop."""
        health = self.ensure()
        deadline = time.monotonic() + max(0.0, wait)
        while not health.get('extension_connected') and time.monotonic() < deadline:
            time.sleep(0.2)
            health = self.request('/health')
        if not health.get('extension_connected'):
            _log.warning('extension disconnected')
            raise AuditError(
                'extension_disconnected',
                'The local bridge is responding, but the Chromium extension has not polled recently. Check the Chromium Web Audit Bridge options page; load or reload the extension only if it is absent or disabled.'
            )
        return health

    def call(self, cmd: dict, timeout: float = 30):
        # Recover a stopped in-process bridge before dispatch. Never retry the command itself.
        self.require_extension(wait=1.0)
        result = self.request('/request', {'cmd': cmd, 'timeout': timeout}, timeout=timeout + 3)
        if not result.get('ok'):
            raise AuditError(result.get('code', 'browser_error'), result.get('error', 'Browser operation failed'))
        return result.get('result')

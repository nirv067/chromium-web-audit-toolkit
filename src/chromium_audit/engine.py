from __future__ import annotations

import io
import json
import logging
import re
import platform
import threading
import time
import uuid
from contextlib import contextmanager

from .locking import lock_exclusive as _flock_ex, unlock as _flock_un

try:
    from PIL import Image as _PILImage, ImageDraw as _PILImageDraw
    _PIL_AVAILABLE = True
except ImportError:
    _PIL_AVAILABLE = False
from urllib.parse import urlsplit

from . import __version__
from .models import Action, AuditSpec, Finding
from .report import compare, coverage_key, export
from .storage import AuditError, clean_url, ensure_network_target, now, origin, sha256
_log = logging.getLogger(__name__)

# Console log levels that map to audit findings.
_CONSOLE_SEVERITY = {
    'error': 'high',
    'warning': 'medium',
    'exception': 'high',
    'assert': 'high',
}

# URL patterns in console messages that indicate known noisy third-party sources.
_CONSOLE_NOISE = re.compile(
    r'google-analytics|gtm\.js|doubleclick|facebook\.net|hotjar|intercom|'
    r'recaptcha|stripe\.com|cdn\.jsdelivr|clarity\.ms',
    re.I,
)

# Unsafe paths that journey-generator must never touch automatically.
_UNSAFE_PATH = re.compile(
    r'logout|signout|delete|remove|unsubscribe|checkout|purchase|confirm|destroy',
    re.I,
)


class Engine:
    def __init__(self, store, browser):
        self.store, self.browser = store, browser
        self.lock = threading.RLock()
        self._run_locks: dict[str, threading.RLock] = {}

    def _run_lock(self, run_id: str) -> threading.RLock:
        with self.lock:
            if run_id not in self._run_locks:
                self._run_locks[run_id] = threading.RLock()
            return self._run_locks[run_id]

    @contextmanager
    def exclusive(self, run_id: str | None = None):
        if run_id:
            if not re.fullmatch(r'[0-9a-f]{32}', str(run_id)):
                raise AuditError('invalid_run_id', 'Run ID must be a 32-character hexadecimal identifier')
            lock_path = self.store.state / 'runs' / f'{run_id}.lock'
            lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with self._run_lock(run_id), lock_path.open('a') as lockfile:
                _flock_ex(lockfile)
                try:
                    yield
                finally:
                    _flock_un(lockfile)
        else:
            with self.lock, (self.store.state / 'engine.lock').open('a') as lockfile:
                _flock_ex(lockfile)
                try:
                    yield
                finally:
                    _flock_un(lockfile)

    @contextmanager
    def working(self, run_id, allow_blocked=False):
        with self.exclusive(run_id):
            run = self.store.load(run_id)
            if not self.store.is_active(run_id) or run['status'] not in ({'running', 'blocked'} if allow_blocked else {'running'}):
                raise AuditError('inactive_run', 'Run is not active; use audit_status(resume=true) for a blocked run')
            if run['active_seconds'] >= run['spec']['limits']['active_minutes'] * 60:
                raise AuditError('time_limit', 'Active automation time limit reached; finish this run')
            start = time.monotonic()
            try:
                yield run
            except AuditError as e:
                run['status'] = 'blocked'
                run['limitations'].append(f'{e.code}: {e}')
                run['events'].append({'at': now(), 'type': 'blocked', 'code': e.code, 'message': str(e)})
                _log.warning('run blocked', extra={'run_id': run_id, 'code': e.code})
                raise
            except Exception:
                _log.exception('run failed unexpectedly', extra={'run_id': run_id})
                run['status'] = 'blocked'
                run['limitations'].append('Unexpected failure; inspect application state before resuming.')
                raise
            finally:
                run['active_seconds'] += time.monotonic() - start
                run['updated_at'] = now()
                self.store.save(run)

    def _visited(self, run, url):
        url = clean_url(url)
        if origin(url) != run['origin']:
            raise AuditError('out_of_scope', 'Page left the audit origin; sign in manually and resume')
        if url not in run['visited']:
            if len(run['visited']) >= run['spec']['limits']['pages']:
                raise AuditError('page_limit', 'Page exploration limit reached')
            run['visited'].append(url)

    def _meta(self, snapshot, state):
        return {'url': clean_url(snapshot['url']), 'state': state, 'viewport': snapshot['viewport']}

    def _check(self, run, key, status, meta, evidence_ids, basis='declared assertion'):
        cov = coverage_key(meta, key)
        record = {'key': key, 'status': status, 'coverage_key': cov, 'evidence_ids': evidence_ids, 'basis': basis}
        existing = next((x for x in run['checks'] if x['coverage_key'] == cov), None)
        if existing:
            existing.update(record)
        else:
            run['checks'].append(record)
        return record

    def _require_extension(self):
        bridge = self.browser.bridge
        health = bridge.require_extension() if hasattr(bridge, 'require_extension') else bridge.ensure()
        if not health.get('extension_connected'):
            raise AuditError(
                'extension_disconnected',
                'The local bridge is responding, but the Chromium extension has not polled recently. Check the Chromium Web Audit Bridge options page and retry connection.'
            )
        return health

    def start(self, spec: AuditSpec, page_id: int | None = None):
        with self.exclusive():
            ensure_network_target(spec.url, spec.allow_private_network)
            if spec.baseline_run_id:
                baseline = self.store.load(spec.baseline_run_id)
                if baseline['origin'] != origin(spec.url) or baseline['spec']['account_role'] != spec.account_role:
                    raise AuditError('incompatible_runs', 'Baseline must have the same origin and account role')
            health = self._require_extension()
            if page_id is None:
                page = self.browser.create(spec.url, spec.allow_private_network)
                page_id = page['tabId']
            self.browser.select(page_id, origin(spec.url), spec.allow_private_network)
            rid = uuid.uuid4().hex
            run = {'schema_version': '1.0.0', 'id': rid, 'created_at': now(), 'updated_at': now(),
                   'origin': origin(spec.url), 'spec': spec.model_dump(mode='json') | {'url': clean_url(spec.url)}, 'tab_id': page_id,
                   'status': 'running', 'steps': 0, 'active_seconds': 0.0, 'visited': [],
                   'evidence': [], 'findings': [], 'checks': [], 'events': [], 'limitations': [],
                   'coverage': [], 'cursors': {}, 'cleanup_errors': [],
                   'environment': {'toolkit_version': __version__, 'platform': platform.platform(),
                                   'configured_browser': 'Chromium-based browser', 'bridge_identity': health.get('identity', {}),
                                   'browser_user_agent': health.get('identity', {}).get('user_agent'),
                                   'model': None, 'viewport_mode': 'desktop browser viewport emulation'}}
            for journey in spec.journeys:
                run['cursors'][journey.id] = {'steps': 0, 'cleanup': 0, 'touched': False}
                for a in journey.assertions:
                    run['checks'].append({'key': f'journey:{journey.id}:{a.id}', 'status': 'not_run',
                                          'coverage_key': '', 'evidence_ids': [], 'basis': 'declared assertion'})
            try:
                self.store.save(run)
            except Exception:
                try:
                    self.browser.bridge.call({'type': 'detach', 'tabId': page_id})
                except Exception:
                    pass
                raise
            if getattr(spec, 'network_profile', 'broadband') != 'broadband':
                try:
                    self.browser.set_network_profile(run, spec.network_profile)
                except Exception as e:
                    run['limitations'].append(f'Network throttling unavailable: {e}')
            try:
                self.browser.wait_ready(run)
                snap = self.browser.inspect(run)
                self._visited(run, snap['url'])
            except Exception:
                run['status'] = 'blocked'
                _log.warning('run blocked during start', extra={'run_id': rid})
                self.store.save(run)
                self.store.add_active(rid)
                raise AuditError('start_blocked', f'Run {rid} was created but page loading is blocked; inspect status and resume')
            self.store.add_active(rid)
            self.store.save(run)
            _log.info('run started', extra={'run_id': rid, 'origin': run['origin']})
            return {'run_id': rid, 'page_id': page_id, 'status': run['status'], 'output_directory': str(self.store.directory(rid))}

    def status(self, run_id, resume=False):
        # Resume mutates the run, so it must serialize with working() on the per-run lock.
        with self.exclusive(run_id if resume else None):
            run = self.store.load(run_id)
            if resume:
                if not self.store.is_active(run_id) or run['status'] != 'blocked':
                    raise AuditError('not_resumable', 'Only the active blocked run can be resumed')
                self.browser.bridge.ensure()
                self.browser.select(run['tab_id'], run['origin'],
                                    run['spec'].get('allow_private_network', False))
                run['status'] = 'running'
                run['events'].append({'at': now(), 'type': 'resumed', 'note': 'No actions replayed'})
                self.store.save(run)
            return {k: run[k] for k in ['id', 'status', 'tab_id', 'steps', 'active_seconds', 'visited', 'limitations', 'cursors', 'cleanup_errors']} | {
                'evidence_count': len(run['evidence']), 'finding_count': len(run['findings']),
                'progress': self._progress_summary(run),
                'blocker': self._current_blocker(run),
                'next_action': self._next_action(run)}

    def _progress_summary(self, run):
        """Summarize persisted run progress without querying or changing the browser."""
        spec = run['spec']
        limits = spec['limits']
        checks = run['checks']
        check_counts = {state: sum(check['status'] == state for check in checks)
                        for state in ('passed', 'failed', 'blocked', 'not_run')}
        evidence = run['evidence']
        captures = []
        seen_captures = set()
        for item in evidence:
            if item['kind'] != 'screenshot':
                continue
            viewport = item.get('viewport')
            key = (item.get('url'), item.get('state'), tuple(viewport) if viewport else None)
            if key in seen_captures:
                continue
            seen_captures.add(key)
            captures.append({'url': clean_url(item['url']), 'state': item.get('state'),
                             'viewport': list(viewport) if viewport else None})

        journeys = []
        for journey in spec.get('journeys', []):
            cursor = run.get('cursors', {}).get(journey['id'], {})
            steps_total = len(journey.get('steps', []))
            cleanup_total = len(journey.get('cleanup', []))
            steps_done = min(cursor.get('steps', 0), steps_total)
            cleanup_done = min(cursor.get('cleanup', 0), cleanup_total)
            journeys.append({
                'id': journey['id'],
                'title': journey.get('title', journey['id']),
                'steps': {'completed': steps_done, 'total': steps_total},
                'cleanup': {'completed': cleanup_done, 'total': cleanup_total},
                'touched': bool(cursor.get('touched')),
            })

        active_limit_seconds = limits['active_minutes'] * 60
        return {
            'pages': {
                'visited': len(run['visited']),
                'limit': limits['pages'],
                'remaining': max(0, limits['pages'] - len(run['visited'])),
            },
            'interactions': {
                'completed': run['steps'],
                'limit': limits['steps'],
                'remaining': max(0, limits['steps'] - run['steps']),
            },
            'active_time_seconds': round(run['active_seconds'], 1),
            'active_time_limit_seconds': active_limit_seconds,
            'active_time_remaining_seconds': round(max(0, active_limit_seconds - run['active_seconds']), 1),
            'declared_viewports': [list(viewport) for viewport in spec.get('viewports', [])],
            'captured_states': captures,
            'accessibility_scans': sum(item['kind'] == 'accessibility' for item in evidence),
            'evidence_count': len(evidence),
            'findings_count': len(run['findings']),
            'checks': check_counts,
            'journeys': journeys,
        }

    @staticmethod
    def _current_blocker(run):
        if run['status'] != 'blocked':
            return None
        blocked_event = next((event for event in reversed(run.get('events', []))
                              if event.get('type') == 'blocked'), None)
        if blocked_event:
            return {'code': blocked_event.get('code', 'blocked'),
                    'message': Engine._redact_status_urls(blocked_event.get('message', 'The run is blocked.'))}
        if run.get('limitations'):
            message = Engine._redact_status_urls(run['limitations'][-1])
        else:
            message = 'The audit was interrupted. Inspect the selected browser tab and current page state before resuming.'
        return {'code': 'blocked', 'message': message}

    @staticmethod
    def _redact_status_urls(message):
        """Keep blocker details useful while applying the report URL redaction rules."""
        def redact(match):
            value = match.group(0)
            suffix = ''
            while value and value[-1] in '.,);]':
                suffix = value[-1] + suffix
                value = value[:-1]
            return clean_url(value) + suffix

        return re.sub(r'https?://[^\s<>"\']+', redact, str(message))

    @staticmethod
    def _next_action(run):
        status = run['status']
        run_id = run['id']
        time_limit = run['spec']['limits']['active_minutes'] * 60
        time_exhausted = run['active_seconds'] >= time_limit
        if status == 'running' and time_exhausted:
            return {
                'action': 'finish_audit',
                'tool': 'audit_finish',
                'arguments': {'run_id': run_id},
                'message': 'The active-time budget is exhausted. Finish the audit to attempt declared cleanup, restore the browser, and export the report.',
            }
        if status == 'blocked':
            blocker = Engine._current_blocker(run) or {}
            if blocker.get('code') in {'time_limit', 'step_limit', 'page_limit'}:
                return {
                    'action': 'finish_audit',
                    'tool': 'audit_finish',
                    'arguments': {'run_id': run_id},
                    'message': 'An exploration limit was reached. Finish the audit to attempt declared cleanup, restore the browser, and export the report; do not resume exploration.',
                }
            return {
                'action': 'manual_review',
                'tool': None,
                'arguments': None,
                'requires_user_confirmation': True,
                'message': 'Inspect the blocker and current browser page, then resolve any sign-in, tab, or page issue manually. Resume only after the user or client confirms; uncertain actions are never replayed.',
            }
        if status in {'completed', 'completed_with_limitations'}:
            if run.get('cleanup_errors'):
                return {
                    'action': 'review_cleanup',
                    'tool': 'audit_export',
                    'arguments': {'run_id': run_id},
                    'message': 'Review the cleanup errors and restore the application state manually if needed. Then review or export the saved report.',
                }
            return {
                'action': 'review_report',
                'tool': 'audit_export',
                'arguments': {'run_id': run_id},
                'message': 'Review the saved report, evidence, and listed limitations. Export again if you need a fresh copy.',
            }
        unfinished = any(
            cursor.get('steps', 0) < len(journey.get('steps', []))
            for journey in run.get('spec', {}).get('journeys', [])
            for cursor in [run.get('cursors', {}).get(journey['id'], {})]
        )
        if unfinished:
            return {
                'action': 'continue_declared_journey',
                'tool': 'audit_inspect',
                'arguments': {'run_id': run_id},
                'message': 'Continue the next declared journey step after inspecting the current page; capture its named outcome to evaluate assertions.',
            }
        return {
            'action': 'continue_audit',
            'tool': 'audit_inspect',
            'arguments': {'run_id': run_id},
            'message': 'Continue inspecting and capturing the intended pages and states, run the relevant checks, then finish the audit to restore the browser and export the report.',
        }

    def pages(self, run_id=None, target_url=None, allow_private_network=False):
        with self.exclusive():
            if not run_id and not target_url:
                raise AuditError('scope_required', 'Provide a run_id or target_url to scope tab listing')
            run = self.store.load(run_id) if run_id else None
            target_origin = run['origin'] if run else origin(target_url)
            if target_url:
                if origin(target_url) != target_origin:
                    raise AuditError('out_of_scope', 'target_url must match the selected run origin')
                run_private = run['spec'].get('allow_private_network', False) if run else False
                ensure_network_target(target_url, allow_private=allow_private_network or run_private)
            self._require_extension()
            pages = self.browser.pages()
            pages = [p for p in pages if origin(p['url']) == target_origin]
            return [{'page_id': p['tabId'], 'title': p.get('title'), 'url': clean_url(p['url']), 'active': p.get('active')} for p in pages]

    def select(self, run_id, page_id):
        with self.working(run_id, allow_blocked=True) as run:
            page = self.browser.select(page_id, run['origin'], run['spec'].get('allow_private_network', False))
            self._visited(run, page['url'])
            run['tab_id'] = page_id
            run['status'] = 'running'
            return {'page_id': page_id, 'url': clean_url(page['url'])}

    def inspect(self, run_id):
        with self.working(run_id) as run:
            snap = self.browser.inspect(run)
            self._visited(run, snap['url'])
            return snap

    def act(self, run_id, action: Action, journey_id=None, step_index=None, phase='steps'):
        with self.working(run_id) as run:
            declared = journey_id is not None
            if phase not in {'steps', 'cleanup'}:
                raise AuditError('invalid_phase', 'Phase must be steps or cleanup')
            cursor = None
            if declared:
                journey = next((j for j in run['spec']['journeys'] if j['id'] == journey_id), None)
                if journey is None or step_index is None or step_index < 0 or step_index >= len(journey[phase]):
                    raise AuditError('invalid_step', 'Provide a declared journey and valid step index')
                cursor = run['cursors'][journey_id]
                if step_index != cursor[phase] or action.model_dump() != journey[phase][step_index]:
                    raise AuditError('step_mismatch', 'Action must match the next declared step exactly; no replay')
                mutating = journey.get('changes_application_data', False)
                if action.action == 'fill' and not mutating:
                    raise AuditError('cleanup_required', 'Form input requires a mutating journey with cleanup')
                if (action.action == 'press_key' and action.value.lower() in {'enter', 'return'}
                        and not mutating):
                    raise AuditError('cleanup_required', 'Enter key actions require a mutating journey with cleanup')
                if (action.action in {'click', 'double_click'}
                        or (action.action == 'press_key' and action.value.lower() in {'enter', 'return'})):
                    try:
                        target_info = self.browser.element_info(run, action.target)
                    except (AttributeError, NotImplementedError):
                        target_info = {}
                    if (target_info.get('inForm') or target_info.get('submit')) and not mutating:
                        raise AuditError('cleanup_required', 'Actions on form controls require a mutating journey with cleanup')
            declared_cleanup = declared and phase == 'cleanup'
            if run['steps'] >= run['spec']['limits']['steps'] and not declared_cleanup:
                raise AuditError('step_limit', 'Interaction limit reached; cleanup and finish remain available')
            if action.action == 'navigate' and not declared_cleanup and clean_url(action.target) not in run['visited'] and len(run['visited']) >= run['spec']['limits']['pages']:
                raise AuditError('page_limit', 'Page exploration limit reached before navigation')
            # Mark attempted effects before dispatch. An uncertain action cannot be replayed automatically.
            if cursor:
                cursor[phase] += 1
                cursor['touched'] = True
            run['steps'] += 1
            event = {'at': now(), 'type': 'action', 'action': action.action,
                     'target': clean_url(action.target) if action.action == 'navigate' else action.target,
                     'journey_id': journey_id, 'phase': phase, 'step_index': step_index, 'outcome': 'attempting'}
            run['events'].append(event)
            self.store.save(run)
            try:
                result = self.browser.act(run, action, declared=declared,
                                          changes_application_data=bool(declared and journey.get('changes_application_data')))
                snap = self.browser.inspect(run)
                self._visited(run, snap['url'])
                event['outcome'] = 'completed'
                return {'result': result, 'page': snap, 'note': 'Action completed; expected outcomes require capture or assertions'}
            except AuditError as e:
                event['outcome'] = e.code
                raise

    def _capture(self, run, label, viewport=None):
        if viewport is not None:
            if list(viewport) not in run['spec']['viewports']:
                raise AuditError('invalid_viewport', 'Use a viewport declared in the audit spec')
            self.browser.viewport(run, *viewport)
        before = self.browser.inspect(run)
        self._visited(run, before['url'])
        image = self.browser.screenshot(run)
        after = self.browser.inspect(run)
        if before['url'] != after['url'] or before['viewport'] != after['viewport']:
            raise AuditError('unstable_capture', 'Page or viewport changed during capture; capture again after it settles')
        meta = self._meta(after, label)
        snapshot = self.store.evidence(run, 'page_snapshot', after, meta)
        screenshot = self.store.evidence(run, 'screenshot', image, meta)
        try:
            diagnostics = self.store.evidence(run, 'diagnostics', self.browser.diagnostics(run), meta)
            # A4: auto-classify console errors/warnings into findings.
            self._classify_console(run, diagnostics)
        except AuditError as e:
            diagnostics = None
            run['limitations'].append('Diagnostics unavailable: ' + e.code)
        self._check(run, 'layout:horizontal_overflow', 'failed' if after.get('horizontal_overflow') else 'passed', meta,
                    [snapshot['id'], screenshot['id']], 'automated layout signal; intent requires review')
        if after.get('horizontal_overflow'):
            self._finding(run, Finding(title='Horizontal overflow at the captured viewport',
                description='The document is wider than the emulated viewport. Review whether the scrolling is intended.',
                claim_type='inference', severity='medium', confidence='medium',
                evidence_ids=[snapshot['id'], screenshot['id']], expected_result='Primary content fits the intended viewport',
                actual_result='Document scroll width exceeds viewport width',
                recommendation='Review the widest containers and test whether users can complete the journey at this width.',
                check_key='layout:horizontal_overflow', verification_status='needs_review'))
        return {'snapshot': snapshot, 'screenshot': screenshot, 'diagnostics': diagnostics, 'page': after}

    def capture(self, run_id, label='page', viewport=None, journey_id=None):
        with self.working(run_id) as run:
            result = self._capture(run, label, viewport)
            if journey_id:
                journey = next((j for j in run['spec']['journeys'] if j['id'] == journey_id), None)
                if not journey:
                    raise AuditError('invalid_journey', 'Journey does not exist')
                e = result['snapshot']
                for assertion in journey['assertions']:
                    kind, expected = assertion['kind'], assertion['expected']
                    if kind == 'text_present':
                        passed = expected in result['page']['text']
                    elif kind == 'text_absent':
                        passed = expected not in result['page']['text']
                    elif kind == 'url_contains':
                        passed = expected in result['page']['url']
                    else:
                        visible = self.browser.evaluate(run, '''(() => { const els=[...document.querySelectorAll(SELECTOR)]; return els.some(e=>e.getClientRects().length&&getComputedStyle(e).visibility!=='hidden'); })()'''.replace('SELECTOR', json.dumps(expected)))
                        passed = visible if kind == 'element_visible' else not visible
                    key = f"journey:{journey_id}:{assertion['id']}"
                    run['checks'] = [c for c in run['checks'] if not (c['key'] == key and c['status'] == 'not_run')]
                    self._check(run, key, 'passed' if passed else 'failed', e, [e['id']])
                    if not passed:
                        self._finding(run, Finding(title=f"Journey assertion failed: {assertion['id']}",
                            description=journey['title'], claim_type='observation', severity='high', confidence='high',
                            evidence_ids=[e['id'], result['screenshot']['id']], expected_result=f'{kind}: {expected}'[:2000],
                            actual_result='Declared assertion was not satisfied', recommendation='Reproduce and repair the failed user journey.',
                            check_key=key, journey_id=journey_id, selector=expected if kind.startswith('element_') else '',
                            reproduction_steps=[f"{s['action']}: {s['target']}" for s in journey['steps']][:50], verification_status='observed'))
            return result

    def accessibility(self, run_id, label='page'):
        with self.working(run_id) as run:
            before = self.browser.inspect(run)
            result = self.browser.accessibility(run)
            after = self.browser.inspect(run)
            if before['url'] != after['url'] or before['viewport'] != after['viewport']:
                raise AuditError('unstable_scan', 'Page changed during accessibility scan')
            result['url'] = clean_url(result['url'])
            for f in result.get('frame_limitations', []):
                f['src'] = clean_url(f.get('src', ''))
            meta = self._meta(after, label)
            ev = self.store.evidence(run, 'accessibility', result, meta)
            incomplete = {x['id'] for x in result['incomplete']}
            failed = {x['id'] for x in result['violations']}
            for rule in set(result['passes'] + result['inapplicable']) | incomplete | failed:
                status = 'failed' if rule in failed else ('blocked' if rule in incomplete else 'passed')
                check = self._check(run, 'a11y:' + rule, status, ev, [ev['id']], 'axe-core automated check')
                check['coverage_complete'] = rule not in incomplete and not result.get('frame_limitations')
            for violation in result['violations']:
                for node in violation['nodes']:
                    self._finding(run, Finding(title=violation['help'], description=violation['description'],
                        claim_type='observation', severity={'critical': 'high', 'serious': 'high', 'moderate': 'medium', 'minor': 'low'}.get(violation['impact'], 'info'),
                        confidence='high', evidence_ids=[ev['id']], expected_result='No violation of axe rule ' + violation['id'],
                        actual_result=node.get('failureSummary') or violation['description'],
                        recommendation='Review and remediate using ' + violation['helpUrl'],
                        check_key='a11y:' + violation['id'], selector=json.dumps(node['target']), verification_status='observed'))
            if incomplete:
                run['limitations'].append(f'Accessibility requires manual review for {len(incomplete)} rule(s) in state {label}.')
            if result.get('frame_limitations'):
                run['limitations'].append('Some frames were not inspected; see accessibility evidence for frame coverage.')
            return {'evidence': ev, 'violations': len(result['violations']), 'incomplete': len(incomplete), 'engine': result['engine']}

    def _finding(self, run, finding):
        by_id = {e['id']: e for e in run['evidence']}
        if not set(finding.evidence_ids) <= by_id.keys():
            raise AuditError('missing_evidence', 'All finding evidence must belong to this run')
        if finding.journey_id and finding.journey_id not in run['cursors']:
            raise AuditError('invalid_journey', 'Finding journey does not exist')
        primary = by_id[finding.evidence_ids[0]]
        cov = coverage_key(primary, finding.check_key)
        if finding.verification_status == 'observed' and not any(
                c['coverage_key'] == cov and c['status'] == 'failed' for c in run['checks']):
            raise AuditError('unverified_finding', 'Observed findings require a failed check with matching state and evidence')
        fp = sha256((cov + '|' + finding.selector).encode())
        existing = next((f for f in run['findings'] if f['fingerprint'] == fp), None)
        record = {'id': existing['id'] if existing else 'F-' + uuid.uuid4().hex[:12],
                  **finding.model_dump(), 'fingerprint': fp, 'coverage_key': cov, 'page_url': primary['url'],
                  'captured_at': primary['captured_at']}
        if existing:
            existing.update(record)
        else:
            run['findings'].append(record)
        return record

    def record_finding(self, run_id, finding):
        with self.working(run_id) as run:
            return self._finding(run, finding)

    # ------------------------------------------------------------------
    # A4 — Console error auto-classification
    # ------------------------------------------------------------------

    def _classify_console(self, run, diagnostics_ev):
        """Auto-elevate JS errors/warnings from diagnostics evidence into Findings.

        Only entries whose level maps to a finding severity are promoted;
        known noisy third-party sources are silently skipped.  Returns the
        number of new findings recorded.
        """
        entries = []
        # diagnostics_ev is a Store evidence record whose payload was stored to disk.
        diag_path = self.store.directory(run['id']) / diagnostics_ev['path']
        try:
            payload = json.loads(diag_path.read_text())
            entries = payload.get('console', {}).get('entries', [])
        except Exception:
            return 0

        new_findings = 0
        for entry in entries:
            level = (entry.get('level') or '').lower()
            sev = _CONSOLE_SEVERITY.get(level)
            if not sev:
                continue
            text = entry.get('text') or entry.get('message') or ''
            if _CONSOLE_NOISE.search(text):
                continue
            check_key = f'console:{level}:{sha256(text.encode())[:12]}'
            # Deduplicate by fingerprint — only record once per unique message/state.
            if any(f['check_key'] == check_key for f in run['findings']):
                continue
            meta = {'url': diagnostics_ev['url'], 'state': diagnostics_ev.get('state', 'page'),
                    'viewport': diagnostics_ev.get('viewport')}
            self._check(run, check_key, 'failed', meta, [diagnostics_ev['id']],
                        'console auto-classification')
            try:
                self._finding(run, Finding(
                    title=f'Console {level}: {text[:120]}',
                    description=(f'A browser console {level} was captured during the audit. '
                                 f'Full message: {text[:500]}'),
                    claim_type='observation',
                    severity=sev,
                    confidence='high',
                    evidence_ids=[diagnostics_ev['id']],
                    expected_result='No console errors during page load or interaction',
                    actual_result=f'Console {level} logged: {text[:200]}',
                    recommendation='Investigate and silence or handle the JS error; console errors may indicate broken features.',
                    check_key=check_key,
                    verification_status='observed',
                ))
                new_findings += 1
            except AuditError:
                pass
        return new_findings

    # ------------------------------------------------------------------
    # A3 — Broken link & HTTP status checker
    # ------------------------------------------------------------------

    def check_links(self, run_id):
        """Check all same-origin links collected during the run for HTTP errors (4xx/5xx).

        Uses the in-page fetch API (via browser.evaluate) to probe each link
        without navigating away from the current page.  Returns a summary dict.
        """
        with self.working(run_id) as run:
            # Gather unique same-origin hrefs seen across all inspect snapshots stored
            # in evidence, plus any in the current page.
            snap = self.browser.inspect(run)
            self._visited(run, snap['url'])
            meta = self._meta(snap, 'link_check')

            # Collect hrefs already crawled + current page links.
            all_links: set[str] = set()
            for ev in run['evidence']:
                if ev['kind'] == 'page_snapshot':
                    ev_path = self.store.directory(run['id']) / ev['path']
                    try:
                        payload = json.loads(ev_path.read_text())
                        for link in payload.get('links', []):
                            href = link.get('url', '')
                            if origin(href) == run['origin']:
                                all_links.add(clean_url(href))
                    except Exception:
                        pass
            for link in snap.get('links', []):
                href = link.get('url', '')
                if href and origin(href) == run['origin']:
                    all_links.add(clean_url(href))

            if not all_links:
                return {'checked': 0, 'broken': 0, 'skipped': 0, 'results': []}

            results = []
            broken = 0
            skipped = 0
            inconclusive = 0
            for href in sorted(all_links):
                u = urlsplit(href)
                # Skip unsafe-action paths regardless of HTTP status.
                if _UNSAFE_PATH.search(u.path):
                    skipped += 1
                    continue
                js = f"""
                (async () => {{
                    try {{
                        const r = await fetch({json.dumps(href)}, {{method:'HEAD', redirect:'follow'}});
                        return {{ok: r.ok, status: r.status}};
                    }} catch (e) {{
                        return {{ok: false, status: 0, error: String(e)}};
                    }}
                }})()
                """
                try:
                    resp = self.browser.evaluate(run, js, timeout=10)
                except AuditError:
                    resp = {'ok': False, 'status': 0}
                status_code = (resp or {}).get('status', 0)
                ok = (resp or {}).get('ok', False)
                unsupported_head = status_code in {0, 401, 403, 405, 501}
                entry = {'url': href, 'status': status_code, 'ok': ok,
                         'result': 'inconclusive' if unsupported_head else ('ok' if ok else 'broken')}
                results.append(entry)
                if unsupported_head:
                    inconclusive += 1
                elif not ok:
                    broken += 1
                    # Store a check and finding for the broken link.
                    check_key = f'link:http_status:{sha256(href.encode())[:12]}'
                    latest_snap = next(
                        (e for e in reversed(run['evidence']) if e['kind'] == 'page_snapshot'), None)
                    ev_ids = [latest_snap['id']] if latest_snap else []
                    if ev_ids:
                        snap_meta = {'url': latest_snap['url'], 'state': latest_snap.get('state', 'page'),
                                     'viewport': latest_snap.get('viewport')}
                        self._check(run, check_key, 'failed', snap_meta, ev_ids, 'broken link check')
                        try:
                            self._finding(run, Finding(
                                title=f'Broken link — HTTP {status_code}: {href[:100]}',
                                description=(f'A same-origin link returned HTTP {status_code}. '
                                             f'Users clicking this link will see an error page.'),
                                claim_type='observation',
                                severity='high' if status_code >= 500 else 'medium',
                                confidence='high',
                                evidence_ids=ev_ids,
                                expected_result='Link returns HTTP 2xx',
                                actual_result=f'HTTP {status_code} from {href}',
                                recommendation='Fix or remove the broken link. For 5xx, investigate the server endpoint.',
                                check_key=check_key,
                                selector=f'a[href="{href}"]',
                                verification_status='observed',
                            ))
                        except AuditError:
                            pass
                    else:
                        self._check(run, check_key, 'failed', meta, [], 'broken link check')

            # Store the full link-check results as evidence.
            ev = self.store.evidence(run, 'link_check',
                                    {'checked': len(results), 'broken': broken,
                                     'inconclusive': inconclusive, 'skipped': skipped, 'results': results}, meta)
            return {'checked': len(results), 'broken': broken, 'inconclusive': inconclusive, 'skipped': skipped,
                    'evidence_id': ev['id'], 'results': results}

    # ------------------------------------------------------------------
    # A1 — DOM-driven journey generator
    # ------------------------------------------------------------------

    def generate_journeys(self, run_id, max_journeys: int = 5):
        """Inspect the current page and auto-generate candidate Journey objects.

        Detects forms, navigation link groups, tab lists, accordions, and
        disclosure widgets.  Returns raw Journey dicts (not yet registered in
        the run spec) so the LLM can review and select before execution.
        """
        with self.working(run_id) as run:
            snap = self.browser.inspect(run)
            self._visited(run, snap['url'])
            page_url = clean_url(snap['url'])

            # Evaluate page for form groups and structural landmarks.
            js = """
            (() => {
                const forms = [...document.querySelectorAll('form')].slice(0, 10).map(f => ({
                    id: f.id || f.getAttribute('data-testid') || '',
                    action: f.action,
                    fields: [...f.querySelectorAll('input:not([type=hidden]),select,textarea')]
                        .slice(0, 20).map(el => ({
                            tag: el.tagName.toLowerCase(),
                            type: el.type || null,
                            name: el.name || el.id || el.getAttribute('aria-label') || '',
                            placeholder: el.placeholder || '',
                            required: el.required,
                        })),
                    submitLabel: (f.querySelector('[type=submit],button') || {}).innerText || 'Submit',
                }));
                const navs = [...document.querySelectorAll('nav, [role=navigation]')].slice(0, 3).map(n => ({
                    label: n.getAttribute('aria-label') || n.id || '',
                    links: [...n.querySelectorAll('a[href]')].slice(0, 10).map(a => ({
                        text: a.innerText.trim().slice(0, 80),
                        href: a.href,
                    })),
                }));
                const tabs = [...document.querySelectorAll('[role=tablist]')].slice(0, 3).map(tl => ({
                    tabs: [...tl.querySelectorAll('[role=tab]')].slice(0, 8).map(t => ({
                        ref: t.getAttribute('aria-controls') || t.id || '',
                        text: t.innerText.trim().slice(0, 80),
                    })),
                }));
                const accordions = [...document.querySelectorAll('details, [role=region]')].slice(0, 5).map(d => ({
                    summary: (d.querySelector('summary') || d).innerText.trim().slice(0, 80),
                }));
                return {forms, navs, tabs, accordions};
            })()
            """
            try:
                page_struct = self.browser.evaluate(run, js, timeout=10) or {}
            except AuditError:
                page_struct = {}

            journeys: list[dict] = []

            # --- Form journeys ---
            for form in page_struct.get('forms', []):
                fields = form.get('fields', [])
                if not fields:
                    continue
                steps: list[dict] = []
                for field in fields:
                    tag, ftype, name = field['tag'], field.get('type'), field.get('name', '')
                    selector = f'[name="{name}"]' if name else field['tag']
                    if tag in ('input', 'textarea') and ftype not in ('submit', 'button', 'file', 'password', 'hidden'):
                        placeholder = 'sample text'
                        if ftype == 'email':
                            placeholder = 'test@example.com'
                        elif ftype in ('number', 'tel'):
                            placeholder = '12345'
                        steps.append({'action': 'fill', 'target': selector, 'value': placeholder})
                    elif tag == 'select':
                        steps.append({'action': 'click', 'target': selector, 'value': ''})
                # Look for a submit button.
                submit_label = form.get('submitLabel', 'Submit')
                steps.append({'action': 'click', 'target': '[type="submit"]', 'value': ''})
                slug = re.sub(r'\W+', '_', (form.get('id') or 'form'))[:30] or 'form'
                jid = f'gen_{slug}'[:80]
                # Ensure unique IDs if multiple forms.
                suffix = 0
                while any(j['id'] == jid for j in journeys):
                    suffix += 1
                    jid = f'gen_{slug}_{suffix}'
                journeys.append({'id': jid, 'title': f'Fill and submit form ({submit_label})',
                                 'steps': steps, 'assertions': [], 'cleanup': [],
                                 'changes_application_data': True,
                                 '_source': 'generated:form', '_confidence': 'medium'})

            # --- Navigation link journeys ---
            for nav in page_struct.get('navs', []):
                nav_links = [
                    lk for lk in nav.get('links', [])
                    if origin(lk['href']) == run['origin']
                    and not _UNSAFE_PATH.search(lk['href'])
                    and lk['text']
                ]
                if len(nav_links) >= 2:
                    steps = [{'action': 'navigate', 'target': lk['href'], 'value': ''}
                             for lk in nav_links[:5]]
                    label = nav.get('label') or 'main nav'
                    jid = f'gen_nav_{re.sub(chr(92) + "W+", "_", label)[:30]}'[:80]
                    while any(j['id'] == jid for j in journeys):
                        jid += '_x'
                    journeys.append({'id': jid, 'title': f'Navigate via {label}',
                                     'steps': steps, 'assertions': [], 'cleanup': [],
                                     'changes_application_data': False,
                                     '_source': 'generated:navigation', '_confidence': 'high'})

            # --- Tab panel journeys ---
            for tl in page_struct.get('tabs', []):
                tab_items = tl.get('tabs', [])
                if len(tab_items) >= 2:
                    steps = [{'action': 'click',
                               'target': f'[role="tab"]:nth-of-type({i + 1})', 'value': ''}
                             for i in range(min(len(tab_items), 5))]
                    jid = 'gen_tabs'
                    idx = 0
                    while any(j['id'] == jid for j in journeys):
                        idx += 1
                        jid = f'gen_tabs_{idx}'
                    journeys.append({'id': jid, 'title': 'Activate each tab panel',
                                     'steps': steps, 'assertions': [], 'cleanup': [],
                                     'changes_application_data': False,
                                     '_source': 'generated:tabs', '_confidence': 'medium'})

            # --- Accordion journeys ---
            accordions = page_struct.get('accordions', [])
            if len(accordions) >= 2:
                steps = [{'action': 'click', 'target': f'details:nth-of-type({i + 1}) summary', 'value': ''}
                         for i in range(min(len(accordions), 5))]
                jid = 'gen_accordion'
                journeys.append({'id': jid, 'title': 'Open each accordion / disclosure section',
                                 'steps': steps, 'assertions': [], 'cleanup': [],
                                 'changes_application_data': False,
                                 '_source': 'generated:accordion', '_confidence': 'medium'})

            journeys = journeys[:max_journeys]
            return {
                'generated': len(journeys),
                'page_url': page_url,
                'journeys': journeys,
                'note': (
                    'These are candidate journeys for review. '
                    'Password fields, file inputs, and unsafe-action paths are excluded. '
                    'Form candidates are potentially mutating and require explicit cleanup before audit_start. '
                    'Review candidates and add selected journeys to audit_start spec.journeys, or use '
                    'audit_compile_journey to author journeys from plain-English goals.'
                ),
            }

    # ------------------------------------------------------------------
    # A2 — Natural-language journey authoring (prompt-shaping tool)
    # ------------------------------------------------------------------

    def compile_journey(self, run_id, goal: str, journey_id: str | None = None):
        """Inspect the current page and return a structured prompt + DOM context
        so the calling LLM can compile a plain-English goal into a Journey dict.

        The tool is *prompt-shaping* — it gathers and returns rich context;
        the LLM assembles the final Journey JSON.  No CDP actions are executed.
        Returns a dict with keys: ``context`` (page DOM summary), ``goal``,
        ``schema`` (Journey JSON schema excerpt), ``instructions``, and
        ``suggested_id``.
        """
        with self.working(run_id) as run:
            snap = self.browser.inspect(run)
            self._visited(run, snap['url'])
            jid = journey_id or ('j_' + re.sub(r'\W+', '_', goal.lower())[:40])

            # Build a compact DOM summary safe to include in a prompt.
            dom_summary = {
                'url': clean_url(snap['url']),
                'title': snap.get('title', ''),
                'headings': snap.get('headings', [])[:10],
                'interactive_elements': [
                    {k: v for k, v in el.items() if k in
                     ('ref', 'tag', 'role', 'name', 'type', 'href', 'disabled', 'contenteditable')}
                    for el in snap.get('elements', [])[:60]
                ],
                'link_sample': [lk['url'] for lk in snap.get('links', [])[:20]],
            }

            schema_excerpt = {
                'id': 'string — alphanumeric+_- up to 80 chars',
                'title': 'string — human-readable journey name',
                'steps': [
                    {'action': 'navigate|click|double_click|hover|fill|press_key|wait|drag|scroll',
                     'target': 'CSS selector, ref:<ref>, or URL for navigate',
                     'value': 'text for fill or key name for press_key; empty for others'}
                ],
                'assertions': [
                    {'id': 'unique_id', 'kind': 'text_present|text_absent|element_visible|element_absent|url_contains',
                     'expected': 'value to check'}
                ],
                'cleanup': 'list of Action — required when changes_application_data is true',
                'changes_application_data': False,
            }

            instructions = (
                'Using the DOM context provided, compile the user goal into a valid Journey JSON object. '
                'Rules: '
                '1. Never include fill steps for password, file, or hidden inputs. '
                '2. Use ref:<ref> selectors from the DOM context when available; fall back to CSS selectors. '
                '3. Include at least one assertion verifying the goal outcome. '
                '4. If the journey mutates data, include cleanup steps and set changes_application_data=true. '
                '5. Keep steps focused — omit navigation steps for the current URL. '
                '6. Confirm the Journey with the user before providing it to audit_start. '
                'Return ONLY valid JSON matching the schema below.'
            )

            return {
                'goal': goal,
                'suggested_id': jid,
                'context': dom_summary,
                'schema': schema_excerpt,
                'instructions': instructions,
                'usage': (
                    'Pass this entire response to the LLM and ask it to produce the Journey JSON. '
                    'Then include the resulting Journey in AuditSpec.journeys when calling audit_start.'
                ),
            }

    # ------------------------------------------------------------------
    # B2 — Core Web Vitals & performance profiling
    # ------------------------------------------------------------------

    def performance(self, run_id, label: str = 'page'):
        """Collect Core Web Vitals and timing metrics for the active page,
        store evidence, and auto-record findings for performance regressions.
        """
        with self.working(run_id) as run:
            snap = self.browser.inspect(run)
            self._visited(run, snap['url'])
            meta = self._meta(snap, label)
            metrics = self.browser.performance(run)
            ev = self.store.evidence(run, 'performance', metrics, meta)

            thresholds = [
                ('lcp_ms', 'perf:lcp', 2500, 4000, 'Largest Contentful Paint', 'ms'),
                ('cls', 'perf:cls', 0.1, 0.25, 'Cumulative Layout Shift', ''),
                ('fcp_ms', 'perf:fcp', 1800, 3000, 'First Contentful Paint', 'ms'),
                ('ttfb_ms', 'perf:ttfb', 800, 1800, 'Time to First Byte', 'ms'),
            ]

            checks = []
            for metric_key, check_key, good_th, poor_th, name, unit in thresholds:
                val = metrics.get(metric_key)
                if val is None:
                    continue
                if val <= good_th:
                    chk = self._check(run, check_key, 'passed', meta, [ev['id']], 'Core Web Vitals good threshold')
                    checks.append(chk)
                else:
                    sev = 'high' if val > poor_th else 'medium'
                    chk = self._check(run, check_key, 'failed', meta, [ev['id']], 'Core Web Vitals threshold exceeded')
                    checks.append(chk)
                    try:
                        self._finding(run, Finding(
                            title=f'{name} exceeds recommended threshold: {val}{unit}',
                            description=(f'{name} was measured at {val}{unit}, which exceeds the '
                                         f'recommended threshold of {good_th}{unit} (poor threshold: {poor_th}{unit}).'),
                            claim_type='observation',
                            severity=sev,
                            confidence='high',
                            evidence_ids=[ev['id']],
                            expected_result=f'{name} <= {good_th}{unit}',
                            actual_result=f'{name} measured at {val}{unit}',
                            recommendation=f'Optimize frontend assets, server response times, and rendering to lower {name}.',
                            check_key=check_key,
                            verification_status='observed',
                        ))
                    except AuditError:
                        pass

            return {'evidence_id': ev['id'], 'metrics': metrics, 'checks': checks}

    # ------------------------------------------------------------------
    # B4 — Annotated screenshots
    # ------------------------------------------------------------------

    @staticmethod
    def _css_selector(selector: str) -> str:
        """Accessibility findings store axe targets as a JSON list; use the plain-string target."""
        if selector.startswith('['):
            try:
                parsed = json.loads(selector)
            except ValueError:
                return selector
            if isinstance(parsed, list):
                # A nested (frame/shadow) target cannot be resolved with one querySelector.
                return parsed[0] if len(parsed) == 1 and isinstance(parsed[0], str) else ''
        return selector

    def annotate_screenshot(self, run_id, screenshot_evidence_id: str | None = None):
        """Draw bounding boxes and severity tags on screenshot evidence for findings with selectors."""
        if not _PIL_AVAILABLE:
            raise AuditError('missing_dependency', 'Pillow is required for screenshot annotation: pip install Pillow')
        Image, ImageDraw = _PILImage, _PILImageDraw

        with self.working(run_id) as run:
            findings = [f for f in run['findings'] if f.get('selector')]
            if not findings:
                return {'annotated': False, 'reason': 'no findings with selectors'}

            target_ev = None
            if screenshot_evidence_id:
                target_ev = next((e for e in run['evidence'] if e['id'] == screenshot_evidence_id), None)
            if not target_ev:
                target_ev = next((e for e in reversed(run['evidence']) if e['kind'] == 'screenshot'), None)
            if not target_ev:
                return {'annotated': False, 'reason': 'no screenshot evidence found'}

            img_path = self.store.directory(run['id']) / target_ev['path']
            if not img_path.exists():
                return {'annotated': False, 'reason': 'screenshot file missing'}

            img = Image.open(img_path).convert('RGBA')
            overlay = Image.new('RGBA', img.size, (255, 255, 255, 0))
            draw = ImageDraw.Draw(overlay)

            severity_colors = {
                'critical': (220, 38, 38, 220),
                'high': (239, 68, 68, 220),
                'medium': (245, 158, 11, 220),
                'low': (59, 130, 246, 220),
                'info': (107, 114, 128, 220),
            }

            annotated_count = 0
            for f in findings:
                selector = f['selector']
                selector = self._css_selector(selector)
                bounds = self.browser.element_bounds(run, selector) if selector else None
                if not bounds or bounds['width'] == 0 or bounds['height'] == 0:
                    continue

                color = severity_colors.get(f['severity'], (239, 68, 68, 220))
                fill_color = (color[0], color[1], color[2], 40)
                x0, y0 = bounds['x'], bounds['y']
                x1, y1 = x0 + bounds['width'], y0 + bounds['height']

                draw.rectangle([x0, y0, x1, y1], outline=color, width=3, fill=fill_color)
                tag_text = f"[{f['id']}] {f['severity'].upper()}"
                draw.rectangle([x0, max(0, y0 - 18), x0 + len(tag_text) * 8 + 6, max(0, y0)], fill=color)
                draw.text((x0 + 3, max(0, y0 - 16)), tag_text, fill=(255, 255, 255, 255))
                annotated_count += 1

            if annotated_count == 0:
                return {'annotated': False, 'reason': 'element bounds could not be resolved on current page'}

            final_img = Image.alpha_composite(img, overlay).convert('RGB')
            out_bytes = io.BytesIO()
            final_img.save(out_bytes, format='PNG')
            meta = {'url': target_ev['url'], 'state': target_ev.get('state', 'page'),
                    'viewport': target_ev.get('viewport'), 'parent_screenshot_id': target_ev['id']}
            ev = self.store.evidence(run, 'screenshot_annotated', out_bytes.getvalue(), meta)
            return {'annotated': True, 'evidence_id': ev['id'], 'count': annotated_count}

    # ------------------------------------------------------------------
    # C1 & C2 — Design tokens & typography audit
    # ------------------------------------------------------------------

    def design_tokens(self, run_id: str):
        """Audit declared CSS custom properties, token usage, rendered typography, and color palette."""
        with self.working(run_id) as run:
            snap = self.browser.inspect(run)
            self._visited(run, snap['url'])
            meta = self._meta(snap, 'tokens')
            data = self.browser.design_tokens_and_typography(run)
            ev = self.store.evidence(run, 'design_tokens', data, meta)

            tokens_count = data.get('tokens_count', 0)
            self._check(run, 'tokens:discovered', 'passed' if tokens_count > 0 else 'failed',
                        meta, [ev['id']], 'Discovered CSS custom properties on :root')

            hardcoded = data.get('hardcoded_color_instances', 0)
            if hardcoded > 5:
                self._check(run, 'tokens:hardcoded_colors', 'failed', meta, [ev['id']],
                            'Elements using inline hardcoded color styles bypassing design tokens')
                try:
                    self._finding(run, Finding(
                        title=f'Hardcoded color styles bypass design tokens ({hardcoded} instances)',
                        description=(f'Found {hardcoded} inline color styling instances on visible elements. '
                                     f'Styles should reference design tokens (var(--...)) rather than inline color values.'),
                        claim_type='inference',
                        severity='low',
                        confidence='medium',
                        evidence_ids=[ev['id']],
                        expected_result='Color styles reference design tokens via var(--*)',
                        actual_result=f'{hardcoded} inline color instances detected bypassing tokens',
                        recommendation='Refactor inline colors to use CSS custom property design tokens.',
                        check_key='tokens:hardcoded_colors',
                        verification_status='observed',
                    ))
                except AuditError:
                    pass

            typo = data.get('typography', {})
            mono_issues = typo.get('monospace_issues', [])
            if mono_issues:
                self._check(run, 'typography:code_monospace', 'failed', meta, [ev['id']],
                            'Code and pre elements should render with a monospace font family')
                sample = mono_issues[0]
                try:
                    self._finding(run, Finding(
                        title=f'Code element rendered with non-monospace font: <{sample.get("tag")}>',
                        description=(f'Found {len(mono_issues)} code/pre elements using non-monospace fonts '
                                     f'(e.g. {sample.get("fontFamily")}). Code snippets should render in monospace.'),
                        claim_type='observation',
                        severity='medium',
                        confidence='high',
                        evidence_ids=[ev['id']],
                        expected_result='<code> and <pre> elements use a monospace font-family',
                        actual_result=f'Non-monospace font ({sample.get("fontFamily")}) used on code element',
                        recommendation='Add font-family: monospace, ui-monospace, Menlo, Consolas to code and pre styles.',
                        check_key='typography:code_monospace',
                        selector=sample.get('selector', 'code'),
                        verification_status='observed',
                    ))
                except AuditError:
                    pass
            else:
                self._check(run, 'typography:code_monospace', 'passed', meta, [ev['id']],
                            'Code elements render with monospace fonts')

            lh_issues = typo.get('line_height_issues', [])
            if lh_issues:
                self._check(run, 'typography:line_height', 'failed', meta, [ev['id']],
                            'Body paragraph line-height meets minimum readability ratio (>= 1.3)')
                sample = lh_issues[0]
                try:
                    self._finding(run, Finding(
                        title=f'Low line-height on body text ({sample.get("ratio")}): potential readability friction',
                        description=(f'Paragraph text at {sample.get("selector")} has a line-height to font-size '
                                     f'ratio of {sample.get("ratio")}, below the recommended 1.3-1.5 for comfortable reading.'),
                        claim_type='inference',
                        severity='low',
                        confidence='medium',
                        evidence_ids=[ev['id']],
                        expected_result='Paragraph line-height >= 1.3x font size',
                        actual_result=f'Line height ratio is {sample.get("ratio")}',
                        recommendation='Set line-height to at least 1.4 or 1.5 on body paragraphs.',
                        check_key='typography:line_height',
                        selector=sample.get('selector', 'p'),
                        verification_status='observed',
                    ))
                except AuditError:
                    pass
            else:
                self._check(run, 'typography:line_height', 'passed', meta, [ev['id']],
                            'Paragraph line-height meets readability ratio')

            return {'evidence_id': ev['id'], 'tokens_count': tokens_count,
                    'categories': data.get('categories', {}),
                    'palette': data.get('palette', []),
                    'typography': typo}

    # ------------------------------------------------------------------
    # D2 — Historical trend tracking
    # ------------------------------------------------------------------

    def trend(self, target: str, last_n: int = 10) -> dict:
        """Scan historical audit runs for the specified target URL/origin and compute quality trends."""
        with self.exclusive():
            return self.store.history(target, last_n)

    def finish(self, run_id, run_cleanup=True):
        with self.exclusive(run_id):
            run = self.store.load(run_id)
            if not self.store.is_active(run_id):
                raise AuditError('inactive_run', 'This run is not an active run')
            # Cleanup is bounded by the declared list, independent of exploration limits.
            if run_cleanup:
                for journey in run['spec']['journeys']:
                    cursor = run['cursors'][journey['id']]
                    if not cursor['touched']:
                        continue
                    for index in range(cursor['cleanup'], len(journey['cleanup'])):
                        cursor['cleanup'] = index + 1
                        self.store.save(run)
                        try:
                            self.browser.act(run, Action.model_validate(journey['cleanup'][index]), declared=True,
                                             changes_application_data=True)
                        except Exception as e:
                            run['cleanup_errors'].append({'journey_id': journey['id'], 'step': index,
                                                          'error': str(e), 'code': getattr(e, 'code', 'cleanup_error')})
                            break
            elif any(c['touched'] and c['cleanup'] < len(j['cleanup']) for j in run['spec']['journeys'] for c in [run['cursors'][j['id']]]):
                run['limitations'].append('Declared cleanup was skipped; application state may need manual restoration.')
            run['cleanup_errors'] += self.browser.restore(run)
            run['status'] = 'completed_with_limitations' if run['status'] == 'blocked' or run['cleanup_errors'] else 'completed'
            run['finished_at'] = now()
            self.store.save(run)
            self.store.remove_active(run_id)
            _log.info('run finished', extra={'run_id': run_id, 'status': run['status']})
            paths = export(self.store, run)
            comparison = None
            if run['spec'].get('baseline_run_id'):
                comparison = compare(self.store, self.store.load(run['spec']['baseline_run_id']), run)
            return {'status': run['status'], 'cleanup_errors': run['cleanup_errors'], **paths, 'comparison': comparison}

    def export(self, run_id):
        with self.exclusive():
            return export(self.store, self.store.load(run_id))

    def purge(self, run_id):
        with self.exclusive(run_id):
            return self.store.purge(run_id)

    def compare(self, before_id, after_id):
        with self.exclusive():
            return compare(self.store, self.store.load(before_id), self.store.load(after_id))

    def _fetch_sitemap_doc(self, run, url: str):
        js = f"""
        (async () => {{
            try {{
                const res = await fetch({json.dumps(url)}, {{ method: 'GET', headers: {{ 'Accept': 'application/xml, text/xml, */*' }} }});
                if (res.ok) {{
                    const text = await res.text();
                    return {{ ok: true, text: text.slice(0, 500000) }};
                }}
                return {{ ok: false, status: res.status }};
            }} catch (e) {{
                return {{ ok: false, error: String(e) }};
            }}
        }})()
        """
        try:
            resp = self.browser.evaluate(run, js, timeout=8)
        except Exception:
            return None
        if isinstance(resp, dict) and resp.get('ok') and resp.get('text'):
            return resp['text']
        return None

    @staticmethod
    def _path_too_deep(url: str, max_depth: int) -> bool:
        return len([s for s in urlsplit(url).path.split('/') if s]) > max_depth

    def _fetch_sitemap(self, run, base_url: str) -> list[str]:
        """BFS over sitemap documents with depth, fetch-count, origin and loop guards.

        Truncation is appended to run['limitations'] (caller persists the run).
        """
        limits = run['spec']['limits']
        max_depth = limits.get('sitemap_depth', 2)
        max_fetches = limits.get('sitemap_fetches', 10)
        max_path = limits.get('max_path_depth', 8)
        base_origin = origin(base_url)
        junk = re.compile(r'logout|signout|delete|remove|unsubscribe|checkout|purchase|confirm|\.(png|jpg|jpeg|gif|svg|pdf|css|js|webp|ico|woff|woff2)$', re.I)
        found_urls: list[str] = []
        visited: set[str] = set()
        fetches = 0
        depth_skipped = 0
        fetch_skipped = 0
        deep_dropped = 0
        for sm_path in ['/sitemap.xml', '/sitemap_index.xml', '/sitemap']:
            queue = [(base_origin + sm_path, 0)]
            while queue:
                sm_url, depth = queue.pop(0)
                if sm_url in visited:
                    continue
                if fetches >= max_fetches:
                    fetch_skipped += 1
                    continue
                visited.add(sm_url)
                fetches += 1
                xml_text = self._fetch_sitemap_doc(run, sm_url)
                if not xml_text:
                    continue
                locs = re.findall(r'<loc>\s*(https?://[^<\s]+)\s*</loc>', xml_text, re.I)
                if re.search(r'<sitemapindex', xml_text, re.I):
                    for loc in locs:
                        child = clean_url(loc)
                        if origin(child) != base_origin or child in visited:
                            continue
                        if depth >= max_depth:
                            depth_skipped += 1
                        else:
                            queue.append((child, depth + 1))
                    continue
                for loc in locs:
                    cleaned = clean_url(loc)
                    if origin(cleaned) != base_origin or cleaned in found_urls or junk.search(cleaned):
                        continue
                    if self._path_too_deep(cleaned, max_path):
                        deep_dropped += 1
                        continue
                    found_urls.append(cleaned)
            if found_urls:
                break
        notes = run.setdefault('limitations', [])
        if depth_skipped:
            notes.append(f'Sitemap discovery truncated: depth limit {max_depth} reached ({depth_skipped} nested sitemaps not fetched)')
        if fetch_skipped:
            notes.append(f'Sitemap discovery truncated: fetch limit {max_fetches} reached ({fetch_skipped} sitemaps not fetched)')
        if deep_dropped:
            notes.append(f'Sitemap discovery dropped {deep_dropped} URLs deeper than {max_path} path segments')
        return found_urls[:500]

    def discover(self, spec):
        started = self.start(spec)
        rid = started['run_id']
        queue, seen = [spec.url], set()
        run = self.store.load(rid)
        if getattr(spec, 'crawl_sitemap', True):
            try:
                before = len(run['limitations'])
                for sm_url in self._fetch_sitemap(run, spec.url):
                    if sm_url not in queue and sm_url not in seen:
                        queue.append(sm_url)
                if len(run['limitations']) != before:
                    self.store.save(run)
            except Exception:
                pass
        try:
            while queue and len(seen) < spec.limits.pages:
                url = queue.pop(0)
                if url in seen:
                    continue
                seen.add(url)
                self.act(rid, Action(action='navigate', target=url))
                snap = self.inspect(rid)
                # Only ordinary same-origin links. Potential effect endpoints are excluded.
                for link in snap['links']:
                    link_url = link['url']
                    u = urlsplit(link_url)
                    if origin(link_url) == origin(spec.url) and u.scheme in {'http', 'https'} and not u.query and not re.search(r'logout|signout|delete|remove|unsubscribe|checkout|purchase|confirm|\.(png|jpg|jpeg|gif|svg|pdf|css|js|webp|ico|woff|woff2)$', u.path, re.I):
                        if link_url not in seen and link_url not in queue and not self._path_too_deep(link_url, spec.limits.max_path_depth):
                            queue.append(link_url)
                for viewport in spec.viewports:
                    self.capture(rid, label='page', viewport=viewport)
                    self.accessibility(rid, label='page')
            for journey in spec.journeys:
                for index, step in enumerate(journey.steps):
                    self.act(rid, step, journey.id, index)
                self.capture(rid, label='journey:' + journey.id, journey_id=journey.id)
            return self.finish(rid)
        except Exception:
            # Preserve evidence and attempt only declared cleanup; never claim a successful audit.
            try:
                run = self.store.load(rid)
                run['status'] = 'blocked'
                self.store.save(run)
                self.finish(rid)
            except Exception:
                pass
            raise

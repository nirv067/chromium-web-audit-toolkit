from __future__ import annotations

import base64
import json
import logging
import time
from importlib.resources import files
from urllib.parse import urlsplit

from .storage import AuditError, clean_url, ensure_network_target, origin

_log = logging.getLogger(__name__)


def cumulative_layout_shift(entries):
    """Return the Core Web Vitals CLS score using 1s gap / 5s session windows."""
    eligible = sorted((e for e in entries if not e.get('hadRecentInput')),
                      key=lambda e: e['startTime'])
    score = session = 0.0
    session_start = previous = None
    for entry in eligible:
        at = float(entry['startTime'])
        value = float(entry['value'])
        if session_start is None or at - previous > 1000 or at - session_start > 5000:
            session, session_start = value, at
        else:
            session += value
        score = max(score, session)
        previous = at
    return round(score * 1000) / 1000


class Browser:
    def __init__(self, bridge):
        self.bridge = bridge

    def pages(self):
        return self.bridge.call({'type': 'list_tabs'}, timeout=10)

    def select(self, tab: int, expected_origin: str, allow_private_network=False):
        pages = self.pages()
        page = next((p for p in pages if p['tabId'] == tab), None)
        if not page:
            raise AuditError('tab_missing', 'Selected tab is closed; select another page explicitly')
        if origin(page['url']) != expected_origin:
            raise AuditError('out_of_scope', 'Tab is outside the audit origin')
        ensure_network_target(page['url'], allow_private_network)
        self.bridge.call({'type': 'attach', 'tabId': tab, 'expectedOrigin': expected_origin,
                          'allowPrivateNetwork': allow_private_network})
        self.bridge.call({'type': 'activate_tab', 'tabId': tab})
        return page

    def create(self, url, allow_private_network=False):
        _log.debug('opening audit tab', extra={'url': clean_url(url)})
        # Attach before the first network request so the extension can block redirects.
        created = self.bridge.call({'type': 'create_tab', 'url': 'about:blank'})
        self.bridge.call({'type': 'attach', 'tabId': created['tabId'], 'expectedOrigin': origin(url),
                          'allowPrivateNetwork': allow_private_network})
        self.bridge.call({'type': 'navigate', 'tabId': created['tabId'], 'expectedOrigin': origin(url),
                          'allowPrivateNetwork': allow_private_network, 'url': url})
        # chrome.tabs.create can resolve before the new tab acquires its URL.
        # Poll only the returned ID; never create again or select another page.
        until = time.monotonic() + 15
        while time.monotonic() < until:
            page = next((p for p in self.pages() if p['tabId'] == created['tabId']), None)
            if page and origin(page['url']) == origin(url):
                return page
            time.sleep(0.1)
        raise AuditError('new_tab_not_ready', f"Created tab {created['tabId']} did not become ready; select it explicitly after it loads")

    def call(self, run, command, timeout=30):
        return self.bridge.call({**command, 'tabId': run['tab_id'], 'expectedOrigin': run['origin']}, timeout)

    def cdp(self, run, method, params=None):
        return self.call(run, {'type': 'cdp', 'method': method, 'params': params or {}})['result']

    def evaluate(self, run, expression, timeout=30):
        return self.call(run, {'type': 'eval', 'expression': expression, 'awaitPromise': True}, timeout).get('value')

    def inspect(self, run):
        until = time.monotonic() + 10
        script = files('chromium_audit').joinpath('assets/inspect.js').read_text()
        while True:
            try:
                result = self.evaluate(run, script, timeout=5)
            except AuditError as e:
                if not any(text in str(e) for text in ['Execution context was destroyed', 'Cannot find context', 'Inspected target navigated']):
                    raise
                result = None
            if result and not result.get('pending'):
                break
            if time.monotonic() >= until:
                raise AuditError('page_timeout', 'Page body was unavailable during inspection; inspect again after loading')
            time.sleep(0.1)
        path = urlsplit(result.get('url', '')).path.rstrip('/').lower()
        login_route = path.endswith(('/login', '/signin', '/sign-in', '/auth'))
        password_field = any(e.get('type') == 'password' for e in result['elements'])
        if run['spec'].get('requires_authentication') and (password_field or login_route):
            raise AuditError('authentication_required', 'The selected page is on a sign-in route; sign in manually in the selected browser and resume')
        result['url'] = clean_url(result['url'])
        for row in result['links']:
            row['url'] = clean_url(row['url'])
        for row in result['elements']:
            if row.get('href'):
                row['href'] = clean_url(row['href'])
        for row in result['frames']:
            row['src'] = clean_url(row['src'])
        return result

    def diagnostics(self, run):
        network = self.call(run, {'type': 'network', 'limit': 50})
        for row in network.get('requests', []):
            row['url'] = clean_url(row['url'])
        console = self.call(run, {'type': 'console', 'limit': 100})
        if network.get('restored') or console.get('restored'):
            note = ('Browser extension restarted mid-audit; network and console evidence recorded before '
                    'the restart is incomplete.')
            if note not in run.setdefault('limitations', []):
                run['limitations'].append(note)
        return {'network': network, 'console': console,
                'scope': 'Selected tab since debugger attachment; no request headers, cookies or response bodies collected'}

    def wait_ready(self, run, timeout=10):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            try:
                if self.evaluate(run, 'document.readyState') in {'interactive', 'complete'}:
                    return
            except AuditError as e:
                if e.code in {'out_of_scope', 'tab_missing'}:
                    raise
            time.sleep(0.1)
        raise AuditError('page_timeout', 'Page did not become ready before the timeout')

    def viewport(self, run, width, height):
        is_mobile = width <= 500
        self.cdp(run, 'Emulation.setDeviceMetricsOverride',
                 {'width': width, 'height': height, 'deviceScaleFactor': 1, 'mobile': is_mobile})
        self.cdp(run, 'Emulation.setTouchEmulationEnabled',
                 {'enabled': is_mobile, 'maxTouchPoints': 5 if is_mobile else 1})
        self.evaluate(run, 'new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))')

    def set_network_profile(self, run, profile: str):
        profiles = {
            'broadband': {'offline': False, 'latency': 4, 'downloadThroughput': 100 * 1024 * 1024 // 8, 'uploadThroughput': 50 * 1024 * 1024 // 8},
            '4g_fast': {'offline': False, 'latency': 20, 'downloadThroughput': 25 * 1024 * 1024 // 8, 'uploadThroughput': 10 * 1024 * 1024 // 8},
            '4g_slow': {'offline': False, 'latency': 100, 'downloadThroughput': 4 * 1024 * 1024 // 8, 'uploadThroughput': 1500 * 1024 // 8},
            '3g': {'offline': False, 'latency': 300, 'downloadThroughput': 750 * 1024 // 8, 'uploadThroughput': 250 * 1024 // 8},
            'offline': {'offline': True, 'latency': 0, 'downloadThroughput': 0, 'uploadThroughput': 0},
        }
        params = profiles.get(profile, profiles['broadband'])
        return self.cdp(run, 'Network.emulateNetworkConditions', params)

    def restore(self, run):
        errors = []
        try:
            # The debugger may have been detached or left on another tab after navigation.
            # Re-select the recorded tab before viewport cleanup.
            self.select(run['tab_id'], run['origin'], run['spec'].get('allow_private_network', False))
        except AuditError as e:
            errors.append({'operation': 'reattach_for_restore', 'code': e.code, 'error': str(e)})
            try:
                self.bridge.call({'type': 'detach', 'tabId': run['tab_id']})
            except AuditError as detach_error:
                errors.append({'operation': 'detach', 'code': detach_error.code, 'error': str(detach_error)})
            return errors
        try:
            self.bridge.call({'type': 'cdp', 'tabId': run['tab_id'],
                              'method': 'Network.emulateNetworkConditions',
                              'params': {'offline': False, 'latency': 0, 'downloadThroughput': -1, 'uploadThroughput': -1}})
        except AuditError:
            pass
        try:
            self.bridge.call({'type': 'cdp', 'tabId': run['tab_id'],
                              'method': 'Emulation.setTouchEmulationEnabled', 'params': {'enabled': False}})
        except AuditError:
            pass
        try:
            self.bridge.call({'type': 'cdp', 'tabId': run['tab_id'],
                              'method': 'Emulation.clearDeviceMetricsOverride', 'params': {}})
        except AuditError as e:
            errors.append({'operation': 'restore_viewport', 'code': e.code, 'error': str(e)})
        try:
            self.bridge.call({'type': 'detach', 'tabId': run['tab_id']})
        except AuditError as e:
            errors.append({'operation': 'detach', 'code': e.code, 'error': str(e)})
        return errors

    def handle_dialog(self, run, accept=True, prompt_text=None):
        """Accept or dismiss an open JavaScript alert/confirm/prompt dialog."""
        payload = {'type': 'dialog', 'accept': accept}
        if prompt_text is not None:
            payload['promptText'] = prompt_text
        return self.call(run, payload)

    def screenshot(self, run):
        data = self.cdp(run, 'Page.captureScreenshot', {'format': 'png', 'captureBeyondViewport': False})
        return base64.b64decode(data['data'], validate=True)

    def element_info(self, run, target):
        return self.evaluate(run, '''(() => {
          const t=TARGET;
          const queryDeep=(root,sel)=>{
            const out=[];const seen=new Set();
            const visit=(node)=>{
              if(!node||!node.querySelectorAll)return;
              for(const m of node.querySelectorAll(sel)){if(!seen.has(m)){seen.add(m);out.push(m);}}
              for(const c of node.querySelectorAll('*')){if(c.shadowRoot)visit(c.shadowRoot);}
            };
            visit(root);return out;
          };
          let all;
          if(t.startsWith('ref:')) all=[window.__chromiumAuditRefs?.get(t.slice(4))];
          else {
            all=[document];
            for(const rawPart of t.split(' >> ')) {
              const subparts=rawPart.split(' >>> ');
              for(let idx=0;idx<subparts.length;idx++){
                const part=subparts[idx].trim();
                if(idx>0) all=all.map(e=>e.shadowRoot).filter(Boolean);
                if(!part) continue;
                if(part.startsWith('has-text=')) all=all.filter(e=>(e.innerText||e.textContent||'').includes(part.slice(9)));
                else {
                  const sel=part.startsWith('css=')?part.slice(4):part;
                  all=all.flatMap(e=>queryDeep(e,sel));
                }
              }
            }
          }
          const visible=all.filter(e=>e?.isConnected&&e.getClientRects().length&&getComputedStyle(e).visibility!=='hidden'&&getComputedStyle(e).display!=='none');
          if(visible.length!==1)throw new Error('Target must identify exactly one visible connected element');
          const e=visible[0];e.scrollIntoView({block:'center'}); const b=e.getBoundingClientRect();
          const submitControl=e.closest('button,input[type=submit],input[type=image]');
          const form=submitControl?.form||e.closest('form');
          window.__chromiumAuditTarget=e;
          return {x:b.x+b.width/2,y:b.y+b.height/2,width:b.width,height:b.height,
            tag:e.tagName.toLowerCase(),type:e.type||e.getAttribute('type'),role:e.getAttribute('role'),
            submit:!!(form&&submitControl&&(submitControl.type==='submit'||submitControl.type==='image')),
            inForm:!!form,
            expanded:e.hasAttribute('aria-expanded'),disabled:!!(e.disabled||e.getAttribute('aria-disabled')==='true'),
            contenteditable:!!e.isContentEditable,href:e.tagName==='A'?e.href:null};
        })()'''.replace('TARGET', json.dumps(target)))

    def element_bounds(self, run, target: str):
        """Resolve the bounding rectangle {x, y, width, height} of an element without scrolling."""
        try:
            return self.evaluate(run, '''(() => {
                const t = TARGET;
                let el = null;
                if (t.startsWith('ref:')) el = window.__chromiumAuditRefs?.get(t.slice(4));
                else {
                    try { el = document.querySelector(t); } catch(e){}
                }
                if (!el || !el.isConnected) return null;
                const b = el.getBoundingClientRect();
                return {x: Math.round(b.x), y: Math.round(b.y), width: Math.round(b.width), height: Math.round(b.height)};
            })()'''.replace('TARGET', json.dumps(target)))
        except Exception:
            return None

    def performance(self, run):
        """Extract Core Web Vitals and browser timing metrics."""
        js = """
        (() => {
            const nav = performance.getEntriesByType('navigation')[0] || {};
            const ttfb = nav.responseStart ? Math.round(nav.responseStart - nav.startTime) : null;
            const domInteractive = nav.domInteractive ? Math.round(nav.domInteractive) : null;
            const loadTime = nav.loadEventEnd ? Math.round(nav.loadEventEnd) : null;

            const paint = performance.getEntriesByType('paint');
            const fcpEntry = paint.find(p => p.name === 'first-contentful-paint');
            const fcp = fcpEntry ? Math.round(fcpEntry.startTime) : null;

            const lcpEntries = performance.getEntriesByType('largest-contentful-paint');
            const lcp = lcpEntries.length ? Math.round(lcpEntries[lcpEntries.length - 1].startTime) : null;

            const cls_entries = performance.getEntriesByType('layout-shift').map(e => ({
                startTime: e.startTime, value: e.value, hadRecentInput: e.hadRecentInput
            }));

            const longTasks = performance.getEntriesByType('longtask') || [];
            const longTaskDuration = longTasks.reduce((sum, t) => sum + t.duration, 0);

            return {
                ttfb_ms: ttfb,
                fcp_ms: fcp,
                lcp_ms: lcp,
                cls_entries: cls_entries,
                dom_interactive_ms: domInteractive,
                load_time_ms: loadTime,
                long_task_count: longTasks.length,
                long_task_duration_ms: Math.round(longTaskDuration),
            };
        })()
        """
        metrics = self.evaluate(run, js) or {}
        metrics['cls'] = cumulative_layout_shift(metrics.pop('cls_entries', []))
        try:
            cdp_metrics = self.cdp(run, 'Performance.getMetrics', {})
            m_dict = {m['name']: m['value'] for m in cdp_metrics.get('metrics', [])}
            metrics['js_heap_used_bytes'] = int(m_dict.get('JSHeapUsedSize', 0))
            metrics['js_heap_total_bytes'] = int(m_dict.get('JSHeapTotalSize', 0))
            metrics['dom_nodes'] = int(m_dict.get('Nodes', 0))
        except Exception:
            pass
        return metrics

    def _resolve_key(self, combo: str):
        """Parse a key or modifier+key chord into CDP Input.dispatchKeyEvent parameters."""
        keys = {
            'Enter': ('Enter', 'Enter', 13, '\r'),
            'Tab': ('Tab', 'Tab', 9, None),
            'Escape': ('Escape', 'Escape', 27, None),
            'ArrowDown': ('ArrowDown', 'ArrowDown', 40, None),
            'ArrowUp': ('ArrowUp', 'ArrowUp', 38, None),
            'ArrowLeft': ('ArrowLeft', 'ArrowLeft', 37, None),
            'ArrowRight': ('ArrowRight', 'ArrowRight', 39, None),
            'Space': (' ', 'Space', 32, ' '),
            'Backspace': ('Backspace', 'Backspace', 8, None),
            'Delete': ('Delete', 'Delete', 46, None),
            'Home': ('Home', 'Home', 36, None),
            'End': ('End', 'End', 35, None),
            'PageUp': ('PageUp', 'PageUp', 33, None),
            'PageDown': ('PageDown', 'PageDown', 34, None),
        }
        mod_bits = {'Alt': 1, 'Control': 2, 'Ctrl': 2, 'Meta': 4, 'Cmd': 4, 'Shift': 8}
        parts = [p.strip() for p in combo.split('+') if p.strip()]
        if not parts:
            raise AuditError('unsupported_key', 'Provide a key name or modifier chord')
        modifiers = 0
        for mod in parts[:-1]:
            if mod not in mod_bits:
                raise AuditError('unsupported_key', f'Unsupported modifier: {mod}')
            modifiers |= mod_bits[mod]
        key_name = parts[-1]
        if key_name in keys:
            key, code, vk, text = keys[key_name]
            return key, code, vk, text, modifiers
        if len(key_name) == 1 and key_name.isalnum():
            upper = key_name.upper()
            code = f'Digit{upper}' if upper.isdigit() else f'Key{upper}'
            return key_name, code, ord(upper), key_name if modifiers == 0 else None, modifiers
        raise AuditError('unsupported_key', f'Unsupported key: {combo}')

    @staticmethod
    def _is_offset(val: str) -> bool:
        try:
            [float(p.strip()) for p in val.split(',', 1)]
            return True
        except ValueError:
            return False

    def act(self, run, action, declared=False, changes_application_data=False):
        if action.action == 'navigate':
            u = urlsplit(action.target)
            if u.scheme not in {'http', 'https'} or u.username or u.password or origin(action.target) != run['origin']:
                raise AuditError('out_of_scope', 'Navigation must stay within the audit origin')
            ensure_network_target(action.target, run.get('spec', {}).get('allow_private_network', False))
            self.call(run, {'type': 'navigate', 'url': action.target,
                            'expectedOrigin': run['origin'],
                            'allowPrivateNetwork': run.get('spec', {}).get('allow_private_network', False)})
            self.wait_ready(run)
            return {'navigated': clean_url(action.target)}
        if action.action == 'wait':
            if not action.target:
                self.wait_ready(run)
            else:
                until = time.monotonic() + 10
                while True:
                    try:
                        self.element_info(run, action.target)
                        break
                    except AuditError as e:
                        if e.code in {'out_of_scope', 'tab_missing'}:
                            raise
                    except Exception:
                        pass
                    if time.monotonic() >= until:
                        raise AuditError('wait_timeout', 'Expected selector did not appear')
                    time.sleep(0.1)
            return {'ready': True}
        if action.action == 'scroll':
            if action.target:
                self.element_info(run, action.target)
            val = (action.value or '').strip().lower()
            if val == 'top':
                self.evaluate(run, 'window.scrollTo(0, 0)')
            elif val == 'bottom':
                self.evaluate(run, 'window.scrollTo(0, document.documentElement.scrollHeight)')
            elif val == 'up':
                self.evaluate(run, 'window.scrollBy(0, -Math.round(window.innerHeight * 0.8))')
            elif val == 'down' or (not action.target and not val):
                self.evaluate(run, 'window.scrollBy(0, Math.round(window.innerHeight * 0.8))')
            elif val:
                try:
                    dy = int(val)
                except ValueError as exc:
                    raise AuditError('invalid_scroll', 'Scroll value must be top, bottom, up, down, or pixel integer') from exc
                self.evaluate(run, f'window.scrollBy(0, {dy})')
            self.evaluate(run, 'new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))')
            return {'scrolled': True}
        if action.action == 'press_key':
            if not declared:
                raise AuditError('journey_required', 'Keyboard actions require a declared journey step')
            if action.value.split('+')[-1].strip().lower() in {'enter', 'return'} and not changes_application_data:
                raise AuditError('cleanup_required', 'Enter key actions require a mutating journey with cleanup')
            if action.target:
                self.element_info(run, action.target)
                self.evaluate(run, 'window.__chromiumAuditTarget.focus()')
            key, code, vk, text, modifiers = self._resolve_key(action.value)
            base_evt = {'key': key, 'code': code, 'windowsVirtualKeyCode': vk, 'modifiers': modifiers}
            self.cdp(run, 'Input.dispatchKeyEvent', {'type': 'keyDown', **base_evt, **({'text': text} if text else {})})
            self.cdp(run, 'Input.dispatchKeyEvent', {'type': 'keyUp', **base_evt})
            return {'key': action.value}
        info = self.element_info(run, action.target)
        if info['disabled']:
            raise AuditError('disabled_element', 'Target control is disabled')
        if action.action in {'click', 'double_click'} and info.get('submit') and not changes_application_data:
            raise AuditError('cleanup_required', 'Form submission requires a mutating journey with cleanup')
        if action.action == 'hover':
            if not declared:
                raise AuditError('journey_required', 'Hover actions require a declared journey')
            self.cdp(run, 'Input.dispatchMouseEvent', {'type': 'mouseMoved', 'x': info['x'], 'y': info['y']})
            return {'hovered': True}
        if action.action == 'drag':
            if not declared:
                raise AuditError('journey_required', 'Drag actions require a declared journey step')
            src_x, src_y = info['x'], info['y']
            val = (action.value or '').strip()
            if val.startswith('offset:') or (',' in val and self._is_offset(val)):
                raw = val.removeprefix('offset:')
                try:
                    dx, dy = [float(p.strip()) for p in raw.split(',', 1)]
                except ValueError as exc:
                    raise AuditError('invalid_drag', 'Drag offset must be dx,dy or a destination selector') from exc
                dest_x, dest_y = src_x + dx, src_y + dy
            else:
                dest_info = self.element_info(run, val)
                dest_x, dest_y = dest_info['x'], dest_info['y']
            self.cdp(run, 'Input.dispatchMouseEvent', {'type': 'mouseMoved', 'x': src_x, 'y': src_y})
            self.cdp(run, 'Input.dispatchMouseEvent', {'type': 'mousePressed', 'x': src_x, 'y': src_y, 'button': 'left', 'clickCount': 1})
            steps = 8
            for i in range(1, steps + 1):
                ix = src_x + (dest_x - src_x) * (i / steps)
                iy = src_y + (dest_y - src_y) * (i / steps)
                self.cdp(run, 'Input.dispatchMouseEvent', {'type': 'mouseMoved', 'x': ix, 'y': iy, 'button': 'left', 'buttons': 1})
            self.cdp(run, 'Input.dispatchMouseEvent', {'type': 'mouseReleased', 'x': dest_x, 'y': dest_y, 'button': 'left', 'clickCount': 1})
            return {'dragged': True}
        if action.action == 'fill':
            if not declared:
                raise AuditError('journey_required', 'Filling inputs requires a declared journey step')
            if not changes_application_data:
                raise AuditError('cleanup_required', 'Form input requires a mutating journey with cleanup')
            if info['type'] in {'password', 'file', 'hidden'}:
                raise AuditError('manual_input', 'Passwords and file selection require manual input in the selected browser')
            if info['tag'] == 'select':
                selected = self.evaluate(run, '''(() => {
                  const el = window.__chromiumAuditTarget;
                  const val = VALUE;
                  const opt = [...el.options].find(o => o.value === val || (o.textContent || '').trim() === val);
                  if (!opt) throw new Error('Select option not found: ' + val);
                  el.value = opt.value;
                  el.dispatchEvent(new Event('input', {bubbles: true}));
                  el.dispatchEvent(new Event('change', {bubbles: true}));
                  return el.value;
                })()'''.replace('VALUE', json.dumps(action.value)))
                return {'filled': True, 'value': selected}
            if info.get('contenteditable'):
                self.evaluate(run, '''(() => {
                  const el = window.__chromiumAuditTarget;
                  el.focus();
                  const range = document.createRange();
                  range.selectNodeContents(el);
                  const sel = window.getSelection();
                  sel.removeAllRanges();
                  sel.addRange(range);
                  if (!VALUE) { range.deleteContents(); el.dispatchEvent(new Event('input', {bubbles: true})); }
                })()'''.replace('VALUE', json.dumps(action.value)))
                if action.value:
                    self.cdp(run, 'Input.insertText', {'text': action.value})
                return {'filled': True}
            if info['tag'] not in {'input', 'textarea'}:
                raise AuditError('unsupported_input', 'Only inputs, textareas, selects, and contenteditable regions can be filled')
            self.evaluate(run, "window.__chromiumAuditTarget.focus(); window.__chromiumAuditTarget.select()")
            if action.value:
                self.cdp(run, 'Input.insertText', {'text': action.value})
            else:
                self.evaluate(run, '''(() => {
                  const el = window.__chromiumAuditTarget;
                  const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, '');
                  el.dispatchEvent(new Event('input', {bubbles: true}));
                  el.dispatchEvent(new Event('change', {bubbles: true}));
                })()''')
            return {'filled': True}
        if not declared and not (info['role'] == 'tab' or info['expanded'] or info['tag'] == 'summary'):
            raise AuditError('journey_required', 'This click requires a declared test journey; discovery only toggles tabs, menus and details')
        for count in range(1, 3 if action.action == 'double_click' else 2):
            for kind in ['mousePressed', 'mouseReleased']:
                self.cdp(run, 'Input.dispatchMouseEvent', {'type': kind, 'x': info['x'], 'y': info['y'],
                                                          'button': 'left', 'clickCount': count})
        return {'clicked': True}

    def accessibility(self, run):
        axe = files('chromium_audit').joinpath('assets/axe.min.js').read_text()
        self.evaluate(run, axe, timeout=30)
        inject_frames_js = '''(() => {
          const axeSrc = AXE_SRC;
          const blocked = [];
          for (const f of document.querySelectorAll('iframe')) {
            try {
              if (f.contentWindow && f.contentDocument) {
                if (!f.contentWindow.axe) f.contentWindow.eval(axeSrc);
              } else {
                blocked.push({src: f.src, reason: 'Cross-origin or sandboxed frame not scanned individually'});
              }
            } catch (e) {
              blocked.push({src: f.src, reason: 'Cross-origin or sandboxed frame not scanned individually'});
            }
          }
          window.__chromiumAuditFrameLimitations = blocked;
        })()'''.replace('AXE_SRC', json.dumps(axe))
        self.evaluate(run, inject_frames_js, timeout=30)
        return self.evaluate(run, '''axe.run(document, {runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}}).then(r=>({
          engine:r.testEngine,url:location.href,timestamp:r.timestamp,
          violations:r.violations.map(v=>({id:v.id,impact:v.impact,description:v.description,help:v.help,helpUrl:v.helpUrl,tags:v.tags,nodes:v.nodes.map(n=>({target:n.target,failureSummary:n.failureSummary}))})),
          incomplete:r.incomplete.map(v=>({id:v.id,description:v.description,nodes:v.nodes.map(n=>({target:n.target}))})),
          passes:r.passes.map(v=>v.id),inapplicable:r.inapplicable.map(v=>v.id),
          frame_limitations:window.__chromiumAuditFrameLimitations||[]
        }))''', timeout=60)

    def design_tokens_and_typography(self, run):
        """Extract declared CSS custom properties, audit token usage, inspect typography hierarchy,
        and aggregate rendered color palette.
        """
        js = """
        (() => {
            const declaredTokens = {};
            try {
                for (const sheet of document.styleSheets) {
                    try {
                        const rules = sheet.cssRules || [];
                        for (const rule of rules) {
                            const sel = (rule.selectorText || '').toLowerCase();
                            if (sel === ':root' || sel === 'html' || sel === 'body') {
                                for (let i = 0; i < rule.style.length; i++) {
                                    const prop = rule.style[i];
                                    if (prop.startsWith('--')) {
                                        declaredTokens[prop] = rule.style.getPropertyValue(prop).trim();
                                    }
                                }
                            }
                        }
                    } catch (e) {}
                }
            } catch (e) {}

            const categorized = {color: {}, spacing: {}, typography: {}, radius: {}, shadow: {}, other: {}};
            for (const [k, v] of Object.entries(declaredTokens)) {
                const lk = k.toLowerCase();
                if (lk.includes('color') || lk.includes('primary') || lk.includes('secondary') ||
                    lk.includes('accent') || lk.includes('bg') || lk.includes('surface') ||
                    v.startsWith('#') || v.startsWith('rgb') || v.startsWith('hsl')) {
                    categorized.color[k] = v;
                } else if (lk.includes('space') || lk.includes('spacing') || lk.includes('gap') ||
                           lk.includes('pad') || lk.includes('margin') ||
                           v.endsWith('px') || v.endsWith('rem') || v.endsWith('em')) {
                    categorized.spacing[k] = v;
                } else if (lk.includes('font') || lk.includes('text') || lk.includes('line-height') || lk.includes('weight')) {
                    categorized.typography[k] = v;
                } else if (lk.includes('radius') || lk.includes('round')) {
                    categorized.radius[k] = v;
                } else if (lk.includes('shadow') || lk.includes('elevation')) {
                    categorized.shadow[k] = v;
                } else {
                    categorized.other[k] = v;
                }
            }

            const elements = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6, p, button, a, input, select, textarea, code, pre, span')].slice(0, 300);
            const colorCounts = {};
            const bodyFonts = new Set();
            const monospaceIssues = [];
            const lineHeightIssues = [];
            let hardcodedColorCount = 0;

            const isVisible = el => {
                if (!el.getClientRects().length) return false;
                const s = getComputedStyle(el);
                return s.visibility !== 'hidden' && s.display !== 'none';
            };

            for (const el of elements) {
                if (!isVisible(el)) continue;
                const tag = el.tagName.toLowerCase();
                const cs = getComputedStyle(el);
                const color = cs.color;
                const bg = cs.backgroundColor;

                if (color && color !== 'rgba(0, 0, 0, 0)' && color !== 'transparent') {
                    colorCounts[color] = (colorCounts[color] || 0) + 1;
                }
                if (bg && bg !== 'rgba(0, 0, 0, 0)' && bg !== 'transparent') {
                    colorCounts[bg] = (colorCounts[bg] || 0) + 1;
                }

                const inlineColor = el.style.color || el.style.backgroundColor;
                if (inlineColor && !inlineColor.includes('var(')) {
                    hardcodedColorCount++;
                }

                if (tag === 'p') {
                    const ff = cs.fontFamily.split(',')[0].trim().replace(/['"]/g, '');
                    if (ff) bodyFonts.add(ff);
                    const fs = parseFloat(cs.fontSize) || 16;
                    const lh = parseFloat(cs.lineHeight) || fs * 1.2;
                    const text = el.innerText || '';
                    if (text.length > 80 && (lh / fs) < 1.3) {
                        lineHeightIssues.push({
                            selector: el.id ? '#' + el.id : (el.className ? '.' + el.className.split(' ')[0] : 'p'),
                            fontSize: fs,
                            lineHeight: lh,
                            ratio: Math.round((lh / fs) * 100) / 100,
                            snippet: text.slice(0, 60),
                        });
                    }
                }

                if (tag === 'code' || tag === 'pre') {
                    const ff = cs.fontFamily.toLowerCase();
                    const isMono = ff.includes('monospace') || ff.includes('mono') ||
                                   ff.includes('courier') || ff.includes('consolas') ||
                                   ff.includes('menlo') || ff.includes('code');
                    if (!isMono) {
                        monospaceIssues.push({
                            tag,
                            selector: el.id ? '#' + el.id : tag,
                            fontFamily: cs.fontFamily,
                            snippet: (el.innerText || '').slice(0, 40),
                        });
                    }
                }
            }

            const palette = Object.entries(colorCounts)
                .sort((a, b) => b[1] - a[1])
                .slice(0, 20)
                .map(([col, count]) => ({color: col, frequency: count}));

            return {
                tokens_count: Object.keys(declaredTokens).length,
                declared_tokens: declaredTokens,
                categories: categorized,
                hardcoded_color_instances: hardcodedColorCount,
                palette,
                typography: {
                    body_font_families: [...bodyFonts],
                    font_family_count: bodyFonts.size,
                    monospace_issues: monospaceIssues.slice(0, 10),
                    line_height_issues: lineHeightIssues.slice(0, 10),
                }
            };
        })()
        """
        return self.evaluate(run, js, timeout=15) or {}

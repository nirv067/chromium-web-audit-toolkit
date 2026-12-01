// Adapted from dia-mcp; MIT attribution and pinned revision in ../vendor/.
// Chromium Web Audit Bridge — command channel.
// The extension long-polls the local bridge for commands and executes them against a
// live browser tab through chrome.debugger (CDP 1.3). No launch flag, no restart.
//
// Commands: status, list_tabs, attach, detach, eval, cdp, navigate, snapshot,
//           click, click_text, fill, network, body, console, shot

const BRIDGE = 'http://127.0.0.1:9778';
let pairing = {};
async function loadPairing() { pairing = await chrome.storage.local.get(['token', 'clientId']); if (!pairing.clientId) { pairing.clientId = crypto.randomUUID(); await chrome.storage.local.set({clientId: pairing.clientId}); } }
function authHeaders() { return {'Authorization': 'Bearer ' + (pairing.token || ''), 'X-Audit-Client': pairing.clientId || '', 'X-Audit-Extension': chrome.runtime.id}; }
let pairingPromise = null;
async function pairAutomatically() {
  if (pairingPromise) return pairingPromise;
  pairingPromise = (async () => {
    try {
      const response = await fetch(`${BRIDGE}/pair/${chrome.runtime.id}`, {
        cache: 'no-store', credentials: 'omit', headers: {'X-Audit-Extension': chrome.runtime.id},
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) {
        console.warn('[Chromium Audit Bridge] Automatic pairing returned HTTP', response.status);
        return false;
      }
      const result = await response.json();
      if (typeof result.token !== 'string' || result.token.length < 32) {
        console.warn('[Chromium Audit Bridge] Automatic pairing response did not contain a valid token.');
        return false;
      }
      await chrome.storage.local.set({token: result.token});
      pairing.token = result.token;
      console.info('[Chromium Audit Bridge] Paired automatically with the local toolkit.');
      return true;
    } catch (error) {
      console.warn('[Chromium Audit Bridge] Automatic pairing failed:', error?.name || 'Error', error?.message || 'Unknown error');
      return false;
    }
  })();
  try {
    return await pairingPromise;
  } finally {
    pairingPromise = null;
  }
}

async function bridgeStatus() {
  try {
    await loadPairing();
    let response = await fetch(BRIDGE + '/health', {cache: 'no-store', headers: authHeaders(), signal: AbortSignal.timeout(5000)});
    if (response.status === 401) {
      if (!await pairAutomatically()) return {ok: false, error: 'Pairing with the local toolkit failed; it will retry automatically.'};
      response = await fetch(BRIDGE + '/health', {cache: 'no-store', headers: authHeaders(), signal: AbortSignal.timeout(5000)});
    }
    const result = await response.json().catch(() => ({}));
    if (!response.ok) return {ok: false, error: result.error || 'Local toolkit is unavailable; reconnecting automatically.'};
    return result;
  } catch {
    return {ok: false, error: 'Local toolkit is unavailable; reconnecting automatically.'};
  }
}

let attachedTabId = null;
let attachedOrigin = null;
let attachedMainFrameId = null;
let allowPrivateNetwork = false;
let lastDialog = null;
let restored = false;        // true when this session was rebuilt after a worker restart
let restoredAt = null;       // ms epoch; net/console logs before this are incomplete
const SESSION_KEY = 'auditSession';
const net = new Map();       // requestId -> record
const consoleLog = [];       // {level, text, ts}
const MAX_LOG = 500;
const MAX_NETWORK_RECORDS = 1000;

function isPrivateUrl(value) {
  const host = new URL(value).hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (host === 'localhost' || /\.(localhost|local|internal|test|invalid)$/.test(host)) return true;
  const octets = host.split('.').map(Number);
  if (octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255)) {
    const [a, b] = octets;
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19));
  }
  return host === '::1' || host === '::' || /^(fc|fd|fe[89ab])/.test(host);
}

function post(path, payload) {
  return fetch(BRIDGE + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...authHeaders() },
    body: JSON.stringify(payload),
  }).catch(() => null);
}

// Keep the service worker alive while a tab is attached.
chrome.alarms.create('keepAlive', { periodInMinutes: 1 / 3 }); // every 20s
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'keepAlive' && attachedTabId != null) {
    // A no-op that keeps the worker alive during active audits.
    chrome.storage.local.get('clientId');
  }
});

// ---------- CDP send ----------
async function send(method, params = {}) {
  if (attachedTabId == null) throw new Error('not attached to a tab');
  const timeoutMs = 30000;
  return Promise.race([
    chrome.debugger.sendCommand({ tabId: attachedTabId }, method, params),
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`)), timeoutMs)
    ),
  ]);
}

// Only non-sensitive session metadata is persisted: never net/console logs.
async function persistSession() {
  try {
    await chrome.storage.session.set({[SESSION_KEY]: {tabId: attachedTabId, origin: attachedOrigin, allowPrivateNetwork}});
  } catch (e) {}
}
function forgetSession() {
  try { return Promise.resolve(chrome.storage.session.remove(SESSION_KEY)).catch(() => {}); } catch (e) { return Promise.resolve(); }
}

async function enableDomains() {
  await send('Runtime.enable');
  await send('Network.enable', { maxTotalBufferSize: 20000000, maxResourceBufferSize: 5000000 });
  await send('Page.enable');
  await send('Fetch.enable', { patterns: [{ urlPattern: '*', resourceType: 'Document', requestStage: 'Request' }] });
  const tree = await send('Page.getFrameTree');
  attachedMainFrameId = tree.frameTree.frame.id;
  await send('Log.enable');
  await send('DOM.enable');
}

// After the MV3 worker is killed all in-memory state is gone. Rebuild the session from
// the persisted metadata if the tab and its origin are unchanged. Logs restart empty.
async function restoreSession() {
  if (attachedTabId != null) return null;
  let saved;
  try { saved = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY]; } catch (e) { return null; }
  if (!saved) return null;
  try {
    const tab = await chrome.tabs.get(saved.tabId).catch(() => null);
    if (!tab || !saved.origin || !/^https?:/i.test(tab.url || '') || new URL(tab.url).origin !== saved.origin)
      throw new Error('tab gone or origin changed');
    try {
      await chrome.debugger.attach({ tabId: saved.tabId }, '1.3');
    } catch (e) {
      if (!/already attached/i.test(String(e && e.message ? e.message : e))) throw e;
    }
    attachedTabId = saved.tabId;
    attachedOrigin = saved.origin;
    allowPrivateNetwork = !!saved.allowPrivateNetwork;
    net.clear();
    consoleLog.length = 0;
    lastDialog = null;
    await enableDomains();
    restored = true;
    restoredAt = Date.now();
    return { tabId: attachedTabId, restoredAt };
  } catch (e) {
    if (attachedTabId != null) { try { await chrome.debugger.detach({ tabId: attachedTabId }); } catch (e2) {} }
    attachedTabId = null; attachedOrigin = null; attachedMainFrameId = null; allowPrivateNetwork = false;
    await forgetSession();
    return null;
  }
}
let restorePromise = null;
function restoreOnce() { return restorePromise || (restorePromise = restoreSession()); }

async function attach(tabId, expectedOrigin, allowPrivate = false) {
  if (attachedTabId === tabId) {
    if (attachedOrigin !== expectedOrigin) throw new Error('tab is already attached under a different origin policy');
    if (!allowPrivateNetwork && !!allowPrivate) throw new Error('cannot escalate allowPrivateNetwork on an active session; detach first');
    return { tabId, already: true };
  }
  if (attachedTabId != null) {
    try { await chrome.debugger.detach({ tabId: attachedTabId }); } catch (e) {}
    attachedTabId = null;
  }
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) throw new Error('no such tab: ' + tabId);
  if (!expectedOrigin) throw new Error('expectedOrigin is required');
  if (tab.url !== 'about:blank' && (!/^https?:/i.test(tab.url || '') || new URL(tab.url).origin !== expectedOrigin))
    throw new Error('cannot attach outside the approved origin');
  attachedOrigin = expectedOrigin;
  allowPrivateNetwork = !!allowPrivate;
  await chrome.debugger.attach({ tabId }, '1.3');
  attachedTabId = tabId;
  restored = false;
  restoredAt = null;
  await enableDomains();
  await persistSession();
  return { tabId, url: tab.url, title: tab.title };
}

async function detach() {
  if (attachedTabId != null) {
    try { await send('Fetch.disable'); } catch (e) {}
    try { await chrome.debugger.detach({ tabId: attachedTabId }); } catch (e) {}
    attachedTabId = null;
  }
  attachedOrigin = null;
  attachedMainFrameId = null;
  allowPrivateNetwork = false;
  restored = false;
  restoredAt = null;
  net.clear();
  consoleLog.length = 0;
  await forgetSession();
  return { detached: true };
}

// ---------- event capture ----------
chrome.debugger.onEvent.addListener((source, method, params) => {
  if (source.tabId !== attachedTabId) return;
  try {
    if (method === 'Network.requestWillBeSent') {
      const r = net.get(params.requestId) || { requestId: params.requestId };
      r.url = params.request.url;
      r.method = params.request.method;
      r.type = params.type;
      // Request headers are deliberately not collected.
      net.set(params.requestId, r);
      while (net.size > MAX_NETWORK_RECORDS) net.delete(net.keys().next().value);
    } else if (method === 'Network.responseReceived') {
      const r = net.get(params.requestId) || { requestId: params.requestId };
      r.status = params.response.status;
      r.mimeType = params.response.mimeType;
      if (!r.url) r.url = params.response.url;
      net.set(params.requestId, r);
    } else if (method === 'Network.loadingFinished') {
      const r = net.get(params.requestId);
      if (r) { r.finished = true; r.encodedBytes = params.encodedDataLength; }
    } else if (method === 'Network.loadingFailed') {
      const r = net.get(params.requestId);
      if (r) { r.failed = params.errorText; }
    } else if (method === 'Runtime.consoleAPICalled') {
      const text = (params.args || [])
        .map((a) => (a.value !== undefined ? String(a.value) : (a.description || a.type)))
        .join(' ');
      push({ level: params.type, text, ts: Date.now() });
    } else if (method === 'Log.entryAdded') {
      push({ level: params.entry.level || 'log', text: params.entry.text, url: params.entry.url, ts: Date.now() });
    } else if (method === 'Page.javascriptDialogOpening') {
      lastDialog = {
        type: params.type,
        message: params.message,
        defaultPrompt: params.defaultPrompt || '',
        url: params.url,
      };
    } else if (method === 'Fetch.requestPaused') {
      const topDocument = params.resourceType === 'Document' && params.frameId === attachedMainFrameId;
      if (topDocument) {
        let allowed = false;
        try {
          const target = new URL(params.request.url);
          allowed = target.origin === attachedOrigin && (allowPrivateNetwork || !isPrivateUrl(target.href));
        } catch (e) {}
        if (!allowed) {
          void send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'BlockedByClient' }).catch(() => {});
          return;
        }
      }
      void send('Fetch.continueRequest', { requestId: params.requestId }).catch(() => {});
    }
  } catch (e) {}
});

function push(entry) {
  consoleLog.push(entry);
  if (consoleLog.length > MAX_LOG) consoleLog.splice(0, consoleLog.length - MAX_LOG);
}

chrome.debugger.onDetach.addListener((source, reason) => {
  if (source.tabId === attachedTabId) {
    attachedTabId = null;
    attachedOrigin = null;
    attachedMainFrameId = null;
    allowPrivateNetwork = false;
    restored = false;
    restoredAt = null;
    net.clear();
    consoleLog.length = 0;
    forgetSession();
  }
});

// ---------- helpers ----------
async function evaluate(expression, awaitPromise = false) {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise });
  if (r.exceptionDetails) {
    throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'evaluate failed');
  }
  return r.result?.value;
}

async function summarizeA11y() {
  // Compact, agent-friendly element map: role + name + backendNodeId, no layout noise.
  const { nodes } = await send('Accessibility.getFullAXTree');
  return nodes
    .filter((n) => !n.ignored && n.role && n.name && n.name.value && n.backendDOMNodeId)
    .map((n) => ({ role: n.role.value, name: String(n.name.value).slice(0, 120), backendNodeId: n.backendDOMNodeId }))
    .slice(0, 400);
}

// ---------- command dispatch ----------
async function run(cmd) {
  if (Date.now() > cmd.expiresAt) throw new Error('Command expired before execution');
  if (cmd.tabId != null && !['attach', 'activate_tab', 'close_tab'].includes(cmd.type) && attachedTabId !== cmd.tabId) throw new Error('Wrong attached tab; select the intended page explicitly');
  if (cmd.type === 'navigate') {
    if (!cmd.expectedOrigin) throw new Error('expectedOrigin is required for navigate commands');
    const target = new URL(cmd.url);
    if (target.origin !== cmd.expectedOrigin || (!cmd.allowPrivateNetwork && isPrivateUrl(target.href)))
      throw new Error('Navigation is outside the approved origin or network scope');
  } else if (cmd.expectedOrigin && cmd.type !== 'attach') {
    const tab = await chrome.tabs.get(cmd.tabId);
    if (new URL(tab.url).origin !== cmd.expectedOrigin) throw new Error('Page left audit origin; sign in manually or select an in-scope page');
  }
  switch (cmd.type) {
    case 'status':
      return { attachedTabId, network: net.size, console: consoleLog.length, restored, restoredAt };

    case 'list_tabs': {
      const tabs = await chrome.tabs.query({});
      return tabs
        .filter((t) => /^https?:/i.test(t.url || ''))
        .map((t) => ({ tabId: t.id, title: t.title, url: t.url, active: t.active, windowId: t.windowId }));
    }

    case 'attach': {
      const tabId = cmd.tabId;
      if (!Number.isInteger(tabId)) throw new Error('Explicit tabId required');
      net.clear();
      consoleLog.length = 0;
      lastDialog = null;
      return attach(tabId, cmd.expectedOrigin, cmd.allowPrivateNetwork);
    }

    case 'create_tab': {
      const tab = await chrome.tabs.create({ url: cmd.url, active: cmd.active !== false });
      return { tabId: tab.id, url: tab.url || cmd.url, title: tab.title || '' };
    }

    case 'close_tab': {
      await chrome.tabs.remove(cmd.tabId);
      if (attachedTabId === cmd.tabId) await detach();
      return { closed: cmd.tabId };
    }

    case 'activate_tab': {
      const tab = await chrome.tabs.get(cmd.tabId);
      await chrome.tabs.update(cmd.tabId, { active: true });
      if (tab.windowId != null) await chrome.windows.update(tab.windowId, { focused: true });
      return { tabId: cmd.tabId, url: tab.url, title: tab.title };
    }

    case 'dialog': {
      await send('Page.handleJavaScriptDialog', {
        accept: cmd.accept !== false,
        ...(cmd.promptText != null ? { promptText: cmd.promptText } : {}),
      });
      lastDialog = null;
      return { handled: true };
    }

    case 'last_dialog':
      return { dialog: lastDialog };

    case 'detach':
      return detach();

    case 'eval':
      return { value: await evaluate(cmd.expression, !!cmd.awaitPromise) };

    case 'cdp':
      return { result: await send(cmd.method, cmd.params || {}) };

    case 'navigate': {
      const r = await send('Page.navigate', { url: cmd.url });
      if (r.errorText) throw new Error('Navigation failed: ' + r.errorText);
      return { frameId: r.frameId };
    }

    case 'snapshot':
      return { elements: await summarizeA11y() };

    case 'click': {
      const sel = cmd.selector;
      const expr = `(function(){var el=document.querySelector(${JSON.stringify(sel)});if(!el)throw new Error('not found: '+${JSON.stringify(sel)});el.scrollIntoView({block:'center'});el.click();return {tag:el.tagName,text:(el.innerText||'').slice(0,80)};})()`;
      return { clicked: await evaluate(expr) };
    }

    case 'click_text': {
      const t = cmd.text;
      const expr = `(function(){var t=${JSON.stringify(t)};var all=[...document.querySelectorAll('button,[role=button],a,input[type=submit],li,span,div')];var el=all.find(e=>((e.innerText||e.value||'').trim()===t)&&e.offsetParent!==null)||all.find(e=>((e.innerText||'').trim().toLowerCase()===t.toLowerCase())&&e.offsetParent!==null);if(!el)throw new Error('no visible element with text: '+t);el.scrollIntoView({block:'center'});el.click();return {tag:el.tagName,text:(el.innerText||'').slice(0,80)};})()`;
      return { clicked: await evaluate(expr) };
    }

    case 'fill': {
      const sel = cmd.selector, val = cmd.value;
      const expr = `(function(){var el=document.querySelector(${JSON.stringify(sel)});if(!el)throw new Error('not found: '+${JSON.stringify(sel)});el.focus();var proto=el.tagName==='TEXTAREA'?window.HTMLTextAreaElement.prototype:window.HTMLInputElement.prototype;var setter=Object.getOwnPropertyDescriptor(proto,'value').set;setter.call(el,${JSON.stringify(val)});el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));return el.value;})()`;
      return { value: await evaluate(expr) };
    }

    case 'network': {
      const limit = cmd.limit || 50;
      const rows = [...net.values()]
        .filter((r) => (cmd.filter ? (r.url || '').includes(cmd.filter) : true))
        .slice(-limit)
        .map((r) => ({
          requestId: r.requestId, method: r.method, status: r.status, type: r.type,
          mimeType: r.mimeType, bytes: r.encodedBytes, failed: r.failed || null,
          url: (r.url || '').slice(0, 300),
        }));
      return { count: rows.length, requests: rows };
    }

    case 'body': {
      const r = await send('Network.getResponseBody', { requestId: cmd.requestId });
      const raw = r.base64Encoded ? atob(r.body) : r.body;
      const max = cmd.max || 4000;
      return { base64Encoded: !!r.base64Encoded, length: raw.length, body: raw.slice(0, max) };
    }

    case 'console':
      return { entries: consoleLog.slice(-(cmd.limit || 100)) };

    case 'shot': {
      const r = await send('Page.captureScreenshot', { format: cmd.format || 'png' });
      return { format: cmd.format || 'png', base64: r.data };
    }

    default:
      throw new Error('unknown command: ' + cmd.type);
  }
}

// ---------- long-poll loop ----------
// Exactly one loop may run. The alarm and the wake events below can fire at any
// time, and two concurrent loops split commands between them: one holds a long
// poll the other never sees, so calls look random and time out.
let polling = false;
let backoffMs = 500;

async function pollLoop() {
  if (polling) return;
  polling = true;
  console.log('[Chromium Audit Bridge] pollLoop started');
  try {
    await restoreOnce();
    for (;;) {
      let cmd = null;
      try {
        await loadPairing();
        if (!pairing.token) {
          if (!await pairAutomatically()) {
            console.info('[Chromium Audit Bridge] Waiting for the local toolkit to start.');
            await new Promise(r => setTimeout(r, 2000));
            continue;
          }
        }
        console.log('[Chromium Audit Bridge] Polling /cmd');
        const res = await fetch(BRIDGE + '/cmd', { cache: 'no-store', headers: authHeaders(), signal: AbortSignal.timeout(25000) });
        console.log('[Chromium Audit Bridge] /cmd response status:', res.status);
        if (res.status === 401) {
          if (await pairAutomatically()) {
            backoffMs = 500;
            continue;
          }
          backoffMs = Math.min(Math.round(backoffMs * 1.5), 10000);
          await new Promise((r) => setTimeout(r, backoffMs));
          continue;
        }
        if (res.status === 200) {
          cmd = await res.json();
          backoffMs = 500;
        } else {
          backoffMs = Math.min(Math.round(backoffMs * 1.5), 10000);
          await new Promise((r) => setTimeout(r, backoffMs));
        }
      } catch (e) {
        backoffMs = Math.min(Math.round(backoffMs * 1.5), 10000);
        console.warn(`[Chromium Audit Bridge] Poll network error (${backoffMs}ms backoff):`, e);
        await new Promise((r) => setTimeout(r, backoffMs));
        continue;
      }
      if (!cmd || !cmd.id) continue;
      console.log('[Chromium Audit Bridge] Executing command:', cmd.type);
      let out;
      try {
        let result = await run(cmd);
        // Tell the toolkit that logs before restoredAt are incomplete.
        if (restored && attachedTabId != null && result && typeof result === 'object' && !Array.isArray(result) && result.restored === undefined)
          result = { ...result, restored, restoredAt };
        out = { id: cmd.id, ok: true, result };
        console.log('[Chromium Audit Bridge] Command success:', cmd.type);
      } catch (e) {
        console.error('[Chromium Audit Bridge] Command error:', cmd.type, e && e.name ? e.name : 'Error');
        out = { id: cmd.id, ok: false, error: String(e && e.message ? e.message : e) };
      }
      try {
        await post('/result', out);
      } catch (e) {
        // The bridge restarted mid-flight. Do not let this rejection kill the loop.
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
  } finally {
    polling = false;
  }
}

// Manifest V3 kills the worker after ~30s without a chrome.* call or event, and a
// pending fetch does not count. This heartbeat is the only thing keeping it alive
// while the bridge has nothing to send.
let heartbeat = null;
function startHeartbeat() {
  if (heartbeat) return;
  heartbeat = setInterval(() => {
    try {
      chrome.runtime.getPlatformInfo(() => void 0);
    } catch (e) {
      heartbeat = null;
    }
  }, 20000);
}

function wake() {
  startHeartbeat();
  pollLoop();
}

// MV3 suspends the worker after a short idle period; these events bring it back.
// 0.5 minutes is below Chromium's floor, so create() throws and nothing ever wakes the
// worker when the browser suspends it. One minute is the minimum that actually fires.
chrome.alarms.create('keepalive', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === 'keepalive') wake(); });
if (chrome.action && chrome.action.onClicked) chrome.action.onClicked.addListener(() => wake());
chrome.runtime.onMessage.addListener((m, s, reply) => {
  wake();
  if (m.type === 'status') {
    bridgeStatus().then(reply);
  } else {
    reply({ok:true});
  }
  return true;
});
chrome.tabs.onActivated.addListener(() => wake());
chrome.tabs.onUpdated.addListener(() => wake());
chrome.windows.onFocusChanged.addListener(() => wake());
chrome.runtime.onStartup.addListener(() => wake());
chrome.runtime.onInstalled.addListener(() => wake());

if (!globalThis.__AUDIT_TEST__) wake();

export { restoreSession, persistSession, detach, run, SESSION_KEY };

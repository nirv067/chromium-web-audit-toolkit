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

// sessions: tabId -> { origin, mainFrameId, allowPrivateNetwork, lastDialog, net, consoleLog }
const sessions = new Map();
const SESSIONS_KEY = 'auditSessions';
const MAX_LOG = 500;
const MAX_NETWORK_RECORDS = 1000;

// Backward-compat: single-tab accessors used by send/attach/detach/events
function activeSession() {
  return sessions.size > 0 ? sessions.values().next().value : null;
}
// Only unambiguous with exactly one session; with several, a tab-less command must not
// silently act on whichever tab happens to be first.
function activeTabId() {
  return sessions.size === 1 ? sessions.keys().next().value : null;
}
// Legacy globals pointing at the first session (kept for the keepAlive alarm check)
Object.defineProperty(globalThis, 'attachedTabId', { get: () => activeTabId() });

function isPrivateIPv4(octets) {
  const [a, b] = octets;
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19));
}

function isPrivateUrl(value) {
  const host = new URL(value).hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (host === 'localhost' || /\.(localhost|local|internal|test|invalid)$/.test(host)) return true;
  const octets = host.split('.').map(Number);
  if (octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255)) return isPrivateIPv4(octets);
  if (!host.includes(':')) return false;  // not an IPv6 literal; fc/fd/fe80 prefixes are legal hostnames
  // URL normalises ::ffff:a.b.c.d to ::ffff:xxxx:yyyy; judge the embedded IPv4 address.
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (mapped) {
    const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16);
    return isPrivateIPv4([hi >> 8, hi & 255, lo >> 8, lo & 255]);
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
  if (alarm.name === 'keepAlive' && sessions.size > 0) {
    // A no-op that keeps the worker alive during active audits.
    chrome.storage.local.get('clientId');
  }
});

// ---------- CDP send ----------
async function send(method, params = {}, tabId = null) {
  const tid = tabId ?? activeTabId();
  if (tid == null) throw new Error('not attached to a tab');
  const timeoutMs = 30000;
  let timer;
  try {
    return await Promise.race([
      chrome.debugger.sendCommand({ tabId: tid }, method, params),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`)), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

// Persist only non-sensitive metadata (one record per tabId); never net/console logs.
// The snapshot is written from the in-memory Map so it always reflects current state.
async function persistSessions() {
  const snap = {};
  for (const [tabId, s] of sessions) snap[tabId] = { tabId, origin: s.origin, allowPrivateNetwork: s.allowPrivateNetwork };
  try { await chrome.storage.session.set({ [SESSIONS_KEY]: snap }); } catch (e) {}
}

async function enableDomains(tabId, session) {
  await send('Runtime.enable', {}, tabId);
  await send('Network.enable', { maxTotalBufferSize: 20000000, maxResourceBufferSize: 5000000 }, tabId);
  await send('Page.enable', {}, tabId);
  await send('Fetch.enable', { patterns: [{ urlPattern: '*', resourceType: 'Document', requestStage: 'Request' }] }, tabId);
  const tree = await send('Page.getFrameTree', {}, tabId);
  session.mainFrameId = tree.frameTree.frame.id;
  await send('Log.enable', {}, tabId);
  await send('DOM.enable', {}, tabId);
}

// After the MV3 worker is killed all in-memory state is gone. Rebuild each persisted
// session whose tab and origin still match. Logs restart empty and are flagged restored.
async function restoreSessions() {
  let saved;
  try { saved = (await chrome.storage.session.get(SESSIONS_KEY))[SESSIONS_KEY]; } catch (e) { return []; }
  const restoredTabs = [];
  for (const rec of Object.values(saved || {})) {
    const tabId = rec && rec.tabId;
    if (!Number.isInteger(tabId) || sessions.has(tabId)) continue;
    try {
      const tab = await chrome.tabs.get(tabId).catch(() => null);
      if (!tab || !rec.origin || !/^https?:/i.test(tab.url || '') || new URL(tab.url).origin !== rec.origin)
        throw new Error('tab gone or origin changed');
      try {
        await chrome.debugger.attach({ tabId }, '1.3');
      } catch (e) {
        if (!/already attached/i.test(String(e && e.message ? e.message : e))) throw e;
      }
      const session = { origin: rec.origin, mainFrameId: null, allowPrivateNetwork: !!rec.allowPrivateNetwork,
        lastDialog: null, net: new Map(), consoleLog: [], restored: true, restoredAt: Date.now() };
      sessions.set(tabId, session);
      await enableDomains(tabId, session);
      restoredTabs.push(tabId);
    } catch (e) {
      if (sessions.delete(tabId)) { try { await chrome.debugger.detach({ tabId }); } catch (e2) {} }
    }
  }
  await persistSessions();  // drops records that failed to restore
  return restoredTabs;
}
let restorePromise = null;
function restoreOnce() { return restorePromise || (restorePromise = restoreSessions()); }

async function attach(tabId, expectedOrigin, allowPrivate = false) {
  const existing = sessions.get(tabId);
  if (existing) {
    if (existing.origin !== expectedOrigin) throw new Error('tab is already attached under a different origin policy');
    if (!existing.allowPrivateNetwork && !!allowPrivate) throw new Error('cannot escalate allowPrivateNetwork on an active session; detach first');
    return { tabId, already: true };
  }
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) throw new Error('no such tab: ' + tabId);
  if (!expectedOrigin) throw new Error('expectedOrigin is required');
  if (tab.url !== 'about:blank' && (!/^https?:/i.test(tab.url || '') || new URL(tab.url).origin !== expectedOrigin))
    throw new Error('cannot attach outside the approved origin');
  await chrome.debugger.attach({ tabId }, '1.3');
  const session = { origin: expectedOrigin, mainFrameId: null, allowPrivateNetwork: !!allowPrivate, lastDialog: null, net: new Map(), consoleLog: [] };
  sessions.set(tabId, session);
  try {
    await enableDomains(tabId, session);
  } catch (e) {
    // A session without mainFrameId would let top-level navigations skip origin enforcement.
    sessions.delete(tabId);
    try { await chrome.debugger.detach({ tabId }); } catch (e2) {}
    await persistSessions();
    throw e;
  }
  await persistSessions();
  return { tabId, url: tab.url, title: tab.title };
}

async function detach(tabId = null) {
  const tid = tabId ?? activeTabId();
  if (tid != null) {
    try { await send('Fetch.disable', {}, tid); } catch (e) {}
    try { await chrome.debugger.detach({ tabId: tid }); } catch (e) {}
    sessions.delete(tid);
    await persistSessions();
  }
  return { detached: true };
}

// ---------- event capture ----------
chrome.debugger.onEvent.addListener((source, method, params) => {
  const session = sessions.get(source.tabId);
  if (!session) return;
  const tabId = source.tabId;
  try {
    if (method === 'Network.requestWillBeSent') {
      const r = session.net.get(params.requestId) || { requestId: params.requestId };
      r.url = params.request.url;
      r.method = params.request.method;
      r.type = params.type;
      // Request headers are deliberately not collected.
      session.net.set(params.requestId, r);
      while (session.net.size > MAX_NETWORK_RECORDS) session.net.delete(session.net.keys().next().value);
    } else if (method === 'Network.responseReceived') {
      const r = session.net.get(params.requestId) || { requestId: params.requestId };
      r.status = params.response.status;
      r.mimeType = params.response.mimeType;
      if (!r.url) r.url = params.response.url;
      session.net.set(params.requestId, r);
    } else if (method === 'Network.loadingFinished') {
      const r = session.net.get(params.requestId);
      if (r) { r.finished = true; r.encodedBytes = params.encodedDataLength; }
    } else if (method === 'Network.loadingFailed') {
      const r = session.net.get(params.requestId);
      if (r) { r.failed = params.errorText; }
    } else if (method === 'Runtime.consoleAPICalled') {
      const text = (params.args || [])
        .map((a) => (a.value !== undefined ? String(a.value) : (a.description || a.type)))
        .join(' ');
      pushTo(session, { level: params.type, text, ts: Date.now() });
    } else if (method === 'Log.entryAdded') {
      pushTo(session, { level: params.entry.level || 'log', text: params.entry.text, url: params.entry.url, ts: Date.now() });
    } else if (method === 'Page.javascriptDialogOpening') {
      session.lastDialog = {
        type: params.type,
        message: params.message,
        defaultPrompt: params.defaultPrompt || '',
        url: params.url,
      };
    } else if (method === 'Fetch.requestPaused') {
      const topDocument = params.resourceType === 'Document' && params.frameId === session.mainFrameId;
      if (topDocument) {
        let allowed = false;
        try {
          const target = new URL(params.request.url);
          allowed = target.origin === session.origin && (session.allowPrivateNetwork || !isPrivateUrl(target.href));
        } catch (e) {}
        if (!allowed) {
          void send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'BlockedByClient' }, tabId).catch(() => {});
          return;
        }
      }
      void send('Fetch.continueRequest', { requestId: params.requestId }, tabId).catch(() => {});
    }
  } catch (e) {}
});

function pushTo(session, entry) {
  session.consoleLog.push(entry);
  if (session.consoleLog.length > MAX_LOG) session.consoleLog.splice(0, session.consoleLog.length - MAX_LOG);
}

chrome.debugger.onDetach.addListener((source) => {
  sessions.delete(source.tabId);
  restoreOnce().then(persistSessions);  // wait so a pre-restore snapshot cannot wipe other tabs
});

// ---------- helpers ----------
async function evaluate(expression, awaitPromise = false, tabId = null) {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise }, tabId);
  if (r.exceptionDetails) {
    throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'evaluate failed');
  }
  return r.result?.value;
}

async function summarizeA11y(tabId = null) {
  // Compact, agent-friendly element map: role + name + backendNodeId, no layout noise.
  const { nodes } = await send('Accessibility.getFullAXTree', {}, tabId);
  return nodes
    .filter((n) => !n.ignored && n.role && n.name && n.name.value && n.backendDOMNodeId)
    .map((n) => ({ role: n.role.value, name: String(n.name.value).slice(0, 120), backendNodeId: n.backendDOMNodeId }))
    .slice(0, 400);
}

// ---------- command dispatch ----------
async function run(cmd) {
  if (Date.now() > cmd.expiresAt) throw new Error('Command expired before execution');
  const tid = cmd.tabId != null ? cmd.tabId : activeTabId();
  const session = tid != null ? sessions.get(tid) : null;
  if (tid == null && sessions.size > 1 && !['status', 'list_tabs', 'create_tab'].includes(cmd.type))
    throw new Error('tabId is required while several tabs are attached');
  if (tid != null && !['attach', 'activate_tab', 'close_tab'].includes(cmd.type) && !session) throw new Error('Wrong attached tab; select the intended page explicitly');
  if (cmd.type === 'navigate') {
    if (!cmd.expectedOrigin) throw new Error('expectedOrigin is required for navigate commands');
    const target = new URL(cmd.url);
    if (target.origin !== cmd.expectedOrigin || (!cmd.allowPrivateNetwork && isPrivateUrl(target.href)))
      throw new Error('Navigation is outside the approved origin or network scope');
  } else if (cmd.expectedOrigin && cmd.type !== 'attach') {
    const tab = await chrome.tabs.get(tid);
    if (new URL(tab.url).origin !== cmd.expectedOrigin) throw new Error('Page left audit origin; sign in manually or select an in-scope page');
  }
  switch (cmd.type) {
    case 'status':
      return { attachedTabId: activeTabId(), activeSessions: sessions.size, network: session ? session.net.size : 0, console: session ? session.consoleLog.length : 0,
        restored: !!(session && session.restored), restoredAt: session && session.restoredAt || null };

    case 'list_tabs': {
      const tabs = await chrome.tabs.query({});
      return tabs
        .filter((t) => /^https?:/i.test(t.url || ''))
        .map((t) => ({ tabId: t.id, title: t.title, url: t.url, active: t.active, windowId: t.windowId }));
    }

    case 'attach': {
      const attachTabId = cmd.tabId;
      if (!Number.isInteger(attachTabId)) throw new Error('Explicit tabId required');
      return attach(attachTabId, cmd.expectedOrigin, cmd.allowPrivateNetwork);
    }

    case 'create_tab': {
      const tab = await chrome.tabs.create({ url: cmd.url, active: cmd.active !== false });
      return { tabId: tab.id, url: tab.url || cmd.url, title: tab.title || '' };
    }

    case 'close_tab': {
      await chrome.tabs.remove(tid);
      if (sessions.has(tid)) await detach(tid);
      return { closed: tid };
    }

    case 'activate_tab': {
      const tab = await chrome.tabs.get(tid);
      await chrome.tabs.update(tid, { active: true });
      if (tab.windowId != null) await chrome.windows.update(tab.windowId, { focused: true });
      return { tabId: tid, url: tab.url, title: tab.title };
    }

    case 'dialog': {
      await send('Page.handleJavaScriptDialog', {
        accept: cmd.accept !== false,
        ...(cmd.promptText != null ? { promptText: cmd.promptText } : {}),
      }, tid);
      if (session) session.lastDialog = null;
      return { handled: true };
    }

    case 'last_dialog':
      return { dialog: session ? session.lastDialog : null };

    case 'detach':
      return detach(tid);

    case 'eval':
      return { value: await evaluate(cmd.expression, !!cmd.awaitPromise, tid) };

    case 'cdp':
      return { result: await send(cmd.method, cmd.params || {}, tid) };

    case 'navigate': {
      const r = await send('Page.navigate', { url: cmd.url }, tid);
      if (r.errorText) throw new Error('Navigation failed: ' + r.errorText);
      return { frameId: r.frameId };
    }

    case 'snapshot':
      return { elements: await summarizeA11y(tid) };

    case 'click': {
      const sel = cmd.selector;
      const expr = `(function(){var el=document.querySelector(${JSON.stringify(sel)});if(!el)throw new Error('not found: '+${JSON.stringify(sel)});el.scrollIntoView({block:'center'});el.click();return {tag:el.tagName,text:(el.innerText||'').slice(0,80)};})()`;
      return { clicked: await evaluate(expr, false, tid) };
    }

    case 'click_text': {
      const t = cmd.text;
      const expr = `(function(){var t=${JSON.stringify(t)};var all=[...document.querySelectorAll('button,[role=button],a,input[type=submit],li,span,div')];var el=all.find(e=>((e.innerText||e.value||'').trim()===t)&&e.offsetParent!==null)||all.find(e=>((e.innerText||'').trim().toLowerCase()===t.toLowerCase())&&e.offsetParent!==null);if(!el)throw new Error('no visible element with text: '+t);el.scrollIntoView({block:'center'});el.click();return {tag:el.tagName,text:(el.innerText||'').slice(0,80)};})()`;
      return { clicked: await evaluate(expr, false, tid) };
    }

    case 'fill': {
      const sel = cmd.selector, val = cmd.value;
      const expr = `(function(){var el=document.querySelector(${JSON.stringify(sel)});if(!el)throw new Error('not found: '+${JSON.stringify(sel)});el.focus();var proto=el.tagName==='TEXTAREA'?window.HTMLTextAreaElement.prototype:window.HTMLInputElement.prototype;var setter=Object.getOwnPropertyDescriptor(proto,'value').set;setter.call(el,${JSON.stringify(val)});el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));return el.value;})()`;
      return { value: await evaluate(expr, false, tid) };
    }

    case 'network': {
      const limit = cmd.limit || 50;
      const netMap = session ? session.net : new Map();
      const rows = [...netMap.values()]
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
      const r = await send('Network.getResponseBody', { requestId: cmd.requestId }, tid);
      const raw = r.base64Encoded ? atob(r.body) : r.body;
      const max = cmd.max || 4000;
      return { base64Encoded: !!r.base64Encoded, length: raw.length, body: raw.slice(0, max) };
    }

    case 'console': {
      const log = session ? session.consoleLog : [];
      return { entries: log.slice(-(cmd.limit || 100)) };
    }

    case 'shot': {
      const r = await send('Page.captureScreenshot', { format: cmd.format || 'png' }, tid);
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
      dispatch(cmd);
    }
  } finally {
    polling = false;
  }
}

async function execute(cmd) {
  console.log('[Chromium Audit Bridge] Executing command:', cmd.type);
  let out;
  try {
    let result = await run(cmd);
    // Tell the toolkit that logs before restoredAt are incomplete.
    const cur = cmd.tabId != null ? sessions.get(cmd.tabId) : null;
    if (cur && cur.restored && result && typeof result === 'object' && !Array.isArray(result) && result.restored === undefined)
      result = { ...result, restored: true, restoredAt: cur.restoredAt };
    out = { id: cmd.id, ok: true, result };
    console.log('[Chromium Audit Bridge] Command success:', cmd.type);
  } catch (e) {
    console.error('[Chromium Audit Bridge] Command error:', cmd.type, e && e.name ? e.name : 'Error');
    out = { id: cmd.id, ok: false, error: String(e && e.message ? e.message : e) };
  }
  await post('/result', out);
}

// One serial lane per tab: a tab's commands keep their order, different tabs run in
// parallel, and commands without a tab (list_tabs, create_tab) share a 'global' lane.
const lanes = new Map();
function dispatch(cmd, handler = execute) {
  const key = cmd.tabId != null ? cmd.tabId : 'global';
  const next = (lanes.get(key) || Promise.resolve()).then(() => handler(cmd)).catch(() => {});
  lanes.set(key, next);
  next.then(() => { if (lanes.get(key) === next) lanes.delete(key); });
  return next;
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

export { restoreSessions, run, sessions, SESSIONS_KEY, dispatch, lanes, isPrivateUrl, send, attach };

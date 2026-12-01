import test from 'node:test';
import assert from 'node:assert/strict';

const noopEvent = {addListener() {}};
const state = {tabs: {}, sendFail: null, calls: []};
globalThis.__AUDIT_TEST__ = true;
globalThis.chrome = {
  runtime: {id: 'ext', onMessage: noopEvent, onStartup: noopEvent, onInstalled: noopEvent, getPlatformInfo() {}},
  alarms: {create() {}, onAlarm: noopEvent},
  action: {onClicked: noopEvent},
  tabs: {get: async (id) => (state.tabs[id] || null), onActivated: noopEvent, onUpdated: noopEvent},
  windows: {onFocusChanged: noopEvent},
  storage: {local: {get: async () => ({}), set: async () => {}},
            session: {get: async () => ({}), set: async () => {}, remove: async () => {}}},
  debugger: {
    onEvent: noopEvent, onDetach: noopEvent,
    attach: async (t) => { state.calls.push(['attach', t.tabId]); },
    detach: async (t) => { state.calls.push(['detach', t.tabId]); },
    sendCommand: async (t, method) => {
      state.calls.push([method, t.tabId]);
      if (state.sendFail === method) throw new Error('boom');
      return method === 'Page.getFrameTree' ? {frameTree: {frame: {id: 'F1'}}} : {};
    },
  },
};

const {run, sessions, isPrivateUrl, send, attach} = await import('../background.js');
const exp = () => Date.now() + 1000;
const mk = (origin = 'https://a.test') => ({origin, mainFrameId: 'F', allowPrivateNetwork: false, lastDialog: null, net: new Map(), consoleLog: []});

test('isPrivateUrl: IPv4-mapped IPv6 loopback/private is private', () => {
  for (const u of ['http://[::ffff:127.0.0.1]/', 'http://[::ffff:10.0.0.1]/', 'http://[::ffff:192.168.1.1]/', 'http://[::ffff:169.254.169.254]/'])
    assert.equal(isPrivateUrl(u), true, u);
  assert.equal(isPrivateUrl('http://[::ffff:8.8.8.8]/'), false);
});

test('isPrivateUrl: public hostnames starting with fc/fd/fe80 are not private', () => {
  for (const u of ['https://fcbarcelona.com/', 'https://fdic.gov/', 'https://fe80.example.com/'])
    assert.equal(isPrivateUrl(u), false, u);
  assert.equal(isPrivateUrl('http://[fd00::1]/'), true);
  assert.equal(isPrivateUrl('http://[fe80::1]/'), true);
});

test('send clears its timeout timer', async () => {
  const pending = new Set();
  const st = globalThis.setTimeout, ct = globalThis.clearTimeout;
  globalThis.setTimeout = (fn, ms) => { const h = st(fn, ms); pending.add(h); return h; };
  globalThis.clearTimeout = (h) => { pending.delete(h); ct(h); };
  try {
    await send('Runtime.enable', {}, 1);
    assert.equal(pending.size, 0);
  } finally { globalThis.setTimeout = st; globalThis.clearTimeout = ct; }
});

test('failed enableDomains during attach leaves no half-initialised session', async () => {
  sessions.clear(); state.calls.length = 0;
  state.tabs = {7: {id: 7, url: 'https://a.test/'}};
  state.sendFail = 'Page.enable';
  await assert.rejects(attach(7, 'https://a.test'));
  state.sendFail = null;
  assert.equal(sessions.has(7), false);
  assert.ok(state.calls.some(([m, t]) => m === 'detach' && t === 7));
});

test('tab-less command with several sessions does not pick one arbitrarily', async () => {
  sessions.clear(); sessions.set(1, mk()); sessions.set(2, mk());
  await assert.rejects(run({type: 'detach', expiresAt: exp()}), /tabId/i);
  assert.equal(sessions.size, 2);
  await assert.rejects(run({type: 'eval', expression: '1', expiresAt: exp()}), /tabId/i);
  sessions.clear();
});

test('tab-less command with a single session still targets it', async () => {
  sessions.clear(); sessions.set(1, mk());
  const r = await run({type: 'status', expiresAt: exp()});
  assert.equal(r.attachedTabId, 1);
  sessions.clear();
});

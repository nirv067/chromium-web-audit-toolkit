import test from 'node:test';
import assert from 'node:assert/strict';

// Minimal chrome.* stub; must exist before the worker module is imported.
const store = {};
const calls = [];
const noopEvent = {addListener() {}};
const state = {tab: {id: 5, url: 'https://app.test/page'}, attachError: null, sendFail: null};
globalThis.__AUDIT_TEST__ = true;
globalThis.chrome = {
  runtime: {id: 'ext', onMessage: noopEvent, onStartup: noopEvent, onInstalled: noopEvent, getPlatformInfo() {}},
  alarms: {create() {}, onAlarm: noopEvent},
  action: {onClicked: noopEvent},
  tabs: {get: async () => state.tab, onActivated: noopEvent, onUpdated: noopEvent},
  windows: {onFocusChanged: noopEvent},
  storage: {
    local: {get: async () => ({}), set: async () => {}},
    session: {
      get: async (k) => ({[k]: store[k]}),
      set: async (o) => { Object.assign(store, o); },
      remove: async (k) => { delete store[k]; },
    },
  },
  debugger: {
    onEvent: noopEvent, onDetach: noopEvent,
    attach: async () => { calls.push('attach'); if (state.attachError) throw new Error(state.attachError); },
    detach: async () => { calls.push('detach'); },
    sendCommand: async (_t, method) => {
      calls.push(method);
      if (state.sendFail === method) throw new Error('boom');
      return method === 'Page.getFrameTree' ? {frameTree: {frame: {id: 'F1'}}} : {};
    },
  },
};

const {restoreSession, run, SESSION_KEY} = await import('../background.js');
const saved = {tabId: 5, origin: 'https://app.test', allowPrivateNetwork: false};
const reset = () => { calls.length = 0; state.attachError = null; state.sendFail = null; state.tab = {id: 5, url: 'https://app.test/page'}; };

test('restores session and reports restored in status', async () => {
  reset(); store[SESSION_KEY] = saved;
  const r = await restoreSession();
  assert.equal(r.tabId, 5);
  for (const m of ['Runtime.enable', 'Network.enable', 'Page.enable', 'Fetch.enable', 'Page.getFrameTree', 'Log.enable', 'DOM.enable'])
    assert.ok(calls.includes(m), m);
  const st = await run({type: 'status', expiresAt: Date.now() + 1000});
  assert.equal(st.restored, true);
  assert.equal(typeof st.restoredAt, 'number');
  assert.equal(st.network, 0);
  await run({type: 'detach', expiresAt: Date.now() + 1000});
  assert.equal(store[SESSION_KEY], undefined);
});

test('already attached is treated as attached', async () => {
  reset(); store[SESSION_KEY] = saved; state.attachError = 'Another debugger is already attached to the tab';
  assert.ok(await restoreSession());
  await run({type: 'detach', expiresAt: Date.now() + 1000});
});

test('origin mismatch drops the persisted session', async () => {
  reset(); store[SESSION_KEY] = saved; state.tab = {id: 5, url: 'https://evil.test/'};
  assert.equal(await restoreSession(), null);
  assert.equal(store[SESSION_KEY], undefined);
  assert.ok(!calls.includes('attach'));
});

test('failed enable drops the persisted session', async () => {
  reset(); store[SESSION_KEY] = saved; state.sendFail = 'Network.enable';
  assert.equal(await restoreSession(), null);
  assert.equal(store[SESSION_KEY], undefined);
  const st = await run({type: 'status', expiresAt: Date.now() + 1000});
  assert.equal(st.attachedTabId, null);
});

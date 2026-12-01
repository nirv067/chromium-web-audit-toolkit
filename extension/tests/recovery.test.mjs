import test from 'node:test';
import assert from 'node:assert/strict';

// Minimal chrome.* stub; must exist before the worker module is imported.
const store = {};
const calls = [];
const noopEvent = {addListener() {}};
const state = {tabs: {}, attachError: null, sendFail: null};
globalThis.__AUDIT_TEST__ = true;
globalThis.chrome = {
  runtime: {id: 'ext', onMessage: noopEvent, onStartup: noopEvent, onInstalled: noopEvent, getPlatformInfo() {}},
  alarms: {create() {}, onAlarm: noopEvent},
  action: {onClicked: noopEvent},
  tabs: {get: async (id) => (state.tabs[id] || null), onActivated: noopEvent, onUpdated: noopEvent},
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

const {restoreSessions, run, sessions, SESSIONS_KEY} = await import('../background.js');
const rec = (tabId, origin = 'https://app.test') => ({tabId, origin, allowPrivateNetwork: false});
const exp = () => Date.now() + 1000;
const reset = () => {
  calls.length = 0; state.attachError = null; state.sendFail = null; sessions.clear();
  state.tabs = {5: {id: 5, url: 'https://app.test/page'}, 6: {id: 6, url: 'https://other.test/'}};
};

test('restores every persisted tab and reports restored in status', async () => {
  reset(); store[SESSIONS_KEY] = {5: rec(5), 6: rec(6, 'https://other.test')};
  assert.deepEqual(await restoreSessions(), [5, 6]);
  for (const m of ['Runtime.enable', 'Network.enable', 'Page.enable', 'Fetch.enable', 'Page.getFrameTree', 'Log.enable', 'DOM.enable'])
    assert.ok(calls.includes(m), m);
  const st = await run({type: 'status', tabId: 5, expiresAt: exp()});
  assert.equal(st.restored, true);
  assert.equal(typeof st.restoredAt, 'number');
  assert.equal(st.network, 0);
  assert.equal(sessions.get(5).mainFrameId, 'F1');
  await run({type: 'detach', tabId: 5, expiresAt: exp()});
  assert.deepEqual(Object.keys(store[SESSIONS_KEY]), ['6']);
  await run({type: 'detach', tabId: 6, expiresAt: exp()});
  assert.deepEqual(store[SESSIONS_KEY], {});
});

test('already attached is treated as attached', async () => {
  reset(); store[SESSIONS_KEY] = {5: rec(5)}; state.attachError = 'Another debugger is already attached to the tab';
  assert.deepEqual(await restoreSessions(), [5]);
});

test('origin mismatch or missing tab drops only that record', async () => {
  reset(); store[SESSIONS_KEY] = {5: rec(5, 'https://evil.test'), 6: rec(6, 'https://other.test'), 9: rec(9)};
  assert.deepEqual(await restoreSessions(), [6]);
  assert.deepEqual(Object.keys(store[SESSIONS_KEY]), ['6']);
});

test('failed enable drops the persisted session', async () => {
  reset(); store[SESSIONS_KEY] = {5: rec(5)}; state.sendFail = 'Network.enable';
  assert.deepEqual(await restoreSessions(), []);
  assert.deepEqual(store[SESSIONS_KEY], {});
  assert.equal(sessions.size, 0);
});

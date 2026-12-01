import test from 'node:test';
import assert from 'node:assert/strict';

const noopEvent = {addListener() {}};
globalThis.__AUDIT_TEST__ = true;
globalThis.chrome ??= {
  runtime: {id: 'ext', onMessage: noopEvent, onStartup: noopEvent, onInstalled: noopEvent, getPlatformInfo() {}},
  alarms: {create() {}, onAlarm: noopEvent},
  action: {onClicked: noopEvent},
  tabs: {get: async () => null, onActivated: noopEvent, onUpdated: noopEvent},
  windows: {onFocusChanged: noopEvent},
  storage: {local: {get: async () => ({}), set: async () => {}},
            session: {get: async () => ({}), set: async () => {}, remove: async () => {}}},
  debugger: {onEvent: noopEvent, onDetach: noopEvent, attach: async () => {}, detach: async () => {},
             sendCommand: async () => ({})},
};

const {dispatch, lanes} = await import('../background.js');

function recorder() {
  const log = [];
  const handler = (ms) => async (cmd) => {
    log.push(`start ${cmd.id}`);
    await new Promise((r) => setTimeout(r, ms[cmd.id] ?? 0));
    log.push(`end ${cmd.id}`);
  };
  return {log, handler};
}

test('different tabs run in parallel', async () => {
  const {log, handler} = recorder();
  const h = handler({a: 50, b: 0});
  await Promise.all([dispatch({id: 'a', tabId: 1}, h), dispatch({id: 'b', tabId: 2}, h)]);
  assert.ok(log.indexOf('end b') < log.indexOf('end a'), log.join(','));
});

test('same tab keeps command order', async () => {
  const {log, handler} = recorder();
  const h = handler({a: 50, b: 0});
  await Promise.all([dispatch({id: 'a', tabId: 1}, h), dispatch({id: 'b', tabId: 1}, h)]);
  assert.deepEqual(log, ['start a', 'end a', 'start b', 'end b']);
});

test('commands without tabId share the global lane', async () => {
  const {log, handler} = recorder();
  const h = handler({a: 30, b: 0});
  await Promise.all([dispatch({id: 'a'}, h), dispatch({id: 'b'}, h)]);
  assert.deepEqual(log, ['start a', 'end a', 'start b', 'end b']);
});

test('a failing command does not block its lane', async () => {
  const seen = [];
  const h = async (cmd) => { seen.push(cmd.id); if (cmd.id === 'bad') throw new Error('x'); };
  await Promise.all([dispatch({id: 'bad', tabId: 3}, h), dispatch({id: 'ok', tabId: 3}, h)]);
  assert.deepEqual(seen, ['bad', 'ok']);
});

test('idle lanes are removed', async () => {
  await dispatch({id: 'x', tabId: 9}, async () => {});
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(lanes.has(9), false);
});

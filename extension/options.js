const status = document.querySelector('#status');
const bridgeStep = document.querySelector('#bridge-step');
const extensionStep = document.querySelector('#extension-step');
const auditStep = document.querySelector('#audit-step');
const next = document.querySelector('#next');
let refreshing = false;

function showUnavailable(message) {
  status.textContent = message || 'The local toolkit is not responding.';
  bridgeStep.textContent = 'Local toolkit: not responding';
  extensionStep.textContent = 'Browser extension: waiting for the local toolkit';
  auditStep.textContent = 'Ready to audit: no';
  next.textContent = 'Start your MCP server or run “chromium-audit bridge”, then check the connection again.';
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const result = await chrome.runtime.sendMessage({type: 'status'});
    if (!result?.ok) {
      showUnavailable(result?.error);
    } else if (result.extension_connected) {
      status.textContent = 'Connection ready';
      bridgeStep.textContent = 'Local toolkit: running';
      extensionStep.textContent = 'Browser extension: connected';
      auditStep.textContent = 'Ready to audit: yes';
      next.textContent = 'Start an audit from your MCP client or terminal.';
    } else {
      status.textContent = 'Almost ready';
      bridgeStep.textContent = 'Local toolkit: running';
      extensionStep.textContent = 'Browser extension: not connected yet';
      auditStep.textContent = 'Ready to audit: no';
      next.textContent = 'Make sure the extension is enabled in chrome://extensions, then choose “Check connection again”.';
    }
  } catch {
    showUnavailable('The browser extension worker is unavailable.');
    next.textContent = 'Reload Chromium Web Audit Bridge from chrome://extensions, then check the connection again.';
  } finally {
    refreshing = false;
  }
}

document.querySelector('#retry').addEventListener('click', async () => {
  try {
    await chrome.runtime.sendMessage({type: 'wake'});
  } catch {
    // The status refresh below will explain when the extension worker is unavailable.
  }
  await refresh();
});

let refreshInterval = setInterval(refresh, 2500);
refresh();
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    clearInterval(refreshInterval);
  } else {
    refresh();
    refreshInterval = setInterval(refresh, 2500);
  }
});

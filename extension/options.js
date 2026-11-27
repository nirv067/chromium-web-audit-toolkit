const status = document.querySelector('#status');
const details = document.querySelector('#details');
let refreshing = false;

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const result = await chrome.runtime.sendMessage({type: 'status'});
    status.textContent = result.ok
      ? (result.extension_connected ? 'Connected to local toolkit.' : 'Paired; waiting for the command channel…')
      : (result.error || 'Waiting for the local toolkit to start.');
    details.textContent = result.ok
      ? JSON.stringify({service: result.service, protocol: result.protocol, connected: result.extension_connected}, null, 2)
      : '';
  } catch {
    status.textContent = 'Extension worker unavailable. Reload the extension.';
    details.textContent = '';
  } finally {
    refreshing = false;
  }
}

document.querySelector('#retry').addEventListener('click', async () => {
  await chrome.runtime.sendMessage({type: 'wake'});
  await refresh();
});

refresh();
setInterval(refresh, 2500);

// popup.js — UI logic for auto_auth extension (multi-key mode)

document.getElementById('btn-import').addEventListener('click', () => {
  document.getElementById('file-input').click();
});
document.getElementById('file-input').addEventListener('change', handleFileImport);
document.getElementById('btn-enable').addEventListener('click', () => toggleEnabled(true));
document.getElementById('btn-disable').addEventListener('click', () => toggleEnabled(false));
document.getElementById('btn-clear-all').addEventListener('click', clearAllKeys);
document.getElementById('btn-refresh').addEventListener('click', load);
document.getElementById('btn-copy-log').addEventListener('click', copyLog);

async function load() {
  try {
    const state = await chrome.runtime.sendMessage({ type: 'get_state' });
    const statusEl = document.getElementById('status');
    const keyCountEl = document.getElementById('key-count');
    const keyListEl = document.getElementById('key-list');

    const keys = state.keys || [];
    keyCountEl.textContent = keys.length;
    keyCountEl.className = 'v ' + (keys.length > 0 ? 'status-on' : 'status-off');

    if (state.enabled && keys.length > 0) {
      statusEl.textContent = 'ON (auto-authenticating)';
      statusEl.className = 'v status-on';
    } else if (state.enabled && keys.length === 0) {
      statusEl.textContent = 'Enabled (no keys)';
      statusEl.className = 'v status-off';
    } else {
      statusEl.textContent = 'OFF (normal auth)';
      statusEl.className = 'v status-off';
    }

    // Render key list
    if (keys.length === 0) {
      keyListEl.innerHTML = '<span class="warn">No keys imported. Use Import key.json to add.</span>';
    } else {
      keyListEl.innerHTML = keys.map((k, i) => {
        const credIdShort = (k.credential_id_hex || '').substring(0, 16) + '...';
        const typeLabel = k.key_type === 'security' ? '2차키' : '1차키';
        const typeColor = k.key_type === 'security' ? '#ffaa00' : '#00ff88';
        return '<div class="key-item">' +
          '<div class="key-info">' +
            '<div class="key-email">' + escapeHtml(k.email || '(no email)') +
              ' <span style="color:' + typeColor + ';font-size:10px;">[' + typeLabel + ']</span></div>' +
            '<div class="key-rpid">RP: ' + escapeHtml(k.rp_id || '-') + '</div>' +
            '<div class="key-credid">ID: ' + escapeHtml(credIdShort) + '</div>' +
          '</div>' +
          '<button class="key-remove" data-cred="' + escapeHtml(k.credential_id_hex) + '">Remove</button>' +
        '</div>';
      }).join('');

      // Bind remove buttons
      keyListEl.querySelectorAll('.key-remove').forEach(btn => {
        btn.addEventListener('click', () => removeKey(btn.dataset.cred));
      });
    }
  } catch (e) {
    document.getElementById('status').textContent = 'Error: ' + e.message;
  }

  // Load debug log
  try {
    const resp = await chrome.runtime.sendMessage({ type: 'get_debug_log' });
    const logEl = document.getElementById('log');
    const log = resp.log || [];
    if (log.length === 0) {
      logEl.innerHTML = '<span class="warn">No logs yet.</span>';
    } else {
      logEl.innerHTML = log.map(e => {
        const cls = /\bERROR\b/.test(e.msg) || /\berror[:\s]/.test(e.msg) ? 'err' :
                    /\bSuccess|success|Done|confirmed|forged\b/.test(e.msg) ? 'ok' :
                    /\bWARN|timeout|WARNING\b/.test(e.msg) ? 'warn' : '';
        return '<span class="' + cls + '">[' + e.t + '] ' + escapeHtml(e.msg) + '</span>';
      }).join('\n');
      logEl.scrollTop = logEl.scrollHeight;
    }
  } catch (e) {
    document.getElementById('log').innerHTML = '<span class="err">Log error: ' + escapeHtml(e.message) + '</span>';
  }
}

function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

async function handleFileImport(e) {
  const files = Array.from(e.target.files);
  if (files.length === 0) return;
  let success = 0, fail = 0;
  for (const file of files) {
    try {
      const text = await file.text();
      const keyData = JSON.parse(text);
      const resp = await chrome.runtime.sendMessage({ type: 'import_key', keyData });
      if (resp.ok) success++;
      else { fail++; console.error('Import failed:', resp.error); }
    } catch (err) {
      fail++;
      console.error('Import error:', err.message);
    }
  }
  await load();
  flashButton('btn-import', success + ' imported' + (fail > 0 ? ', ' + fail + ' failed' : ''));
  e.target.value = '';
}

async function toggleEnabled(enable) {
  const type = enable ? 'enable' : 'disable';
  await chrome.runtime.sendMessage({ type });
  await load();
  flashButton(enable ? 'btn-enable' : 'btn-disable', enable ? 'ON' : 'OFF');
}

async function removeKey(credId) {
  await chrome.runtime.sendMessage({ type: 'remove_key', credentialId: credId });
  await load();
}

async function clearAllKeys() {
  if (!confirm('Remove all imported keys?')) return;
  await chrome.runtime.sendMessage({ type: 'clear_all_keys' });
  await load();
  flashButton('btn-clear-all', 'Cleared');
}

async function copyLog() {
  try {
    const resp = await chrome.runtime.sendMessage({ type: 'get_debug_log' });
    const log = resp.log || [];
    if (log.length === 0) {
      flashButton('btn-copy-log', 'No logs');
      return;
    }
    const text = log.map(e => '[' + e.t + '] ' + e.msg).join('\n');
    await navigator.clipboard.writeText(text);
    flashButton('btn-copy-log', 'Copied!');
  } catch (e) {
    flashButton('btn-copy-log', 'Failed');
  }
}

function flashButton(id, text) {
  const btn = document.getElementById(id);
  const orig = btn.textContent;
  btn.textContent = text;
  setTimeout(() => { btn.textContent = orig; }, 1500);
}

load();
setInterval(load, 2000);

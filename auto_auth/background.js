// background.js — Service worker for auto_auth extension
// Manages multiple key.json imports, enabled state, and debug log.
// Supports both 1차키 (passkey) and 2차키 (security key) credentials.

const DEBUG_LOG = [];
async function dlog(...args) {
  const msg = args.map(a => typeof a === 'object' ? JSON.stringify(a) : String(a)).join(' ');
  const entry = { t: new Date().toISOString(), msg };
  DEBUG_LOG.push(entry);
  if (DEBUG_LOG.length > 300) DEBUG_LOG.shift();
  await chrome.storage.local.set({ bgDebugLog: DEBUG_LOG });
}

chrome.runtime.onInstalled.addListener(async () => {
  dlog('auto_auth installed (multi-key mode)');
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'import_key') {
    importKey(msg.keyData).then(() => sendResponse({ ok: true }))
      .catch(e => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  if (msg.type === 'remove_key') {
    removeKey(msg.credentialId).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.type === 'enable') {
    chrome.storage.local.set({ enabled: true }).then(() => {
      notifyConfigUpdate();
      sendResponse({ ok: true });
    });
    return true;
  }
  if (msg.type === 'disable') {
    chrome.storage.local.set({ enabled: false }).then(() => {
      notifyConfigUpdate();
      sendResponse({ ok: true });
    });
    return true;
  }
  if (msg.type === 'get_state') {
    chrome.storage.local.get(['keys', 'enabled']).then(data => {
      const keys = data.keys || [];
      sendResponse({
        hasKeys: keys.length > 0,
        enabled: data.enabled !== false,
        keys: keys.map(k => ({
          credential_id_hex: k.credential_id_hex,
          rp_id: k.rp_id,
          email: k.email,
          key_type: k.key_type || 'passkey',
        })),
      });
    });
    return true;
  }
  if (msg.type === 'clear_all_keys') {
    chrome.storage.local.set({ keys: [], enabled: false }).then(() => {
      notifyConfigUpdate();
      sendResponse({ ok: true });
    });
    return true;
  }
  if (msg.type === 'get_debug_log') {
    sendResponse({ log: DEBUG_LOG });
    return false;
  }
  if (msg.type === 'clear_debug_log') {
    DEBUG_LOG.length = 0;
    chrome.storage.local.set({ bgDebugLog: [] });
    sendResponse({ ok: true });
    return false;
  }
});

// ── Import a key into the keys array (dedup by credential_id_hex) ──────
async function importKey(keyData) {
  const required = ['credential_id_hex', 'private_scalar_hex', 'public_key_hex', 'rp_id'];
  for (const f of required) {
    if (!keyData[f]) throw new Error('Missing field: ' + f);
  }
  const data = await chrome.storage.local.get(['keys']);
  const keys = data.keys || [];
  // Dedup: replace if same credential_id exists
  const idx = keys.findIndex(k => k.credential_id_hex === keyData.credential_id_hex);
  if (idx >= 0) {
    keys[idx] = keyData;
    dlog('Key updated: credId=' + keyData.credential_id_hex.substring(0, 16));
  } else {
    keys.push(keyData);
    dlog('Key imported: credId=' + keyData.credential_id_hex.substring(0, 16) +
      ' rpId=' + keyData.rp_id + ' email=' + (keyData.email || '(none)') +
      ' total keys=' + keys.length);
  }
  await chrome.storage.local.set({ keys, enabled: true });
  await notifyConfigUpdate();
}

// ── Remove a key by credential_id_hex ──────────────────────────────────
async function removeKey(credentialId) {
  const data = await chrome.storage.local.get(['keys']);
  const keys = (data.keys || []).filter(k => k.credential_id_hex !== credentialId);
  await chrome.storage.local.set({ keys });
  if (keys.length === 0) {
    await chrome.storage.local.set({ enabled: false });
  }
  dlog('Key removed: credId=' + credentialId.substring(0, 16) + ' remaining=' + keys.length);
  await notifyConfigUpdate();
}

// ── Notify all tabs to update config ───────────────────────────────────
async function notifyConfigUpdate() {
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    try {
      await chrome.tabs.sendMessage(tab.id, { type: 'config_updated' });
    } catch (e) {}
  }
}

dlog('auto_auth background loaded (multi-key mode)');

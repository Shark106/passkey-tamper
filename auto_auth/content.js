// content.js — ISOLATED world content script
// Bridges config between service worker (background.js) and MAIN world (hook.js).
// Sends ALL imported keys to hook.js for multi-key matching.

(function () {
  'use strict';

  window.addEventListener('__auto_auth_request__', () => {
    sendConfigToHook();
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    if (changes.keys || changes.enabled) {
      sendConfigToHook();
    }
  });

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'config_updated') {
      sendConfigToHook();
      sendResponse({ ok: true });
    }
  });

  async function sendConfigToHook() {
    try {
      const data = await chrome.storage.local.get(['keys', 'enabled']);
      const keys = data.keys || [];
      const enabled = data.enabled !== false;

      if (keys.length === 0) {
        window.dispatchEvent(new CustomEvent('__auto_auth_config__', {
          detail: { action: 'clear' }
        }));
        return;
      }

      window.dispatchEvent(new CustomEvent('__auto_auth_config__', {
        detail: { keys, enabled }
      }));
    } catch (e) {
      console.error('[AUTO-AUTH content] sendConfigToHook error:', e);
    }
  }

  sendConfigToHook();
})();

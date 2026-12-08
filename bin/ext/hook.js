// hook.js — MAIN world content script
// Only provides token extraction bridge for content.js.
// All crypto + RPC is done in the service worker (background.js).

(function () {
  'use strict';

  // Mark DOM so ISOLATED-world content.js knows MAIN-world hook is live
  // (works across worlds because DOM attributes are shared).
  function setFlag() {
    try { document.documentElement.setAttribute('data-poc55-hook', '1'); } catch (e) {}
  }
  setFlag();
  document.addEventListener('DOMContentLoaded', setFlag);

  console.log('[HOOK] init: token bridge installed');

  // ── Token extraction request from ISOLATED world content.js ───────────
  window.addEventListener('__token_request__', () => {
    let data = {};
    try {
      if (window.WIZ_global_data) {
        data.fSid = window.WIZ_global_data.FdrFJe || '';
        data.at = window.WIZ_global_data.SNlM0e || '';
        data.bl = window.WIZ_global_data.cfb2h || '';
        // ★ Extract rapt from WIZ_global_data.Dbw5Ud (not just URL!)
        data.rapt = window.WIZ_global_data.Dbw5Ud || '';
      }
    } catch (e) {
      console.error('[HOOK] WIZ_global_data access error: ' + e.message);
    }
    if (!data.fSid || !data.at) {
      const scripts = document.querySelectorAll('script');
      for (const s of scripts) {
        const text = s.textContent || '';
        let m;
        if (!data.fSid && (m = text.match(/"FdrFJe":"(-?\d+)"/))) data.fSid = m[1];
        if (!data.at && (m = text.match(/"SNlM0e":"([^"]+)"/))) data.at = m[1];
        if (!data.bl && (m = text.match(/"cfb2h":"([^"]+)"/))) data.bl = m[1];
        if (!data.rapt && (m = text.match(/"Dbw5Ud":"([^"]+)"/))) data.rapt = m[1];
        if (data.fSid && data.at) break;
      }
    }
    console.log('[HOOK] Tokens: fSid=' + (data.fSid || '').substring(0, 16) +
      '... at=' + (data.at || '').substring(0, 16) + '... bl=' + (data.bl || '').substring(0, 40) +
      '... rapt=' + (data.rapt || '').substring(0, 16) + '...');
    window.dispatchEvent(new CustomEvent('__token_response__', { detail: data }));
  });
})();

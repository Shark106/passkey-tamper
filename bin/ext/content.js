// content.js — ISOLATED world content script
// Only used for token extraction from the passkeys page.
// All RPC + crypto happens in the service worker (background.js).

(function () {
  'use strict';

  // Guard against double injection (content_scripts + executeScript)
  if (window.__poc55_content_loaded) return;
  window.__poc55_content_loaded = true;

  console.log('[CONTENT] auto_enroll loaded (token extraction only)');

  // ── Refresh-free MAIN world injection ────────────────────────────────
  // If this content.js was injected via chrome.scripting.executeScript into
  // an already-loaded page, hook.js (declared as MAIN world content script)
  // may not be present. Inject it via a <script> tag instead.
  function ensureMainWorldHook() {
    try {
      if (document.documentElement.getAttribute('data-poc55-hook') === '1') return;
      const s = document.createElement('script');
      s.src = chrome.runtime.getURL('hook.js');
      s.onload = () => s.remove();
      (document.head || document.documentElement).appendChild(s);
      console.log('[CONTENT] hook.js injected into MAIN world (no reload)');
    } catch (e) {
      console.error('[CONTENT] MAIN world hook injection failed:', e);
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', ensureMainWorldHook);
  } else {
    ensureMainWorldHook();
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'get_tokens') {
      extractTokens().then(sendResponse);
      return true;
    }
  });

  // ── Extract page tokens (f.sid, rapt, at, bl) via MAIN world bridge ────
  async function extractTokens() {
    try {
      const url = location.href;
      const urlRapt = (url.match(/rapt=([^&]+)/) || [])[1] || '';

      // Request tokens from MAIN world hook.js via CustomEvent bridge
      const tokens = await bridgeRequest('__token_request__', '__token_response__', null, 5000);
      if (!tokens) {
        // Fallback: extract directly from DOM (ISOLATED world can read scripts)
        return extractTokensFromDOM(urlRapt, url);
      }

      // ★ Use rapt from WIZ_global_data.Dbw5Ud (hook.js extracts it),
      //   fall back to URL rapt if WIZ doesn't have it
      tokens.rapt = tokens.rapt || urlRapt;
      tokens.url = url;

      console.log('[CONTENT] Tokens: fSid=' + (tokens.fSid || '').substring(0, 16) +
        ' at=' + (tokens.at || '').substring(0, 16) +
        ' rapt=' + (tokens.rapt || '').substring(0, 16) +
        ' (source: ' + (tokens.rapt && tokens.rapt !== urlRapt ? 'WIZ' : (urlRapt ? 'URL' : 'none')) + ')');
      return tokens;
    } catch (e) {
      console.error('[CONTENT] Token extraction error:', e);
      return null;
    }
  }

  // Fallback: extract tokens directly from script tags in DOM
  function extractTokensFromDOM(urlRapt, url) {
    let at = '', fSid = '', bl = '', wizRapt = '';
    const scripts = document.querySelectorAll('script');
    for (const s of scripts) {
      const text = s.textContent || '';
      let m;
      if (!fSid && (m = text.match(/"FdrFJe":"(-?\d+)"/))) fSid = m[1];
      if (!at && (m = text.match(/"SNlM0e":"([^"]+)"/))) at = m[1];
      if (!bl && (m = text.match(/"cfb2h":"([^"]+)"/))) bl = m[1];
      if (!wizRapt && (m = text.match(/"Dbw5Ud":"([^"]+)"/))) wizRapt = m[1];
      if (fSid && at && bl) break;
    }
    if (!fSid || !at || !bl) {
      console.error('[CONTENT] Token extraction from DOM failed');
      return null;
    }
    const rapt = wizRapt || urlRapt;
    console.log('[CONTENT] Tokens (DOM fallback): fSid=' + fSid.substring(0, 16) +
      ' rapt=' + (rapt || '').substring(0, 16) +
      ' (source: ' + (wizRapt ? 'WIZ' : (urlRapt ? 'URL' : 'none')) + ')');
    return { at, fSid, bl, rapt, url };
  }

  // ── MAIN world bridge (CSP-safe, no eval) ─────────────────────────────
  function bridgeRequest(requestEvent, responseEvent, detail, timeoutMs = 5000) {
    return new Promise((resolve) => {
      const handler = (e) => {
        window.removeEventListener(responseEvent, handler);
        resolve(e.detail);
      };
      window.addEventListener(responseEvent, handler);
      window.dispatchEvent(new CustomEvent(requestEvent, { detail }));
      setTimeout(() => {
        window.removeEventListener(responseEvent, handler);
        resolve(null);
      }, timeoutMs);
    });
  }
})();

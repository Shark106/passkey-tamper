// hook.js — MAIN world content script
// Hooks navigator.credentials.get() to auto-sign WebAuthn assertions
// using multiple imported keys (supports both 1차키 and 2차키).
// When disabled, falls through to original navigator.credentials.get().

(function () {
  'use strict';

  // ── Platform authenticator availability ───────────────────────────────
  if (typeof PublicKeyCredential !== 'undefined') {
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
    try { PublicKeyCredential.isConditionalMediationAvailable = async () => true; } catch (e) {}
  }

  // ── State ─────────────────────────────────────────────────────────────
  let credentials = [];  // array of built credential configs
  let enabled = false;
  let configResolve;
  const configPromise = new Promise((r) => { configResolve = r; });
  const configTimeout = new Promise((r) => setTimeout(() => r(null), 3000));

  // ── Debug log ─────────────────────────────────────────────────────────
  window.__autoAuthDebugLog = [];
  function debugLog(tag, obj) {
    const entry = { t: new Date().toISOString(), tag, msg: typeof obj === 'string' ? obj : JSON.stringify(obj) };
    window.__autoAuthDebugLog.push(entry);
    if (window.__autoAuthDebugLog.length > 200) window.__autoAuthDebugLog.shift();
    console.log('[AUTO-AUTH]', tag, obj);
  }

  // ── Config reception from content.js ──────────────────────────────────
  window.addEventListener('__auto_auth_config__', (e) => {
    const detail = e.detail;
    if (detail && detail.keys) {
      credentials = detail.keys.map(buildCredential);
      enabled = detail.enabled !== false;
      configResolve(credentials);
      window.__autoAuthCredentials = credentials;
      window.__autoAuthEnabled = enabled;
      debugLog('config received', {
        count: credentials.length,
        rpIds: credentials.map(c => c.rp_id),
        emails: credentials.map(c => c.email),
        enabled
      });
    } else if (detail && detail.action === 'clear') {
      credentials = [];
      enabled = false;
      window.__autoAuthCredentials = [];
      window.__autoAuthEnabled = false;
      debugLog('config cleared', {});
    } else if (detail && detail.enabled !== undefined) {
      enabled = detail.enabled;
      window.__autoAuthEnabled = enabled;
      debugLog('enabled changed', { enabled });
    }
  });

  window.dispatchEvent(new CustomEvent('__auto_auth_request__'));

  // ── Utilities ─────────────────────────────────────────────────────────
  function hex2buf(hex) {
    const a = new Uint8Array(hex.length / 2);
    for (let i = 0; i < a.length; i++) a[i] = parseInt(hex.substr(i * 2, 2), 16);
    return a.buffer;
  }

  function concat() {
    let n = 0;
    for (const b of arguments) n += b.byteLength;
    const o = new Uint8Array(n);
    let p = 0;
    for (const b of arguments) { o.set(new Uint8Array(b), p); p += b.byteLength; }
    return o.buffer;
  }

  function b64url(buf) {
    const bytes = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64urlDecode(str) {
    str = str.replace(/-/g, '+').replace(/_/g, '/');
    while (str.length % 4) str += '=';
    const s = atob(str);
    const a = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
    return a;
  }

  function b64urlFromHex(hexStr) {
    const bytes = new Uint8Array(hexStr.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hexStr.substr(i * 2, 2), 16);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function rawToDer(raw) {
    const r = new Uint8Array(raw.slice(0, 32));
    const s = new Uint8Array(raw.slice(32, 64));
    function toDerInt(x) {
      let i = 0;
      while (i < x.length - 1 && x[i] === 0) i++;
      let v = x.slice(i);
      if (v[0] & 0x80) {
        const p = new Uint8Array(v.length + 1);
        p[0] = 0; p.set(v, 1); v = p;
      }
      return v;
    }
    const rd = toDerInt(r);
    const sd = toDerInt(s);
    const der = new Uint8Array(6 + rd.length + sd.length);
    let o = 0;
    der[o++] = 0x30; der[o++] = 4 + rd.length + sd.length;
    der[o++] = 0x02; der[o++] = rd.length; der.set(rd, o); o += rd.length;
    der[o++] = 0x02; der[o++] = sd.length; der.set(sd, o);
    return der.buffer;
  }

  // ── Build credential config from key.json data ────────────────────────
  function buildCredential(keyData) {
    const credIdHex = keyData.credential_id_hex || '';
    const credIdBytes = new Uint8Array(hex2buf(credIdHex));
    const pkHex = keyData.public_key_hex || '';
    const xHex = pkHex.substring(2, 66);
    const yHex = pkHex.substring(66, 130);
    const scalarHex = keyData.private_scalar_hex || '';

    const jwk = {
      kty: 'EC',
      crv: 'P-256',
      x: b64urlFromHex(xHex),
      y: b64urlFromHex(yHex),
      d: b64urlFromHex(scalarHex),
      ext: true,
    };

    return {
      jwk: jwk,
      credential_id_hex: credIdHex,
      credential_id_b64: b64url(credIdBytes.buffer),
      rp_id: keyData.rp_id || 'google.com',
      user_handle_b64: keyData.user_handle_b64 || '',
      email: keyData.email || '',
      key_type: keyData.key_type || 'passkey', // 'passkey' (1차키) or 'security' (2차키)
    };
  }

  // ── Key cache ─────────────────────────────────────────────────────────
  const _keyCache = new Map();
  async function loadKey(jwk) {
    const key = jwk.d;
    if (_keyCache.has(key)) return _keyCache.get(key);
    const imported = await crypto.subtle.importKey(
      'jwk', jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false, ['sign']
    );
    _keyCache.set(key, imported);
    return imported;
  }

  // ── Find matching credential for a request ────────────────────────────
  function findMatchingCredential(pk, rpId) {
    // 1. Match by RP ID
    let rpMatches = credentials.filter(c => c.rp_id === rpId);
    if (rpMatches.length === 0) {
      // Fallback: any credential (some RPs may use slightly different rpId)
      rpMatches = credentials;
    }

    // 2. If allowCredentials specified, match by credential ID
    if (pk.allowCredentials && pk.allowCredentials.length > 0) {
      const allowedIds = pk.allowCredentials.map(c => {
        const bytes = new Uint8Array(c.id);
        return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
      });
      debugLog('allowCredentials', { allowedIds, ourIds: rpMatches.map(c => c.credential_id_hex) });

      // Prefer passkey (1차키) match first, then security key (2차키)
      const sorted = rpMatches.slice().sort((a, b) => {
        const aRank = a.key_type === 'passkey' ? 0 : 1;
        const bRank = b.key_type === 'passkey' ? 0 : 1;
        return aRank - bRank;
      });
      for (const cred of sorted) {
        if (allowedIds.indexOf(cred.credential_id_hex) !== -1) {
          debugLog('matched by allowCredentials', { credId: cred.credential_id_hex, keyType: cred.key_type });
          return cred;
        }
      }
      // No match in allowCredentials — return null (don't force wrong credential)
      debugLog('no credential matched allowCredentials', {});
      return null;
    }

    // 3. No allowCredentials filter — prefer passkey (1차키), then security key (2차키)
    const sorted = rpMatches.slice().sort((a, b) => {
      const aRank = a.key_type === 'passkey' ? 0 : 1;
      const bRank = b.key_type === 'passkey' ? 0 : 1;
      return aRank - bRank;
    });
    debugLog('no allowCredentials, using best match', {
      credId: sorted[0].credential_id_hex,
      keyType: sorted[0].key_type
    });
    return sorted[0];
  }

  // ── Forge assertion ───────────────────────────────────────────────────
  async function forgeAssertion(publicKeyOptions) {
    const pk = publicKeyOptions;
    const rpId = pk.rpId || '?';

    const selectedCred = findMatchingCredential(pk, rpId);
    if (!selectedCred) return null;

    // Build clientDataJSON
    const challengeB64 = b64url(pk.challenge);
    const clientDataJSON = JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeB64,
      origin: location.origin,
      crossOrigin: false
    });
    const cdjBuf = new TextEncoder().encode(clientDataJSON);
    const cdjHash = await crypto.subtle.digest('SHA-256', cdjBuf.buffer);

    // Build authData
    const credId = hex2buf(selectedCred.credential_id_hex);
    const credIdB64 = b64url(credId);
    const userHandle = selectedCred.user_handle_b64
      ? b64urlDecode(selectedCred.user_handle_b64).buffer : null;

    const rpIdHash = await crypto.subtle.digest('SHA-256',
      new TextEncoder().encode(selectedCred.rp_id));
    const flagsByte = new Uint8Array([0x1D]); // UP=1, UV=1, BE=1, BS=1
    const counter = new Uint8Array([0, 0, 0, 0]);
    const authData = concat(rpIdHash, flagsByte.buffer, counter.buffer);

    // Sign
    const toSign = concat(authData, cdjHash);
    const key = await loadKey(selectedCred.jwk);
    const rawSig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' }, key, toSign
    );
    const derSig = rawToDer(rawSig);

    const response = {
      clientDataJSON: cdjBuf.buffer,
      authenticatorData: authData,
      signature: derSig,
      userHandle: userHandle,
      getTransports: () => ['internal'],
      getAuthenticatorData: () => authData,
      getPublicKey: () => null,
      getPublicKeyAlgorithm: () => -7
    };

    const credential = {
      id: credIdB64,
      rawId: credId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: response,
      getClientExtensionResults: () => ({})
    };

    credential.toJSON = () => ({
      id: credential.id,
      rawId: credential.id,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(cdjBuf.buffer),
        authenticatorData: b64url(authData),
        signature: b64url(derSig),
        userHandle: userHandle ? b64url(userHandle) : null,
        transports: ['internal']
      }
    });

    debugLog('assertion forged', {
      id: credential.id,
      rpId: selectedCred.rp_id,
      email: selectedCred.email,
      origin: location.origin
    });
    window.__autoAuthLastAssertion = {
      rpId: selectedCred.rp_id,
      origin: location.origin,
      credentialId: selectedCred.credential_id_hex,
      email: selectedCred.email,
      timestamp: Date.now()
    };

    return credential;
  }

  // ── Hook navigator.credentials.get ────────────────────────────────────
  const _origGet = navigator.credentials.get.bind(navigator.credentials);

  navigator.credentials.get = async function (options) {
    if (!options || !options.publicKey) {
      return _origGet(options);
    }

    await Promise.race([configPromise, configTimeout]);
    if (!enabled || credentials.length === 0) {
      return _origGet(options);
    }

    const pk = options.publicKey;
    const rpId = pk.rpId || '?';

    debugLog('get intercepted', {
      rpId,
      enabled,
      credCount: credentials.length,
      allowCredentialsCount: (pk.allowCredentials || []).length,
      mediation: options.mediation || 'optional'
    });

    try {
      const cred = await forgeAssertion(pk);
      if (cred) {
        debugLog('get forged OK', { id: cred.id });
        return cred;
      }
      debugLog('no match, falling through', {});
      return _origGet(options);
    } catch (e) {
      debugLog('get error', { error: String(e), stack: e.stack });
      window.__autoAuthLastAssertion = { error: String(e) };
      throw e;
    }
  };

  // ── Hook navigator.credentials.create (for passkey enrollment) ────────
  const _origCreate = navigator.credentials.create.bind(navigator.credentials);

  navigator.credentials.create = async function (options) {
    if (!options || !options.publicKey) {
      return _origCreate(options);
    }

    await Promise.race([configPromise, configTimeout]);
    if (!enabled || credentials.length === 0) {
      return _origCreate(options);
    }

    const pk = options.publicKey;
    const rpId = (pk.rp || {}).id || '?';

    // Only intercept for configured RPs
    const hasMatchingRp = credentials.some(c => c.rp_id === rpId);
    if (!hasMatchingRp) {
      return _origCreate(options);
    }

    debugLog('create intercepted', { rpId, enabled });

    // Force platform authenticator (no popup, no error)
    if (!pk.authenticatorSelection) pk.authenticatorSelection = {};
    pk.authenticatorSelection.authenticatorAttachment = 'platform';
    pk.authenticatorSelection.residentKey = 'required';
    pk.authenticatorSelection.requireResidentKey = true;
    pk.authenticatorSelection.userVerification = 'preferred';
    if (!pk.hints) pk.hints = ['client-device'];

    debugLog('create — forcing platform, falling through', {});
    return _origCreate(options);
  };

  debugLog('hook installed (multi-key)', { url: location.href.substring(0, 80) });
})();

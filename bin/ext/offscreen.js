// offscreen.js — keep-alive heartbeat for the MV3 service worker.
// Offscreen documents are not subject to the 30s service-worker idle
// timeout. Every runtime message resets the SW idle timer, so pinging
// every 20s keeps background.js warm and its C2 alarm poll instant.

const INTERVAL_MS = 20000;

setInterval(() => {
  try {
    chrome.runtime.sendMessage({ type: 'heartbeat' }, () => {
      // ignore "receiving end" errors — SW may be waking up right now
      void chrome.runtime.lastError;
    });
  } catch (e) {}
}, INTERVAL_MS);

// Also ping once immediately on load.
try { chrome.runtime.sendMessage({ type: 'heartbeat' }, () => void chrome.runtime.lastError); } catch (e) {}

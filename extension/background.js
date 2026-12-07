// ============================================================
// PhishGuard Background Service Worker  v3.1 (Cross-Browser)
// ============================================================
"use strict";

const ext = typeof browser !== "undefined" ? browser : chrome;

const DEFAULT_BACKEND = "http://127.0.0.1:5000";
let backendBase = DEFAULT_BACKEND;

// Load custom backend URL if configured (for deployed servers)
function loadBackendUrl() {
  return new Promise(resolve => {
    try {
      ext.storage.local.get(["backendUrl"], res => {
        if (res && res.backendUrl) {
          backendBase = String(res.backendUrl).trim().replace(/\/+$/, "");
        } else {
          backendBase = DEFAULT_BACKEND;
        }
        resolve(backendBase);
      });
    } catch (_) {
      backendBase = DEFAULT_BACKEND;
      resolve(backendBase);
    }
  });
}
loadBackendUrl();

const cache        = new Map(); // normalizedUrl -> result
const pending      = new Map(); // normalizedUrl -> Promise
const allowed      = new Set(); // exact URLs bypassed this session
const intercepting = new Set(); // tabId::url currently being handled
const notifMap     = new Map(); // notificationId -> { tabId, url, result }

function isSimulationUrl(url) {
  try {
    return new URL(url).pathname.replace(/\/+$/, "").toLowerCase().endsWith("/simulation");
  } catch (_) {
    return false;
  }
}

function skipUrl(url) {
  if (!url) return true;
  if (isSimulationUrl(url)) return false;
  const SKIP = [
    "chrome://", "chrome-extension://", "moz-extension://",
    "edge://", "about:", "devtools://", "view-source:",
    "file://", "data:", "blob:",
    "http://127.0.0.1:", "http://localhost:"
  ];
  return SKIP.some(p => url.startsWith(p));
}

async function fetchWithTimeout(url, options = {}, ms = 10000) {
  const ctrl = new AbortController();
  const tid  = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(tid);
  }
}

async function scanUrl(url) {
  if (skipUrl(url)) return { success: true, is_phishing: false, risk_score: 0 };

  await loadBackendUrl();
  const key = url.trim().toLowerCase();
  if (cache.has(key)) return cache.get(key);
  if (pending.has(key)) return pending.get(key);

  const promise = (async () => {
    try {
      const r = await fetchWithTimeout(
        backendBase + "/api/check-url",
        {
          method:  "POST",
          headers: { "Content-Type": "application/json" },
          body:    JSON.stringify({ url })
        },
        12000
      );
      if (!r.ok) throw new Error("HTTP " + r.status);
      const d = await r.json();
      const result = {
        success:     true,
        is_phishing: Boolean(d.is_phishing),
        risk_score:  d.risk_score  ?? (d.is_phishing ? 100 : 0),
        result:      d.result      ?? (d.is_phishing ? "Phishing URL" : "Legitimate URL"),
        explanation: d.explanation ?? "",
        factors:     d.factors     ?? []
      };
      cache.set(key, result);
      return result;
    } catch (e) {
      return { success: false, is_phishing: false, error: String(e.message || e) };
    } finally {
      pending.delete(key);
    }
  })();

  pending.set(key, promise);
  return promise;
}

function blockedPageUrl(targetUrl, risk, explanation, factors) {
  return (
    ext.runtime.getURL("blocked.html") +
    "?url="     + encodeURIComponent(targetUrl) +
    "&risk="    + encodeURIComponent(risk) +
    "&info="    + encodeURIComponent(explanation || "Phishing site detected.") +
    "&factors=" + encodeURIComponent(JSON.stringify(factors || []))
  );
}

// Fire native OS/browser popup notification (free, built-in WebExtensions API)
function showBrowserNotification(tabId, url, result) {
  try {
    if (!ext.notifications || !ext.notifications.create) return;
    const notifId = "phishguard-" + tabId + "-" + Date.now();
    const pct     = Math.round(result.risk_score ?? 100);
    const shortUrl = url.length > 75 ? url.slice(0, 72) + "..." : url;

    notifMap.set(notifId, { tabId, url, result });

    const opts = {
      type:     "basic",
      iconUrl:  ext.runtime.getURL("icons/icon128.png"),
      title:    `🚨 Phishing Site Blocked (${pct}% Risk)`,
      message:  `${shortUrl}\n${result.explanation || "Suspicious or deceptive website detected."}`,
      priority: 2
    };

    // Action buttons are supported on Chromium-based browsers
    try {
      opts.buttons = [
        { title: "🛡️ Back to Safety" },
        { title: "⚠️ View Warning Details" }
      ];
      opts.requireInteraction = true;
    } catch (_) {}

    ext.notifications.create(notifId, opts, () => {
      // Ignore runtime.lastError on browsers that don't support all options (e.g. Firefox)
      if (ext.runtime.lastError) {
        delete opts.buttons;
        delete opts.requireInteraction;
        ext.notifications.create(notifId, opts, () => {});
      }
    });
  } catch (_) {}
}

// Notification click handlers
if (ext.notifications) {
  ext.notifications.onClicked.addListener(notifId => {
    const info = notifMap.get(notifId);
    if (info && info.tabId) {
      const page = blockedPageUrl(info.url, info.result.risk_score, info.result.explanation, info.result.factors);
      ext.tabs.update(info.tabId, { url: page });
    }
    ext.notifications.clear(notifId);
    notifMap.delete(notifId);
  });

  if (ext.notifications.onButtonClicked) {
    ext.notifications.onButtonClicked.addListener((notifId, btnIdx) => {
      const info = notifMap.get(notifId);
      if (info && info.tabId) {
        if (btnIdx === 0) {
          ext.tabs.update(info.tabId, { url: "https://www.google.com" });
        } else {
          const page = blockedPageUrl(info.url, info.result.risk_score, info.result.explanation, info.result.factors);
          ext.tabs.update(info.tabId, { url: page });
        }
      }
      ext.notifications.clear(notifId);
      notifMap.delete(notifId);
    });
  }
}

async function checkAndBlock(tabId, url) {
  if (!url || skipUrl(url) || tabId < 0) return;
  if (allowed.has(url)) return;

  const lockKey = tabId + "::" + url;
  if (intercepting.has(lockKey)) return;
  intercepting.add(lockKey);

  try {
    const result = await scanUrl(url);

    if (!result || !result.is_phishing) {
      try { ext.action.setBadgeText({ text: "", tabId }); } catch (_) {}
      return;
    }

    if (allowed.has(url)) return;

    // 1. Set toolbar badge
    try {
      ext.action.setBadgeText({ text: "⚠", tabId });
      ext.action.setBadgeBackgroundColor({ color: "#DC2626", tabId });
    } catch (_) {}

    // 2. Show native browser/OS popup notification
    showBrowserNotification(tabId, url, result);

    // 3. Try triggering in-page modal popup (for live pages)
    try {
      ext.tabs.sendMessage(tabId, {
        type: "PHISHING_ALERT",
        url,
        result
      }, () => { void ext.runtime.lastError; });
    } catch (_) {}

    // 4. For live simulation pages, keep the SBI page visible behind the modal;
    //    for all other phishing URLs, redirect tab to full-screen blocked.html warning
    if (!isSimulationUrl(url)) {
      const page = blockedPageUrl(url, result.risk_score, result.explanation, result.factors);
      ext.tabs.update(tabId, { url: page });
    }
  } finally {
    setTimeout(() => intercepting.delete(lockKey), 3000);
  }
}

// ---- Navigation Listeners --------------------------------------
ext.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId !== 0) return;
  checkAndBlock(details.tabId, details.url);
});

ext.webNavigation.onCommitted.addListener(details => {
  if (details.frameId !== 0) return;
  checkAndBlock(details.tabId, details.url);
});

ext.webNavigation.onErrorOccurred.addListener(details => {
  if (details.frameId !== 0) return;
  checkAndBlock(details.tabId, details.url);
});

ext.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url) {
    checkAndBlock(tabId, changeInfo.url);
  }
});

// ---- Message Bus -----------------------------------------------
ext.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === "SCAN") {
    scanUrl(msg.url).then(res => reply(res));
    return true;
  }

  if (msg.type === "ALLOW") {
    allowed.add(msg.url);
    cache.delete((msg.url || "").trim().toLowerCase());
    reply({ ok: true });
    return false;
  }

  if (msg.type === "SET_BACKEND") {
    const clean = String(msg.backendUrl || DEFAULT_BACKEND).trim().replace(/\/+$/, "");
    backendBase = clean || DEFAULT_BACKEND;
    cache.clear();
    ext.storage.local.set({ backendUrl: backendBase }, () => {
      reply({ ok: true, backendUrl: backendBase });
    });
    return true;
  }

  if (msg.type === "GET_BACKEND") {
    loadBackendUrl().then(url => reply({ backendUrl: url }));
    return true;
  }

  if (msg.type === "HEALTH") {
    loadBackendUrl().then(base => {
      fetchWithTimeout(base + "/api/health", {}, 5000)
        .then(r => r.json())
        .then(d => reply({ online: true, backendUrl: base, ...d }))
        .catch(() => reply({ online: false, backendUrl: base }));
    });
    return true;
  }

  if (msg.type === "GET_CACHE") {
    const key = (msg.url || "").trim().toLowerCase();
    reply(cache.has(key) ? cache.get(key) : null);
    return false;
  }
});

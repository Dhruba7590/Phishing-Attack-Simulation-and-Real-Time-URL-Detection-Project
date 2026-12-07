// PhishGuard Popup  v3.1 (Cross-Browser)
"use strict";

const ext = typeof browser !== "undefined" ? browser : chrome;

const st             = document.getElementById("st");
const stDot          = document.getElementById("stDot");
const stTxt          = document.getElementById("stTxt");
const tabUrl         = document.getElementById("tabUrl");
const tabResult      = document.getElementById("tabResult");
const tabBadge       = document.getElementById("tabBadge");
const tabRisk        = document.getElementById("tabRisk");
const tabBar         = document.getElementById("tabBar");
const tabExplain     = document.getElementById("tabExplain");
const tabTags        = document.getElementById("tabTags");
const tabActions     = document.getElementById("tabActions");
const btnLeave       = document.getElementById("btnLeave");
const btnWarnPage    = document.getElementById("btnWarnPage");

const manInput       = document.getElementById("manInput");
const scanBtn        = document.getElementById("scanBtn");
const manResult      = document.getElementById("manResult");
const manBadge       = document.getElementById("manBadge");
const manRisk        = document.getElementById("manRisk");
const manBar         = document.getElementById("manBar");
const manExplain     = document.getElementById("manExplain");
const manTags        = document.getElementById("manTags");

const backendInput   = document.getElementById("backendInput");
const saveBackendBtn = document.getElementById("saveBackendBtn");
const backendHint    = document.getElementById("backendHint");

let activeTabId     = null;
let activeTabUrl    = "";
let activeTabResult = null;

function msgBg(payload) {
  return new Promise(resolve => {
    try {
      ext.runtime.sendMessage(payload, r => {
        if (ext.runtime.lastError) {
          resolve(null);
        } else {
          resolve(r);
        }
      });
    } catch (_) {
      resolve(null);
    }
  });
}

async function fetchScan(url) {
  const bg = await msgBg({ type: "SCAN", url });
  if (bg && bg.success !== false) return bg;
  return {
    success: false,
    error: (bg && bg.error) || "Could not reach Flask server. Check Backend URL below."
  };
}

function renderResult(res, badge, risk, bar, explain, tags, actionsEl) {
  const pct   = Math.max(0, Math.min(100, res.risk_score ?? (res.is_phishing ? 100 : 0)));
  const phish = Boolean(res.is_phishing);

  badge.className   = "badge " + (phish ? "phish" : "safe");
  badge.textContent = phish ? "🚨 Phishing" : "🛡️ Safe";
  risk.textContent  = pct + "% Risk";
  bar.style.width   = Math.max(5, pct) + "%";
  explain.textContent = res.explanation || (phish ? "High-risk phishing site detected." : "Site appears legitimate.");

  tags.innerHTML = "";
  (res.factors || []).forEach(f => {
    const s = document.createElement("span");
    s.className   = "tag";
    s.textContent = f.name + ": " + f.direction;
    tags.appendChild(s);
  });

  if (actionsEl) actionsEl.classList.toggle("hidden", !phish);
}

async function checkHealth() {
  st.className      = "status chk";
  stDot.className   = "dot chk";
  stTxt.textContent = "Checking…";

  const r = await msgBg({ type: "HEALTH" });
  if (r && r.backendUrl && !backendInput.value) {
    backendInput.value = r.backendUrl;
  }
  if (r && r.online) {
    st.className      = "status on";
    stDot.className   = "dot on";
    stTxt.textContent = "Backend Online";
  } else {
    st.className      = "status off";
    stDot.className   = "dot off";
    stTxt.textContent = "Backend Offline";
  }
}

// 1. Load backend URL & check health
(async () => {
  const b = await msgBg({ type: "GET_BACKEND" });
  if (b && b.backendUrl) backendInput.value = b.backendUrl;
  await checkHealth();
})();

saveBackendBtn.addEventListener("click", async () => {
  const val = backendInput.value.trim() || "http://127.0.0.1:5000";
  const res = await msgBg({ type: "SET_BACKEND", backendUrl: val });
  if (res && res.ok) {
    backendInput.value = res.backendUrl;
    backendHint.textContent = "Saved! Checking connection…";
    await checkHealth();
    backendHint.textContent = "Active server: " + res.backendUrl;
  }
});

// 2. Active tab scan
ext.tabs.query({ active: true, currentWindow: true }, async tabs => {
  if (!tabs || !tabs[0]) return;
  const tab    = tabs[0];
  activeTabId  = tab.id;
  activeTabUrl = tab.url || "";

  tabUrl.textContent = activeTabUrl || "—";

  if (!activeTabUrl.startsWith("http://") && !activeTabUrl.startsWith("https://")) {
    tabResult.classList.remove("hidden");
    tabBadge.className    = "badge gray";
    tabBadge.textContent  = "N/A";
    tabRisk.textContent   = "—";
    tabExplain.textContent = "Internal or special browser page.";
    return;
  }

  tabResult.classList.remove("hidden");
  tabBadge.className    = "badge gray";
  tabBadge.textContent  = "Scanning…";
  tabRisk.textContent   = "—";

  const res = await fetchScan(activeTabUrl);

  if (!res || !res.success) {
    tabBadge.className    = "badge gray";
    tabBadge.textContent  = "Offline";
    tabRisk.textContent   = "—";
    tabExplain.textContent = res?.error || "Start python app.py to enable scanning.";
    return;
  }

  activeTabResult = res;
  renderResult(res, tabBadge, tabRisk, tabBar, tabExplain, tabTags, tabActions);
});

btnLeave.addEventListener("click", () => {
  if (activeTabId) ext.tabs.update(activeTabId, { url: "https://www.google.com" });
  window.close();
});

btnWarnPage.addEventListener("click", () => {
  if (!activeTabId || !activeTabUrl) return;
  const r = activeTabResult || {};
  const page =
    ext.runtime.getURL("blocked.html") +
    "?url="     + encodeURIComponent(activeTabUrl) +
    "&risk="    + encodeURIComponent(r.risk_score ?? 100) +
    "&info="    + encodeURIComponent(r.explanation || "This site was flagged by PhishGuard AI as a phishing or deceptive website.") +
    "&factors=" + encodeURIComponent(JSON.stringify(r.factors || []));
  ext.tabs.update(activeTabId, { url: page });
  window.close();
});

// 3. Manual scanner
async function doScan() {
  let url = manInput.value.trim();
  if (!url) { manInput.focus(); return; }
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    url = "http://" + url;
    manInput.value = url;
  }

  scanBtn.disabled    = true;
  scanBtn.textContent = "…";
  manResult.classList.remove("hidden");
  manBadge.className    = "badge gray";
  manBadge.textContent  = "Scanning…";
  manRisk.textContent   = "—";
  manExplain.textContent = "Contacting ML model…";
  manTags.innerHTML   = "";
  manBar.style.width  = "15%";

  const res = await fetchScan(url);

  scanBtn.disabled    = false;
  scanBtn.textContent = "Scan";

  if (!res || !res.success) {
    manBadge.className    = "badge gray";
    manBadge.textContent  = "Error";
    manRisk.textContent   = "—";
    manExplain.textContent = res?.error || "Cannot reach Flask server.";
    manBar.style.width = "0%";
    return;
  }

  renderResult(res, manBadge, manRisk, manBar, manExplain, manTags, null);
}

scanBtn.addEventListener("click", doScan);
manInput.addEventListener("keydown", e => { if (e.key === "Enter") doScan(); });

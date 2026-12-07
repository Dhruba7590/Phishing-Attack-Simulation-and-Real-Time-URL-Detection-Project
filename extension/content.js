// ============================================================
// PhishGuard In-Page Open-Source Modal Popup  v3.2
// Shadow DOM isolated — works on any browser, zero dependencies
// ============================================================
(function () {
  "use strict";

  const ext = typeof browser !== "undefined" ? browser : chrome;
  const currentUrl = window.location.href;

  const isSimulation = window.location.pathname.replace(/\/+$/, "").toLowerCase().endsWith("/simulation");
  if (!currentUrl.startsWith("http://") && !currentUrl.startsWith("https://")) return;
  if (!isSimulation && (currentUrl.startsWith("http://127.0.0.1") || currentUrl.startsWith("http://localhost"))) return;

  const dismissKey = "phishguard_allow_" + currentUrl;
  try {
    if (sessionStorage.getItem(dismissKey) === "1") return;
  } catch (_) {}

  let shown = false;

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showWarningModal(url, result) {
    if (shown || document.getElementById("phishguard-modal-host")) return;
    shown = true;

    const risk = Math.max(0, Math.min(100, Math.round(result.risk_score ?? 100)));
    const info = result.explanation || "This website has been flagged as a phishing or deceptive site.";
    const factors = Array.isArray(result.factors) ? result.factors : [];

    const host = document.createElement("div");
    host.id = "phishguard-modal-host";
    host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647;";

    const shadow = host.attachShadow({ mode: "closed" });

    const tagsHtml = factors
      .map(f => `<span class="pg-pill">⚠️ ${esc(f.name)}: <em>${esc(f.direction)}</em></span>`)
      .join("");

    shadow.innerHTML = `
      <style>
        *{box-sizing:border-box;margin:0;padding:0}
        .pg-backdrop{
          position:fixed;inset:0;z-index:2147483647;
          background:rgba(15,23,42,.86);
          backdrop-filter:blur(6px);
          display:flex;align-items:center;justify-content:center;
          padding:20px;
          font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;
        }
        .pg-card{
          background:#fff;border-radius:16px;width:100%;max-width:660px;
          box-shadow:0 28px 60px -12px rgba(0,0,0,.75);
          overflow:hidden;animation:pgPop .28s cubic-bezier(.16,1,.3,1) both;
        }
        @keyframes pgPop{
          from{opacity:0;transform:scale(.95) translateY(16px)}
          to{opacity:1;transform:scale(1) translateY(0)}
        }
        .pg-hdr{
          background:#dc2626;color:#fff;
          padding:22px 28px;display:flex;align-items:center;gap:16px;
        }
        .pg-ico{
          width:52px;height:52px;min-width:52px;border-radius:50%;
          background:rgba(255,255,255,.18);display:flex;align-items:center;
          justify-content:center;font-size:26px;
        }
        .pg-hdr h2{font-size:21px;font-weight:800;line-height:1.2;color:#fff}
        .pg-hdr p{font-size:13px;color:#fee2e2;margin-top:4px;line-height:1.4}
        .pg-body{padding:22px 28px;display:flex;flex-direction:column;gap:16px}
        .pg-url-box{
          background:#fff;border:1px solid #e2e8f0;border-radius:10px;
          padding:12px 14px;max-height:185px;overflow-y:auto;
        }
        .pg-url{
          font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
          font-size:13px;color:#b91c1c;font-weight:600;
          word-break:break-all;line-height:1.55;display:block;
        }
        .pg-risk-row{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}
        .pg-risk-title{font-size:13.5px;font-weight:600;color:#334155}
        .pg-risk-pct{font-size:15px;font-weight:800;color:#dc2626}
        .pg-bar-track{height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden}
        .pg-bar-fill{
          height:100%;
          background:linear-gradient(90deg,#f59e0b 0%,#ea580c 45%,#dc2626 100%);
          width:${Math.max(8, risk)}%;
        }
        .pg-info{
          background:#fff1f2;border-left:4px solid #e11d48;border-radius:8px;
          padding:13px 16px;font-size:13.5px;line-height:1.55;color:#881337;
        }
        .pg-info strong{color:#9f1239;display:block;margin-bottom:3px}
        .pg-factors-title{
          font-size:11.5px;font-weight:800;text-transform:uppercase;
          letter-spacing:.5px;color:#334155;margin-bottom:8px;
        }
        .pg-tags{display:flex;flex-wrap:wrap;gap:8px}
        .pg-pill{
          background:#f1f5f9;border:1px solid #cbd5e1;border-radius:6px;
          padding:6px 11px;font-size:12.5px;color:#334155;
          display:inline-flex;align-items:center;gap:5px;
        }
        .pg-pill em{font-style:italic;color:#475569}
        .pg-ftr{
          padding:18px 28px;background:#f8fafc;border-top:1px solid #e2e8f0;
          display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;
        }
        .pg-btn-unsafe{
          background:none;border:none;padding:6px 2px;
          color:#64748b;font-size:13.5px;font-weight:500;
          text-decoration:underline;cursor:pointer;
        }
        .pg-btn-unsafe:hover{color:#dc2626}
        .pg-btn-safe{
          background:#1d64f2;color:#fff;border:none;border-radius:8px;
          padding:11px 22px;font-size:14.5px;font-weight:700;cursor:pointer;
          display:inline-flex;align-items:center;gap:8px;
          box-shadow:0 4px 12px rgba(29,100,242,.35);
        }
        .pg-btn-safe:hover{background:#1e40af}
      </style>
      <div class="pg-backdrop">
        <div class="pg-card" role="alertdialog" aria-modal="true">
          <div class="pg-hdr">
            <div class="pg-ico">⚠️</div>
            <div>
              <h2>Phishing Attack Detected!</h2>
              <p>PhishGuard AI has blocked access to this suspected malicious website.</p>
            </div>
          </div>
          <div class="pg-body">
            <div class="pg-url-box">
              <span class="pg-url">${esc(url)}</span>
            </div>
            <div>
              <div class="pg-risk-row">
                <span class="pg-risk-title">Assessed Phishing Probability</span>
                <span class="pg-risk-pct">${risk}% Risk</span>
              </div>
              <div class="pg-bar-track"><div class="pg-bar-fill"></div></div>
            </div>
            <div class="pg-info">
              <strong>Security Assessment:</strong>
              ${esc(info)}
            </div>
            ${tagsHtml ? `<div><div class="pg-factors-title">KEY RISK FACTORS DETECTED:</div><div class="pg-tags">${tagsHtml}</div></div>` : ""}
          </div>
          <div class="pg-ftr">
            <button class="pg-btn-unsafe" id="pgContinue">Ignore warning and proceed (Dangerous)</button>
            <button class="pg-btn-safe" id="pgBack">🛡️ Back to Safety</button>
          </div>
        </div>
      </div>
    `;

    (document.documentElement || document.body).appendChild(host);

    shadow.getElementById("pgBack").addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "https://www.google.com";
      }
    });

    shadow.getElementById("pgContinue").addEventListener("click", () => {
      try { sessionStorage.setItem(dismissKey, "1"); } catch (_) {}
      try { ext.runtime.sendMessage({ type: "ALLOW", url }); } catch (_) {}
      host.remove();
    });
  }

  try {
    ext.runtime.onMessage.addListener(msg => {
      if (msg && msg.type === "PHISHING_ALERT" && msg.result) {
        showWarningModal(msg.url || currentUrl, msg.result);
      }
    });
  } catch (_) {}

  try {
    ext.runtime.sendMessage({ type: "SCAN", url: currentUrl }, res => {
      if (ext.runtime.lastError) return;
      if (res && res.success && res.is_phishing) {
        showWarningModal(currentUrl, res);
      }
    });
  } catch (_) {}
})();

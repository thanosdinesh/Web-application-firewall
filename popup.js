// ShieldAI WAF — Popup v3.2
'use strict';

let isEnabled     = true;
let currentUrl    = '';
let currentDomain = '';
let activeTabId   = null;

// ── BOOT ──────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {

  // Wire buttons
  document.getElementById('mainToggle').addEventListener('click', onToggle);
  document.getElementById('btnBlock').addEventListener('click', onBlock);
  document.getElementById('btnTrust').addEventListener('click', onTrust);
  document.getElementById('btnDash').addEventListener('click', onDash);

  // Show scanning state right away
  setBarScanning();

  // THE KEY FIX: query the last focused browser window's active tab
  // NOT currentWindow (which is the popup's own window)
  chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
    // Filter out extension pages, new tab pages, etc.
    const tab = (tabs || []).find(t =>
      t.url && t.url.startsWith('http')
    );

    if (tab) {
      activeTabId   = tab.id;
      currentUrl    = tab.url;
      currentDomain = getDomain(tab.url);
      showUrl(tab.url);

      // Ask background for the cached result for this tab
      // (background already classified it when the page loaded)
      loadTabResult(tab.id, tab.url, 6);
    } else {
      // No http tab found (new tab page, settings, etc.)
      showUrl('No web page open');
      setBarResult({ score: 0, action: 'ALLOW', reasons: [] });
    }
  });

  // Load toggle state and stats
  sendMsg({ type: 'GET_STATUS' }, (res) => {
    if (!res) return;
    isEnabled = res.isEnabled;
    drawToggle();
    drawStats(res.sessionStats);
  });

  // Load recent request log
  sendMsg({ type: 'GET_STATS' }, (res) => {
    if (res && res.logs) drawLog(res.logs);
    if (res) drawStats(res);
  });

  // Live updates pushed from background
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'REQUEST_ANALYZED') {
      drawStats(msg.stats);
      addToLog(msg.url, msg.result.action);
      // If this is the current tab, update risk bar
      if (msg.url === currentUrl) setBarResult(msg.result);
    }
    if (msg.type === 'ACTIVE_TAB') {
      currentUrl    = msg.url;
      currentDomain = getDomain(msg.url);
      showUrl(msg.url);
      setBarResult(msg.result);
      if (msg.stats) drawStats(msg.stats);
    }
  });
});

// ── LOAD TAB RESULT (with retry) ─────────────────────────────────
// Asks background for cached classification of tabId
// Retries because service worker may still be waking up
function loadTabResult(tabId, url, tries) {
  sendMsg({ type: 'GET_TAB_RESULT', tabId, url }, (res) => {
    if (!res || !res.ready) {
      // Not ready yet — retry
      if (tries > 0) {
        setTimeout(() => loadTabResult(tabId, url, tries - 1), 350);
      } else {
        // All retries done — do a direct classify
        sendMsg({ type: 'GET_TAB_RESULT', tabId, url }, (r) => {
          if (r && r.result) setBarResult(r.result);
          else setBarResult({ score: 0, action: 'ALLOW', reasons: ['Could not scan'] });
        });
      }
      return;
    }
    // Got a result
    setBarResult(res.result);
    if (res.stats) drawStats(res.stats);
  });
}

// ── TOGGLE ────────────────────────────────────────────────────────
function onToggle() {
  isEnabled = !isEnabled;
  sendMsg({ type: 'TOGGLE', value: isEnabled }, () => {
    drawToggle();
    if (activeTabId && currentUrl.startsWith('http')) {
      setBarScanning();
      loadTabResult(activeTabId, currentUrl, 3);
    }
  });
}

function drawToggle() {
  document.getElementById('mainToggle').className = 'tog ' + (isEnabled ? 'on' : 'off');
  document.getElementById('togLabel').textContent = isEnabled ? 'ON' : 'OFF';
  document.getElementById('banner').className     = 'banner ' + (isEnabled ? 'on' : 'off');
  document.getElementById('bannerDot').className  = 'dot ' + (isEnabled ? 'g' : 'r');
  document.getElementById('bannerText').textContent = isEnabled ? 'PROTECTION ACTIVE' : 'PROTECTION DISABLED';
}

// ── BLOCK ─────────────────────────────────────────────────────────
function onBlock() {
  if (!currentDomain) { alert('No website detected.'); return; }

  const btn = document.getElementById('btnBlock');
  btn.disabled    = true;
  btn.textContent = '⏳ Blocking...';

  sendMsg({
    type: 'BLOCK_SITE',
    domain: currentDomain,
    url:    currentUrl,
    tabId:  activeTabId
  }, (res) => {
    if (res && res.success) {
      btn.textContent = '✓ Blocked!';
      // Update bar immediately to show 100%
      setBarResult({ score: 100, action: 'BLOCK', reasons: ['Manually blocked'] });
      setTimeout(() => window.close(), 800);
    } else {
      btn.textContent = '⛔ Block This Site';
      btn.disabled    = false;
    }
  });
}

// ── TRUST ─────────────────────────────────────────────────────────
function onTrust() {
  if (!currentDomain) { alert('No website detected.'); return; }

  const btn = document.getElementById('btnTrust');
  btn.disabled    = true;
  btn.textContent = '⏳ Trusting...';

  // If on blocked.html, get original URL from query params
  let goTo   = null;
  let domain = currentDomain;
  if (currentUrl.includes('blocked.html')) {
    try {
      const p = new URLSearchParams(new URL(currentUrl).search);
      goTo   = p.get('url') || null;
      domain = goTo ? getDomain(goTo) : currentDomain;
    } catch {}
  }

  sendMsg({
    type:  'ALLOW_SITE',
    domain: domain,
    url:    goTo,
    tabId:  goTo ? activeTabId : null
  }, (res) => {
    if (res && res.success) {
      btn.textContent = '✓ Trusted!';
      btn.style.background = 'rgba(0,255,157,.2)';
      // Update bar to show 0% SAFE
      setBarResult({ score: 0, action: 'ALLOW', reasons: [] });
      setTimeout(() => {
        btn.textContent      = '✓ Trust This Site';
        btn.style.background = '';
        btn.disabled         = false;
      }, 2000);
    } else {
      btn.textContent = '✓ Trust This Site';
      btn.disabled    = false;
    }
  });
}

function onDash() {
  chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') });
}

// ── RISK BAR ──────────────────────────────────────────────────────
function setBarScanning() {
  const fill = document.getElementById('riskFill');
  fill.style.transition = 'none';
  fill.style.width      = '6%';
  fill.style.background = '#444';
  document.getElementById('riskPct').textContent  = '...';
  document.getElementById('riskPct').style.color  = '#666';
  document.getElementById('riskTag').textContent  = 'SCANNING';
  document.getElementById('riskTag').className    = 'risk-tag rt-low';
  document.getElementById('reasonsPanel').classList.remove('show');
}

function setBarResult(result) {
  if (!result) return;
  const score = typeof result.score === 'number' ? result.score : 0;

  const fill = document.getElementById('riskFill');
  const pct  = document.getElementById('riskPct');
  const tag  = document.getElementById('riskTag');

  // Smooth animation
  requestAnimationFrame(() => {
    fill.style.transition = 'width 0.8s ease, background 0.5s ease';
    fill.style.width      = (score === 0 ? 2 : Math.max(score, 5)) + '%';
  });

  pct.textContent = score + '%';

  let color, cls, label;
  if      (score === 0)  { color = '#00ff9d'; cls = 'rt-low';      label = 'SAFE ✓'; }
  else if (score < 35)   { color = '#00ff9d'; cls = 'rt-low';      label = 'LOW'; }
  else if (score < 70)   { color = '#ffbe00'; cls = 'rt-med';      label = 'MEDIUM ⚠'; }
  else if (score < 90)   { color = '#ff3860'; cls = 'rt-high';     label = 'HIGH RISK'; }
  else                   { color = '#ff3860'; cls = 'rt-critical'; label = '🚫 DANGEROUS'; }

  fill.style.background = color;
  pct.style.color       = color;
  tag.className         = 'risk-tag ' + cls;
  tag.textContent       = label;

  // Show reasons if risky
  const panel = document.getElementById('reasonsPanel');
  const list  = document.getElementById('reasonsList');
  if (score >= 35 && result.reasons && result.reasons.length) {
    list.innerHTML = result.reasons.map(r =>
      `<div class="reason-item">⚠ ${esc(r)}</div>`
    ).join('');
    panel.classList.add('show');
  } else {
    panel.classList.remove('show');
  }
}

// ── STATS ─────────────────────────────────────────────────────────
function drawStats(s) {
  if (!s) return;
  document.getElementById('stAllowed').textContent = s.allowed || 0;
  document.getElementById('stFlagged').textContent = s.flagged || 0;
  document.getElementById('stBlocked').textContent = s.blocked || 0;
}

// ── LOG ───────────────────────────────────────────────────────────
function drawLog(logs) {
  const box   = document.getElementById('recentLog');
  const last5 = (logs || []).slice(-5).reverse();
  if (!last5.length) return;
  box.innerHTML = last5.map(l => logRow(l.url, l.action)).join('');
}

function addToLog(url, action) {
  const box = document.getElementById('recentLog');
  // Remove "no requests" placeholder
  const empty = box.querySelector('[data-empty]');
  if (empty) empty.remove();
  box.insertAdjacentHTML('afterbegin', logRow(url, action));
  while (box.children.length > 5) box.lastChild.remove();
}

function logRow(url, action) {
  const c = action === 'BLOCK' ? '#ff3860' : action === 'FLAG' ? '#ffbe00' : '#00ff9d';
  const d = getDomain(url) || url.substring(0, 32);
  return `<div class="log-entry">
    <div class="log-dot" style="background:${c}; width:7px; height:7px; border-radius:50%; flex-shrink:0"></div>
    <span class="log-url">${esc(d)}</span>
    <span class="log-act" style="color:${c}; font-weight:700; font-size:10px; font-family:monospace">${action}</span>
  </div>`;
}

// ── HELPERS ───────────────────────────────────────────────────────
function showUrl(url) {
  document.getElementById('siteUrl').textContent = url || '—';
}

function getDomain(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

function esc(s) {
  return String(s)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// Send message to background with one auto-retry
function sendMsg(msg, cb) {
  try {
    chrome.runtime.sendMessage(msg, (res) => {
      if (chrome.runtime.lastError) {
        // Service worker was sleeping — wait and retry
        setTimeout(() => {
          try {
            chrome.runtime.sendMessage(msg, (res2) => {
              if (!chrome.runtime.lastError && cb) cb(res2);
            });
          } catch {}
        }, 300);
        return;
      }
      if (cb) cb(res);
    });
  } catch {}
}

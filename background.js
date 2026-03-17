// ShieldAI WAF — Background v3.2
import { WAFDatabase, WAFModel } from './waf-model.js';

let db              = null;
let model           = null;
let isReady         = false;
let isEnabled       = true;
let manualBlocklist = new Set();
let manualAllowlist = new Set();
let sessionStats    = { total: 0, allowed: 0, flagged: 0, blocked: 0 };

// Store the last known result for each tabId so popup can fetch it instantly
const tabResultCache = new Map(); // tabId -> { url, result }

// ── INIT ──────────────────────────────────────────────────────────
async function init() {
  isReady = false;

  // Clear old DNR rules from previous versions
  try {
    const old = await chrome.declarativeNetRequest.getDynamicRules();
    if (old.length > 0) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: old.map(r => r.id), addRules: []
      });
    }
  } catch {}

  model = new WAFModel();
  db    = new WAFDatabase();
  await db.open();

  const s = await chrome.storage.local.get([
    'isEnabled', 'sessionStats', 'manualBlocklist', 'manualAllowlist'
  ]);

  isEnabled    = s.isEnabled    !== undefined ? s.isEnabled : true;
  sessionStats = s.sessionStats || { total: 0, allowed: 0, flagged: 0, blocked: 0 };
  manualBlocklist = new Set(Array.isArray(s.manualBlocklist) ? s.manualBlocklist : []);
  manualAllowlist = new Set(Array.isArray(s.manualAllowlist) ? s.manualAllowlist : []);
  manualBlocklist.forEach(d => model.badDomains.add(d));
  manualAllowlist.forEach(d => model.safeDomains.add(d));

  isReady = true;
  updateBadge();
  console.log('[ShieldAI] v3.2 ready | enabled:', isEnabled);
}

// ── BADGE ─────────────────────────────────────────────────────────
function updateBadge() {
  chrome.action.setBadgeText({ text: isEnabled ? 'ON' : 'OFF' });
  chrome.action.setBadgeBackgroundColor({ color: isEnabled ? '#00ff9d' : '#ff3860' });
}

// ── SAVE ──────────────────────────────────────────────────────────
function saveLists() {
  chrome.storage.local.set({
    manualBlocklist: [...manualBlocklist],
    manualAllowlist: [...manualAllowlist]
  });
}
function saveStats() {
  chrome.storage.local.set({ sessionStats });
}

// ── CLASSIFY (safe wrapper) ────────────────────────────────────────
function classify(url) {
  if (!isReady || !model) return null;
  try { return model.classify(url); } catch { return null; }
}

// ── webRequest — main_frame ONLY ──────────────────────────────────
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    // ONLY main_frame = actual page navigations
    if (details.type !== 'main_frame') return;
    if (!details.url.startsWith('http')) return;
    if (details.url.includes('chrome-extension://')) return;
    if (!isEnabled || !isReady) return;

    const result = classify(details.url);
    if (!result) return;

    sessionStats.total++;

    if (result.action === 'BLOCK' && details.tabId > 0) {
      sessionStats.blocked++;
      saveStats();

      // Cache result
      tabResultCache.set(details.tabId, { url: details.url, result });

      const blockPage =
        chrome.runtime.getURL('blocked.html') +
        '?url='    + encodeURIComponent(details.url) +
        '&score='  + result.score +
        '&reason=' + encodeURIComponent(result.reasons[0] || 'Threat detected');

      chrome.tabs.update(details.tabId, { url: blockPage }).catch(() => {});

    } else if (result.action === 'FLAG') {
      sessionStats.flagged++;
      saveStats();
      tabResultCache.set(details.tabId, { url: details.url, result });
    } else {
      sessionStats.allowed++;
      saveStats();
      tabResultCache.set(details.tabId, { url: details.url, result });
    }

    // Log to DB
    db.logRequest({
      url: details.url, method: details.method || 'GET',
      type: details.type, tabId: details.tabId,
      riskScore: result.score, action: result.action, reasons: result.reasons
    }).catch(() => {});

    try {
      const domain = new URL(details.url).hostname;
      db.updateSiteRecord(domain, {
        risk: result.score, status: result.action, lastSeen: Date.now()
      }).catch(() => {});
    } catch {}

    // Notify popup
    chrome.runtime.sendMessage({
      type: 'REQUEST_ANALYZED',
      url: details.url, result, stats: sessionStats
    }).catch(() => {});
  },
  { urls: ['<all_urls>'] }
);

// ── TAB ACTIVATED / UPDATED ───────────────────────────────────────
// When user switches tabs or a page finishes loading → update popup
function notifyTabChange(tabId, url) {
  if (!url || !url.startsWith('http')) return;
  const result = classify(url) || { score: 0, action: 'ALLOW', reasons: ['Safe'] };
  tabResultCache.set(tabId, { url, result });
  chrome.runtime.sendMessage({
    type: 'ACTIVE_TAB', url, result, stats: sessionStats
  }).catch(() => {});
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    notifyTabChange(tabId, tab.url);
  } catch {}
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete') {
    notifyTabChange(tabId, tab.url);
  }
});

// ── MESSAGE HANDLER ───────────────────────────────────────────────
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {

  // GET_STATUS — called by popup on open
  if (msg.type === 'GET_STATUS') {
    sendResponse({ isEnabled, sessionStats, isReady });
    return false;
  }

  // GET_TAB_RESULT — popup asks for the cached result of a specific tab
  if (msg.type === 'GET_TAB_RESULT') {
    const tabId = msg.tabId;
    if (!isReady || !model) {
      sendResponse({ ready: false });
      return false;
    }
    // Use cached result if available, else classify now
    if (tabResultCache.has(tabId)) {
      const cached = tabResultCache.get(tabId);
      sendResponse({ ready: true, url: cached.url, result: cached.result, stats: sessionStats });
    } else if (msg.url && msg.url.startsWith('http')) {
      const result = classify(msg.url);
      if (result) {
        tabResultCache.set(tabId, { url: msg.url, result });
        sendResponse({ ready: true, url: msg.url, result, stats: sessionStats });
      } else {
        sendResponse({ ready: false });
      }
    } else {
      sendResponse({ ready: false });
    }
    return false;
  }

  // TOGGLE
  if (msg.type === 'TOGGLE') {
    isEnabled = !!msg.value;
    chrome.storage.local.set({ isEnabled });
    updateBadge();
    sendResponse({ isEnabled });
    return false;
  }

  // BLOCK_SITE
  if (msg.type === 'BLOCK_SITE') {
    const domain = (msg.domain || '').toLowerCase().trim();
    const tabId  = msg.tabId || null;
    const url    = msg.url   || ('https://' + domain + '/');
    if (!domain) { sendResponse({ success: false }); return false; }

    manualAllowlist.delete(domain);
    if (model) model.safeDomains.delete(domain);
    manualBlocklist.add(domain);
    if (model) model.badDomains.add(domain);
    saveLists();
    db && db.addToBlocklist(domain, 'Manually blocked').catch(() => {});

    if (tabId && tabId > 0) {
      const blockPage =
        chrome.runtime.getURL('blocked.html') +
        '?url='    + encodeURIComponent(url) +
        '&score='  + 100 +
        '&reason=' + encodeURIComponent('Manually blocked by user');
      chrome.tabs.update(tabId, { url: blockPage }).catch(() => {});
    }

    sessionStats.blocked++;
    saveStats();
    sendResponse({ success: true });
    return false;
  }

  // ALLOW_SITE
  if (msg.type === 'ALLOW_SITE') {
    const domain = (msg.domain || '').toLowerCase().trim();
    const tabId  = msg.tabId || null;
    const url    = msg.url   || null;
    if (!domain) { sendResponse({ success: false }); return false; }

    manualBlocklist.delete(domain);
    if (model) model.badDomains.delete(domain);
    manualAllowlist.add(domain);
    if (model) model.safeDomains.add(domain);
    saveLists();
    db && db.removeFromBlocklist(domain).catch(() => {});

    if (tabId && tabId > 0 && url) {
      chrome.tabs.update(tabId, { url }).catch(() => {});
    }

    sendResponse({ success: true });
    return false;
  }

  // GET_STATS
  if (msg.type === 'GET_STATS') {
    if (!db) { sendResponse({ total: 0, allowed: 0, flagged: 0, blocked: 0, logs: [] }); return false; }
    db.getStats().then(s => sendResponse(s));
    return true;
  }

  // GET_BLOCKLIST
  if (msg.type === 'GET_BLOCKLIST') {
    if (!db) { sendResponse([]); return false; }
    db.getBlocklist().then(l => sendResponse(l));
    return true;
  }

  // REMOVE_FROM_BLOCKLIST
  if (msg.type === 'REMOVE_FROM_BLOCKLIST') {
    const domain = (msg.domain || '').toLowerCase().trim();
    manualBlocklist.delete(domain);
    if (model) model.badDomains.delete(domain);
    saveLists();
    if (db) db.removeFromBlocklist(domain).then(() => sendResponse({ success: true }));
    else sendResponse({ success: true });
    return true;
  }

  return false;
});

init();

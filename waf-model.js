// ============================================================
// ShieldAI — AI Model + IndexedDB Module  v2.5.0
// ============================================================

// ---- DATABASE ----
const DB_NAME    = 'ShieldAI_WAF';
const DB_VERSION = 1;

class WAFDatabase {
  constructor() { this.db = null; }

  async open() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);

      req.onupgradeneeded = (e) => {
        const db = e.target.result;

        if (!db.objectStoreNames.contains('site_records')) {
          const s = db.createObjectStore('site_records', { keyPath: 'domain' });
          s.createIndex('risk',      'risk',      { unique: false });
          s.createIndex('status',    'status',    { unique: false });
          s.createIndex('timestamp', 'timestamp', { unique: false });
        }

        if (!db.objectStoreNames.contains('request_log')) {
          const s = db.createObjectStore('request_log', { keyPath: 'id', autoIncrement: true });
          s.createIndex('timestamp', 'timestamp', { unique: false });
          s.createIndex('action',    'action',    { unique: false });
        }

        if (!db.objectStoreNames.contains('blocklist')) {
          db.createObjectStore('blocklist', { keyPath: 'domain' });
        }

        if (!db.objectStoreNames.contains('stats')) {
          db.createObjectStore('stats', { keyPath: 'key' });
        }
      };

      req.onsuccess = (e) => {
        this.db = e.target.result;
        this._seedBlocklist();
        resolve(this);
      };

      req.onerror = () => reject(req.error);
    });
  }

  async _seedBlocklist() {
    const knownBad = [
      'malware-host.ru', 'phishing-bank.tk', 'cryptominer.biz',
      'xss-test.com',    'suspicious-cdn.net', 'adware-popup.com',
      'phish-bank.ru',   'tracking-pixel.io',  'exploit-kit.xyz',
      'ransomware-drop.com', 'fake-update.net', 'drive-by.cc'
    ];
    try {
      const tx    = this.db.transaction('blocklist', 'readwrite');
      const store = tx.objectStore('blocklist');
      knownBad.forEach(domain => {
        store.put({ domain, reason: 'Known malicious domain (seed)', addedAt: Date.now() });
      });
    } catch {}
  }

  async isBlocked(domain) {
    return new Promise((resolve) => {
      try {
        const tx  = this.db.transaction('blocklist', 'readonly');
        const req = tx.objectStore('blocklist').get(domain);
        req.onsuccess = () => resolve(!!req.result);
        req.onerror   = () => resolve(false);
      } catch { resolve(false); }
    });
  }

  async addToBlocklist(domain, reason) {
    return new Promise((resolve) => {
      try {
        const tx = this.db.transaction('blocklist', 'readwrite');
        tx.objectStore('blocklist').put({ domain, reason, addedAt: Date.now() });
        tx.oncomplete = resolve;
      } catch { resolve(); }
    });
  }

  async logRequest(data) {
    return new Promise((resolve) => {
      try {
        const tx = this.db.transaction('request_log', 'readwrite');
        tx.objectStore('request_log').add({ ...data, timestamp: Date.now() });
        tx.oncomplete = resolve;
      } catch { resolve(); }
    });
  }

  async updateSiteRecord(domain, data) {
    return new Promise((resolve) => {
      try {
        const tx    = this.db.transaction('site_records', 'readwrite');
        const store = tx.objectStore('site_records');
        const get   = store.get(domain);
        get.onsuccess = () => {
          const existing = get.result || { domain, visits: 0, blocked: 0 };
          store.put({ ...existing, ...data, timestamp: Date.now() });
        };
        tx.oncomplete = resolve;
      } catch { resolve(); }
    });
  }

  async getStats() {
    return new Promise((resolve) => {
      try {
        const tx  = this.db.transaction('request_log', 'readonly');
        const req = tx.objectStore('request_log').getAll();
        req.onsuccess = () => {
          const logs    = req.result || [];
          const blocked = logs.filter(l => l.action === 'BLOCK').length;
          const flagged = logs.filter(l => l.action === 'FLAG').length;
          const allowed = logs.filter(l => l.action === 'ALLOW').length;
          resolve({ total: logs.length, blocked, flagged, allowed, logs: logs.slice(-50) });
        };
        req.onerror = () => resolve({ total: 0, blocked: 0, flagged: 0, allowed: 0, logs: [] });
      } catch { resolve({ total: 0, blocked: 0, flagged: 0, allowed: 0, logs: [] }); }
    });
  }

  async getBlocklist() {
    return new Promise((resolve) => {
      try {
        const tx  = this.db.transaction('blocklist', 'readonly');
        const req = tx.objectStore('blocklist').getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror   = () => resolve([]);
      } catch { resolve([]); }
    });
  }

  async removeFromBlocklist(domain) {
    return new Promise((resolve) => {
      try {
        const tx = this.db.transaction('blocklist', 'readwrite');
        tx.objectStore('blocklist').delete(domain);
        tx.oncomplete = resolve;
      } catch { resolve(); }
    });
  }

  async getSiteRecord(domain) {
    return new Promise((resolve) => {
      try {
        const tx  = this.db.transaction('site_records', 'readonly');
        const req = tx.objectStore('site_records').get(domain);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror   = () => resolve(null);
      } catch { resolve(null); }
    });
  }
}

// ---- AI MODEL ----
class WAFModel {
  constructor() {

    // Attack patterns — XSS, SQLi, malware extensions, obfuscation
    this.maliciousPatterns = [
      /(<script|javascript:|onerror\s*=|onload\s*=|eval\s*\(|document\.cookie)/i,
      /(union[\s+%20]+select|drop[\s+%20]+table|insert[\s+%20]+into|exec\s*\(|xp_cmdshell)/i,
      /(\.exe|\.dll|\.bat|\.cmd|\.scr|\.vbs|\.ps1)(\?|#|$)/i,
      /(base64_decode|eval\(base64|String\.fromCharCode)/i,
      /(\/shell\.php|\/c99\.php|\/r57\.php|\/webshell|\/backdoor|\/exploit)/i,
    ];

    // High-risk TLDs — commonly abused for free malicious domains
    this.riskyTLDs = ['.tk', '.ml', '.cf', '.ga', '.gq', '.pw', '.click'];

    // ----------------------------------------------------------------
    // SAFE DOMAINS — any subdomain of these gets score 0, action ALLOW
    // Add your own trusted domains here freely
    // ----------------------------------------------------------------
    this.safeDomains = new Set([
      // Google ecosystem
      'google.com', 'gmail.com', 'googleusercontent.com', 'googleapis.com',
      'gstatic.com', 'google.co.in', 'google.co.uk', 'google.com.au',
      'youtube.com', 'ytimg.com', 'googlevideo.com',
      'bing.com', 'yahoo.com', 'duckduckgo.com',

      // Developer tools
      'github.com', 'githubusercontent.com', 'githubassets.com',
      'stackoverflow.com', 'stackexchange.com', 'stackovercoder.com',
      'mozilla.org', 'mdn.io',
      'npmjs.com', 'pypi.org', 'python.org', 'nodejs.org',
      'rust-lang.org', 'golang.org', 'php.net', 'ruby-lang.org',

      // CDN & fonts (very commonly loaded by normal pages)
      'cloudflare.com', 'cdnjs.cloudflare.com', 'cloudflareinsights.com',
      'fastly.com', 'fastly.net', 'akamai.com', 'akamaized.net',
      'unpkg.com', 'jsdelivr.net', 'skypack.dev', 'esm.sh',
      'fonts.googleapis.com', 'fonts.gstatic.com',
      'bootstrapcdn.com', 'maxcdn.com', 'fontawesome.com',

      // Microsoft / Apple / Amazon
      'microsoft.com', 'azure.com', 'live.com', 'office.com',
      'windows.com', 'microsoftonline.com',
      'apple.com', 'icloud.com',
      'amazon.com', 'amazonaws.com', 'awsstatic.com', 'cloudfront.net',

      // Hosting & deployment
      'vercel.app', 'vercel.com', 'netlify.app', 'netlify.com',
      'heroku.com', 'render.com', 'railway.app', 'fly.io',
      'pages.dev', 'workers.dev', 'github.io', 'gitlab.io',
      'surge.sh', 'glitch.me', 'replit.com', 'codepen.io',

      // Social
      'twitter.com', 'x.com', 'twimg.com', 't.co',
      'linkedin.com', 'licdn.com',
      'reddit.com', 'redd.it', 'redditmedia.com',
      'facebook.com', 'fbcdn.net', 'instagram.com', 'cdninstagram.com',
      'discord.com', 'discordapp.com', 'discordcdn.com',

      // Knowledge / News
      'wikipedia.org', 'wikimedia.org',
      'medium.com', 'substack.com', 'hashnode.com', 'dev.to',
      'news.ycombinator.com', 'lobste.rs',

      // AI & tech
      'anthropic.com', 'openai.com', 'huggingface.co', 'replicate.com',

      // Finance / payments
      'stripe.com', 'paypal.com',

      // Productivity / tools
      'notion.so', 'figma.com', 'canva.com', 'slack.com',
      'zoom.us', 'loom.com', 'dropbox.com', 'box.com',

      // Common Indian sites (since user is in Bengaluru)
      'flipkart.com', 'myntra.com', 'meesho.com', 'nykaa.com',
      'zomato.com', 'swiggy.com', 'ola.com', 'rapido.bike',
      'paytm.com', 'phonepe.com', 'razorpay.com', 'gpay.app',
      'irctc.co.in', 'indianrailways.gov.in', 'uidai.gov.in',
      'infosys.com', 'tcs.com', 'wipro.com', 'hcltech.com',
      'timesofindia.com', 'ndtv.com', 'thehindu.com', 'hindustantimes.com',
    ]);

    // ----------------------------------------------------------------
    // KNOWN BAD DOMAINS — instant BLOCK regardless of score
    // ----------------------------------------------------------------
    this.badDomains = new Set([
      'malware-host.ru', 'phishing-bank.tk', 'cryptominer.biz',
      'xss-test.com',    'suspicious-cdn.net', 'adware-popup.com',
      'phish-bank.ru',   'tracking-pixel.io',  'exploit-kit.xyz',
      'ransomware-drop.com', 'fake-update.net', 'drive-by.cc',
    ]);
  }

  // ---- helpers ----

  // Get the registrable domain (last 2 parts: "sub.example.com" → "example.com")
  _registrableDomain(hostname) {
    const parts = hostname.split('.');
    if (parts.length <= 2) return hostname;
    return parts.slice(-2).join('.');
  }

  // Check if hostname or any parent matches a Set of domains
  _matchesSet(hostname, domainSet) {
    if (domainSet.has(hostname)) return true;
    // Walk up: "a.b.c.com" → "b.c.com" → "c.com"
    const parts = hostname.split('.');
    for (let i = 1; i < parts.length - 1; i++) {
      if (domainSet.has(parts.slice(i).join('.'))) return true;
    }
    return false;
  }

  // ---- classify ----
  classify(url) {
    // Skip extension-internal pages immediately
    if (url.startsWith('chrome-extension://') ||
        url.startsWith('chrome://')           ||
        url.startsWith('about:')              ||
        url.startsWith('moz-extension://')) {
      return { score: 0, action: 'ALLOW', reasons: ['Extension internal page'] };
    }

    let parsed;
    try { parsed = new URL(url); }
    catch { return { score: 50, action: 'FLAG', reasons: ['Malformed URL'] }; }

    const hostname = parsed.hostname.toLowerCase();
    const fullUrl  = url.toLowerCase();
    const query    = parsed.search;

    // ---- HARD ALLOW: known safe domain ----
    if (this._matchesSet(hostname, this.safeDomains)) {
      // Even safe domains get blocked if they carry an XSS/SQLi payload
      const decoded = this._decode(fullUrl);
      const hits    = this.maliciousPatterns.filter(p => p.test(fullUrl) || p.test(decoded)).length;
      if (hits === 0) {
        return { score: 0, action: 'ALLOW', reasons: ['Trusted domain'] };
      }
      // Safe domain but with attack payload in URL — flag only, don't block the domain
      return {
        score: 40,
        action: 'FLAG',
        reasons: [`Trusted domain but URL contains suspicious pattern (${hits} hit${hits > 1 ? 's' : ''})`]
      };
    }

    // ---- HARD BLOCK: known bad domain ----
    if (this._matchesSet(hostname, this.badDomains)) {
      return { score: 100, action: 'BLOCK', reasons: ['Known malicious domain'] };
    }

    // ---- SCORE unknown domains ----
    let score   = 0;
    const why   = [];

    // Decode URL properly (handles both %xx and + encoding)
    const decoded = this._decode(fullUrl);

    // Attack patterns in URL — strongest signal
    // A SINGLE confirmed attack pattern is enough to block
    const patternHits = this.maliciousPatterns.filter(p => p.test(fullUrl) || p.test(decoded)).length;
    if (patternHits > 0) {
      score += patternHits * 70;   // 1 hit → 70 (BLOCK immediately)
      why.push(`Attack pattern in URL (${patternHits} match${patternHits > 1 ? 'es' : ''})`);
    }

    // 2. Phishing @ in authority — e.g. https://paypal.com@evil.com/
    //    Use URL.username — NOT url.includes('@') which fires on CSS font weights like wght@400
    if (parsed.username && parsed.username.length > 0) {
      score += 80;
      why.push('Authority spoofing via @ (classic phishing technique)');
    }

    // 3. Raw IP address as host — very unusual for legitimate web traffic
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
      score += 30;
      why.push('IP address used instead of domain name');
    }

    // 4. High-risk free TLD — on its own these get flagged; combined = block
    if (this.riskyTLDs.some(tld => hostname.endsWith(tld))) {
      score += 40;   // Alone = FLAG (40); combined with anything else = BLOCK
      why.push('High-risk free TLD');
    }

    // 5. Obfuscation: long runs of the same character (aaaaaaa)
    if (/(.)\1{5,}/.test(url)) {
      score += 20;
      why.push('Character repetition (obfuscation)');
    }

    // 6. Only add minor signals when there are already other red flags
    if (score > 0) {
      // HTTP with no HTTPS on a domain that triggered other signals
      if (parsed.protocol === 'http:') {
        score += 5;
        why.push('Unencrypted HTTP');
      }
      // Very long query string (possible data-exfil or exploit)
      if (query.length > 300) {
        score += 5;
        why.push('Unusually long query string');
      }
    }

    // Clamp
    score = Math.min(100, Math.max(0, Math.round(score)));

    let action;
    if      (score >= 70) action = 'BLOCK';
    else if (score >= 35) action = 'FLAG';
    else                  action = 'ALLOW';

    if (why.length === 0) why.push('No threats detected');

    return { score, action, reasons: why };
  }

  // Decode URL safely (handles %xx and + encoding)
  _decode(urlStr) {
    try { return decodeURIComponent(urlStr.replace(/\+/g, ' ')); }
    catch { return urlStr; }
  }
}

// ES Module export
export { WAFDatabase, WAFModel };

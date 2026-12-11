/* JDLThreatIntel v4 — core utilities, API access, IOC parsing, case store */
'use strict';

const WORKER = 'https://soc-backend.johndominicklimpag.workers.dev';
const OTX = 'https://otx.alienvault.com/api/v1/indicators';

/* ── DOM / format helpers ─────────────────────────────────────────── */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const uniq = a => [...new Set(a.filter(x => x != null && x !== ''))];
const fmtN = n => (n == null || isNaN(n)) ? '—' : Number(n).toLocaleString(I18N.locale());
function fmtSize(b) {
  if (b == null || isNaN(b)) return '—';
  b = +b; const u = ['B', 'KB', 'MB', 'GB']; let i = 0, x = b;
  while (x >= 1024 && i < 3) { x /= 1024; i++; }
  return (i ? x.toFixed(1) : x) + ' ' + u[i];
}
const fromUnix = s => s ? new Date(s * 1000) : null;
function fmtDate(d) {
  if (!d) return '—';
  d = d instanceof Date ? d : new Date(d);
  if (isNaN(d)) return '—';
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
function ago(d) {
  if (!d) return '—';
  d = d instanceof Date ? d : new Date(d);
  if (isNaN(d)) return '—';
  const s = (Date.now() - d) / 1000;
  try {
    const rtf = new Intl.RelativeTimeFormat(I18N.locale(), { numeric: 'auto' });
    const steps = [[60, 'second'], [3600, 'minute', 60], [86400, 'hour', 3600], [2592000, 'day', 86400], [31536000, 'month', 2592000], [Infinity, 'year', 31536000]];
    for (const [lim, unit, div] of steps) if (Math.abs(s) < lim) return rtf.format(-Math.round(s / (div || 1)), unit);
  } catch (e) { /* fall through */ }
  return fmtDate(d);
}
const daysSince = d => d ? Math.floor((Date.now() - new Date(d)) / 864e5) : null;
const flag = cc => (cc && /^[A-Za-z]{2}$/.test(cc)) ? cc.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0))) : '';

function toast(msg, ms = 2600) {
  const w = $('#toasts'); if (!w) return;
  const el = document.createElement('div'); el.className = 'toast'; el.textContent = msg;
  w.appendChild(el);
  setTimeout(() => { el.style.transition = 'opacity .3s'; el.style.opacity = '0'; setTimeout(() => el.remove(), 300); }, ms);
}
async function copyText(text, label) {
  try { await navigator.clipboard.writeText(text); toast(label || t('Copied to clipboard')); }
  catch (e) { toast(t('Copy failed — your browser blocked clipboard access')); }
}
function download(name, text, mime = 'text/plain') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: mime }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ── Network ──────────────────────────────────────────────────────── */
class HttpErr extends Error { constructor(status, msg) { super(msg); this.status = status; } }
async function getJSON(url, opt = {}, retry = true) {
  let r;
  try { r = await fetch(url, opt); }
  catch (e) { throw new HttpErr(0, t('Network error — the service could not be reached')); }
  if (r.status === 429 && retry) { await sleep(12000); return getJSON(url, opt, false); }
  if (!r.ok) {
    const m = r.status === 404 ? t('Not found') : r.status === 401 || r.status === 403 ? t('Not authorised — check the API key on the backend') : r.status === 429 ? t('Rate limit reached — try again in a minute') : 'HTTP ' + r.status;
    throw new HttpErr(r.status, m);
  }
  return r.json();
}
const api = (path, opt) => getJSON(WORKER + path, opt);
const settled = p => p.status === 'fulfilled' ? p.value : null;
const failed = p => p.status === 'rejected' ? p.reason : null;

/* ── Indicator detection & extraction ─────────────────────────────── */
function refang(s) {
  return String(s).replace(/hxxp/gi, 'http').replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.').replace(/\[:\]/g, ':').replace(/\[@\]|\[at\]|\(at\)/gi, '@').replace(/\[\/\]/g, '/');
}
function defang(v, kind) {
  if (kind === 'url') return v.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  if (kind === 'ip' || kind === 'domain' || kind === 'email') return v.replace(/\./g, '[.]').replace('@', '[@]');
  return v;
}
const RE_IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const RE_DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$/i;
function isIPv6(s) { return s.includes(':') && /^[0-9a-f:.]+$/i.test(s) && (s.match(/:/g) || []).length >= 2 && !/:::/.test(s); }
function isPrivateIP(ip) {
  if (ip.includes(':')) return /^(::1|fe80:|fc|fd|::$)/i.test(ip);
  const p = ip.split('.').map(Number);
  return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] >= 224;
}
function hashType(h) { return h.length === 32 ? 'MD5' : h.length === 40 ? 'SHA-1' : h.length === 64 ? 'SHA-256' : 'Hash'; }

/** Classify a single search query. Returns {kind, value} or null. */
function detect(q) {
  q = refang(String(q || '').trim()).replace(/^["'<\s]+|["'>\s]+$/g, '');
  if (!q) return null;
  if (/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(q)) return { kind: 'file', value: q.toLowerCase() };
  if (RE_IPV4.test(q)) return { kind: 'ip', value: q };
  if (isIPv6(q)) return { kind: 'ip', value: q.toLowerCase() };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(q)) return { kind: 'url', value: q };
  const host = q.split(/[/?#]/)[0].replace(/\.$/, '').toLowerCase();
  if (RE_DOMAIN.test(host)) {
    if (q.length > host.length + 1) return { kind: 'url', value: 'http://' + q };
    return { kind: 'domain', value: host.replace(/^www\.(?=.+\..+)/, m => m) };
  }
  return null;
}

const BADEXT = /\.(exe|dll|sys|txt|png|jpe?g|gif|svg|ico|js|css|php|html?|aspx?|jsp|zip|rar|7z|gz|pdf|docx?|xlsx?|pptx?|ps1|bat|cmd|log|json|xml|ya?ml|py|sh|bin|tmp|dat|lnk|vbs|msi|iso|img|cab|conf|ini|cfg|bak|old|tar|mp[34]|wav|avi)$/i;
/** Extract all indicators from free text (refangs first). */
function extractIOCs(raw, opts = {}) {
  let tx = refang(raw); const out = new Map(); let m, re;
  const add = (type, value, kind) => { const k = type + '|' + value; if (!out.has(k)) out.set(k, { type, value, kind }); };
  re = /\bhttps?:\/\/[^\s"'<>)\]}]+/gi; while ((m = re.exec(tx))) add('URL', m[0].replace(/[.,;:!?]+$/, ''), 'url'); tx = tx.replace(re, ' ');
  re = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b/g; while ((m = re.exec(tx))) add('Email', m[0].toLowerCase(), 'email'); tx = tx.replace(re, ' ');
  re = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g; while ((m = re.exec(tx))) add('IPv4', m[0], 'ip'); tx = tx.replace(re, ' ');
  [['SHA256', 64], ['SHA1', 40], ['MD5', 32]].forEach(([n, l]) => { re = new RegExp('\\b[a-fA-F0-9]{' + l + '}\\b', 'g'); while ((m = re.exec(tx))) add(n, m[0].toLowerCase(), 'file'); tx = tx.replace(re, ' '); });
  re = /\bCVE-\d{4}-\d{4,7}\b/gi; while ((m = re.exec(tx))) add('CVE', m[0].toUpperCase(), 'cve'); tx = tx.replace(re, ' ');
  if (!opts.noDomains) {
    re = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;
    while ((m = re.exec(tx))) {
      const d = m[0].toLowerCase();
      if (BADEXT.test(d) || /^\d+(\.\d+)+$/.test(d) || /^(smtp|header|policy|spf|dkim|dmarc|arc)\.[a-z]+$/.test(d)) continue;
      if (opts.strictTLD && !STRICT_TLD.test(d)) continue;
      add('Domain', d, 'domain');
    }
  }
  [...out.values()].forEach(x => {
    try {
      if (x.type === 'URL') add('Domain', new URL(x.value).hostname.toLowerCase(), 'domain');
      if (x.type === 'Email') add('Domain', x.value.split('@')[1], 'domain');
    } catch (e) { /* ignore */ }
  });
  return [...out.values()].filter(x => !(x.type === 'IPv4' && opts.hidePrivate && isPrivateIP(x.value)) && !(x.type === 'Domain' && RE_IPV4.test(x.value)));
}
const STRICT_TLD = /\.(com|net|org|info|biz|io|co|me|ru|su|cn|top|xyz|online|site|club|shop|live|icu|tk|ml|ga|cf|gq|pw|cc|ws|in|de|uk|fr|br|ir|kp|ua|onion|app|dev|cloud|link|click|work|today|store|tech|space|website|fun|vip|pro|mobi|asia|eu|us|ph)$/i;

/* ── Verdicts ─────────────────────────────────────────────────────── */
const VERDICT = {
  mal: { label: 'Malicious', rank: 3 },
  sus: { label: 'Suspicious', rank: 2 },
  cln: { label: 'Clean', rank: 1 },
  unk: { label: 'Unknown', rank: 0 },
};
const vLabel = v => t(VERDICT[v]?.label || 'Unknown');
const vPill = v => `<span class="pill ${v || 'unk'}">${esc(vLabel(v))}</span>`;
const KIND_LABEL = { file: 'File', ip: 'IP address', domain: 'Domain', url: 'URL', email: 'Email', cve: 'CVE' };
const kLabel = k => t(KIND_LABEL[k] || k);
const routeFor = (kind, value, tab) => '#/' + kind + '/' + encodeURIComponent(value) + (tab ? '/' + tab : '');

/* ── Persistent stores ────────────────────────────────────────────── */
const store = {
  get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* quota / private mode */ } },
};

const Recent = {
  KEY: 'jdl_recent_v4',
  list() { return store.get(this.KEY, []); },
  add(kind, value, verdict) {
    const l = this.list().filter(x => !(x.kind === kind && x.value === value));
    l.unshift({ kind, value, verdict, ts: Date.now() });
    store.set(this.KEY, l.slice(0, 10));
  },
  clear() { store.set(this.KEY, []); },
};

const Case = {
  KEY: 'jdl_case_v4',
  d: null,
  blank() { return { id: null, created: null, items: [], mitre: [], sandbox: [], log: [], analyst: store.get('jdl_analyst', {}) || {} }; },
  load() {
    const d = store.get(this.KEY, null);
    this.d = Object.assign(this.blank(), d || {});
    ['items', 'mitre', 'sandbox', 'log'].forEach(k => { if (!Array.isArray(this.d[k])) this.d[k] = []; });
    return this;
  },
  ensureId() {
    if (!this.d.id) {
      const n = new Date();
      this.d.id = 'CASE-' + n.toISOString().slice(0, 10).replace(/-/g, '') + '-' + Math.random().toString(36).slice(2, 6).toUpperCase();
      this.d.created = n.toISOString();
    }
  },
  save() { store.set(this.KEY, this.d); if (window.App) App.updateBadge(); },
  find(kind, value) { return this.d.items.find(x => x.kind === kind && x.value === value); },
  upsert(it) {
    this.ensureId();
    const ex = this.find(it.kind, it.value);
    if (ex) {
      // never downgrade a verdict from a richer source with a weaker one
      const keep = ex.verdict && it.verdict === 'unk' && ex.verdict !== 'unk';
      Object.assign(ex, it, { notes: ex.notes || it.notes || '', added: ex.added, verdict: keep ? ex.verdict : it.verdict, signal: keep ? ex.signal : it.signal });
    } else {
      this.d.items.unshift(Object.assign({ notes: '', added: Date.now() }, it));
    }
    this.save();
  },
  remove(i) { const x = this.d.items.splice(i, 1)[0]; if (x) this.log('removed ' + x.kind + ' ' + x.value); this.save(); },
  addMitre(list) { this.d.mitre = uniq([...this.d.mitre, ...list.map(String)]); this.save(); },
  log(m) { this.d.log.push(new Date().toISOString().slice(0, 19) + 'Z  ' + m); if (this.d.log.length > 400) this.d.log.shift(); this.save(); },
  clear() { const a = this.d.analyst; this.d = this.blank(); this.d.analyst = a; this.save(); },
  worst() { return this.d.items.reduce((w, x) => (VERDICT[x.verdict]?.rank || 0) > (VERDICT[w]?.rank || 0) ? x.verdict : w, 'unk'); },
  counts() { const c = { mal: 0, sus: 0, cln: 0, unk: 0 }; this.d.items.forEach(x => c[x.verdict || 'unk']++); return c; },
}.load();

/* ── External pivots ──────────────────────────────────────────────── */
function pivots(kind, v) {
  const e = encodeURIComponent(v);
  if (kind === 'ip') return [['VirusTotal', 'https://www.virustotal.com/gui/ip-address/' + v], ['AbuseIPDB', 'https://www.abuseipdb.com/check/' + v], ['GreyNoise', 'https://viz.greynoise.io/ip/' + v], ['Shodan', 'https://www.shodan.io/host/' + v], ['Censys', 'https://search.censys.io/hosts/' + v], ['AlienVault OTX', 'https://otx.alienvault.com/indicator/ip/' + v], ['IPinfo', 'https://ipinfo.io/' + v]];
  if (kind === 'domain') return [['VirusTotal', 'https://www.virustotal.com/gui/domain/' + v], ['urlscan.io', 'https://urlscan.io/search/#domain%3A' + e], ['crt.sh', 'https://crt.sh/?q=' + e], ['AlienVault OTX', 'https://otx.alienvault.com/indicator/domain/' + v], ['SecurityTrails', 'https://securitytrails.com/domain/' + v + '/dns'], ['WHOIS', 'https://who.is/whois/' + v]];
  if (kind === 'url') return [['VirusTotal', 'https://www.virustotal.com/gui/search/' + e], ['urlscan.io', 'https://urlscan.io/search/#' + encodeURIComponent('page.url:"' + v + '"')], ['URLhaus', 'https://urlhaus.abuse.ch/browse.php?search=' + e], ['Google Safe Browsing', 'https://transparencyreport.google.com/safe-browsing/search?url=' + e]];
  if (kind === 'file') return [['VirusTotal', 'https://www.virustotal.com/gui/file/' + v], ['MalwareBazaar', 'https://bazaar.abuse.ch/browse.php?search=' + (v.length === 64 ? 'sha256%3A' : v.length === 40 ? 'sha1%3A' : 'md5%3A') + v], ['Hybrid Analysis', 'https://www.hybrid-analysis.com/search?query=' + v], ['Triage', 'https://tria.ge/s?q=' + v], ['AlienVault OTX', 'https://otx.alienvault.com/indicator/file/' + v], ['ANY.RUN', 'https://app.any.run/submissions/#filehash:' + v]];
  if (kind === 'cve') return [['NVD', 'https://nvd.nist.gov/vuln/detail/' + v], ['CISA KEV', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + v]];
  return [];
}

/* ── Detection rule generator ─────────────────────────────────────── */
function detectionRules({ ips = [], domains = [], hashes = [], urls = [] }) {
  const q = a => a.map(x => '"' + x.replace(/"/g, '\\"') + '"').join(', ');
  const y = (a, p) => a.map(x => p + "- '" + x.replace(/'/g, "''") + "'").join('\n');
  const B = [];
  if (ips.length) {
    B.push({ t: 'Sigma — network connection to known-bad IPs', c: 'title: Connection to known-bad IP addresses\nid: ' + uuid() + '\nstatus: experimental\nlogsource:\n  category: network_connection\ndetection:\n  selection:\n    DestinationIp:\n' + y(ips, '      ') + '\n  condition: selection\nlevel: high' });
    B.push({ t: 'Splunk SPL', c: 'index=* (dest_ip IN (' + q(ips) + ') OR src_ip IN (' + q(ips) + '))\n| stats count min(_time) as first_seen max(_time) as last_seen by src_ip, dest_ip, dest_port' });
    B.push({ t: 'Microsoft Defender / Sentinel (KQL)', c: 'DeviceNetworkEvents\n| where RemoteIP in (' + q(ips) + ')\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl' });
    B.push({ t: 'Elastic (KQL)', c: 'destination.ip : (' + ips.map(x => '"' + x + '"').join(' or ') + ')' });
  }
  if (domains.length) {
    B.push({ t: 'Sigma — DNS query to known-bad domains', c: 'title: DNS query to known-bad domains\nid: ' + uuid() + '\nstatus: experimental\nlogsource:\n  category: dns_query\ndetection:\n  selection:\n    QueryName|endswith:\n' + y(domains, '      ') + '\n  condition: selection\nlevel: high' });
    B.push({ t: 'Splunk SPL', c: 'index=* sourcetype=*dns* (' + domains.map(d => 'query="*' + d + '"').join(' OR ') + ')\n| stats count by src_ip, query' });
    B.push({ t: 'Microsoft Defender / Sentinel (KQL)', c: 'DeviceNetworkEvents\n| where RemoteUrl has_any (' + q(domains) + ')\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP' });
    B.push({ t: 'Elastic (KQL)', c: 'dns.question.name : (' + domains.map(x => '"*' + x + '"').join(' or ') + ')' });
  }
  if (urls.length) {
    B.push({ t: 'Microsoft Defender / Sentinel (KQL) — URL', c: 'union DeviceNetworkEvents, EmailUrlInfo\n| where RemoteUrl has_any (' + q(urls) + ') or Url has_any (' + q(urls) + ')' });
    B.push({ t: 'Splunk SPL — proxy', c: 'index=* (' + urls.map(u => 'url="' + u.replace(/"/g, '') + '*"').join(' OR ') + ')\n| stats count by src_ip, user, url' });
  }
  if (hashes.length) {
    B.push({ t: 'Sigma — known-bad file hashes', c: 'title: Execution of known-bad file hash\nid: ' + uuid() + '\nstatus: experimental\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Hashes|contains:\n' + y(hashes, '      ') + '\n  condition: selection\nlevel: critical' });
    const hs = n => hashes.filter(h => h.length === n);
    const kq = [[64, 'SHA256'], [40, 'SHA1'], [32, 'MD5']].filter(([n]) => hs(n).length).map(([n, f]) => f + ' in~ (' + q(hs(n)) + ')').join(' or ');
    B.push({ t: 'Microsoft Defender / Sentinel (KQL)', c: 'union DeviceFileEvents, DeviceProcessEvents\n| where ' + kq + '\n| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessAccountName' });
    const ek = [[64, 'sha256'], [40, 'sha1'], [32, 'md5']].filter(([n]) => hs(n).length).map(([n, f]) => 'file.hash.' + f + ' : (' + hs(n).map(x => '"' + x + '"').join(' or ') + ') or process.hash.' + f + ' : (' + hs(n).map(x => '"' + x + '"').join(' or ') + ')').join(' or ');
    B.push({ t: 'Elastic (KQL)', c: ek });
    B.push({ t: 'YARA (hash match)', c: 'import "hash"\n\nrule JDL_Known_Bad_Hashes {\n  meta:\n    author = "JDLThreatIntel"\n  condition:\n' + hashes.map((h, i) => '    ' + (i ? 'or ' : '') + 'hash.' + (h.length === 64 ? 'sha256' : h.length === 40 ? 'sha1' : 'md5') + '(0, filesize) == "' + h + '"').join('\n') + '\n}' });
  }
  return B;
}
function uuid() { return (crypto.randomUUID ? crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); })); }
function rulesHTML(blocks) {
  if (!blocks.length) return `<div class="note">${esc(t('No IPs, domains, URLs or hashes to build rules from yet.'))}</div>`;
  return blocks.map((b, i) => `<div class="code-h"><span>${esc(b.t)}</span><button class="btn xs" data-act="copy-pre" data-target="rule-${i}">${esc(t('Copy'))}</button></div><pre class="code" id="rule-${i}">${esc(b.c)}</pre>`).join('');
}

/* ── Icons ────────────────────────────────────────────────────────── */
const svg = (p, cls = '') => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
const I = {
  search: svg('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>'),
  alert: svg('<path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>', 'ic'),
  check: svg('<circle cx="12" cy="12" r="9"/><path d="m8.5 12 2.5 2.5 4.5-5"/>', 'ic'),
  minus: svg('<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>', 'ic'),
  info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 8h.01M11 12h1v4h1"/>', 'ic'),
  shield: svg('<path d="M12 3 4 6v6c0 5 3.4 8.3 8 9 4.6-.7 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>'),
  file: svg('<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>'),
  upload: svg('<path d="M12 16V4m0 0-4 4m4-4 4 4"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>'),
  globe: svg('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'),
  link: svg('<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>'),
  server: svg('<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>'),
  copy: svg('<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>'),
  ext: svg('<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>'),
  refresh: svg('<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>'),
  sun: svg('<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
  moon: svg('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>'),
  grid: svg('<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>'),
  folder: svg('<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'),
  list: svg('<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>'),
  mail: svg('<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>'),
  wave: svg('<path d="M2 12h3l3-8 4 16 3-8h7"/>'),
  code: svg('<path d="m8 8-4 4 4 4m8-8 4 4-4 4M14 4l-4 16"/>'),
  lang: svg('<path d="M4 5h8M8 3v2m2.5 0c-1 4-3.5 7-6.5 9m2-5c1.2 2 3 3.6 5 4.5"/><path d="m13 21 4-10 4 10m-6.8-3.5h5.6"/>'),
  trash: svg('<path d="M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3"/>'),
  play: svg('<path d="M7 4v16l13-8z"/>'),
  doc: svg('<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>'),
  plus: svg('<path d="M12 5v14M5 12h14"/>'),
};

/** Score ring (VirusTotal-style). */
function ring(num, den, v, top, bottom) {
  const r = 44, c = 2 * Math.PI * r;
  const p = den ? Math.min(num / den, 1) : 0;
  const col = { mal: 'var(--red)', sus: 'var(--amber)', cln: 'var(--green)', unk: 'var(--faint)' }[v] || 'var(--faint)';
  const fill = v === 'cln' ? 1 : (v === 'unk' ? 0 : Math.max(p, .04));
  return `<svg viewBox="0 0 104 104" class="ring"><circle cx="52" cy="52" r="${r}" class="ring-bg"/><circle cx="52" cy="52" r="${r}" class="ring-fg" style="stroke:${col};stroke-dasharray:${c};stroke-dashoffset:${c * (1 - fill)}"/></svg><div class="ring-txt"><b style="color:${col}">${esc(top)}</b><span>${esc(bottom)}</span></div>`;
}

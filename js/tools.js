/* JDLThreatIntel v4 — tools: bulk lookup, email headers, PCAP, decoder */
'use strict';

const Tools = {};

/* ═════════════════════ Bulk lookup ═════════════════════ */
Tools.bulk = {
  items: [], running: false, text: '',
  page() {
    return `<div class="page-in">
    <div class="page-h"><div><h2>${esc(t('Bulk lookup'))}</h2><p>${esc(t('Paste anything — logs, an alert, an email, a threat report. Indicators are extracted (and refanged) automatically, then checked against every source.'))}</p></div></div>
    <div class="card"><div class="card-b">
      <textarea class="ta" id="bulk-in" placeholder="${esc(t('e.g. hxxps://evil[.]example/login, 185.220.101.5, 44d88612fea8a8f36de82e1278abb02f …'))}">${esc(this.text)}</textarea>
      <div class="btn-row" style="margin-top:12px;justify-content:space-between">
        <label class="chk"><input type="checkbox" id="bulk-priv" checked> ${esc(t('Ignore private IP addresses'))}</label>
        <div class="btn-row"><button class="btn" data-act="bulk-clear">${esc(t('Clear'))}</button><button class="btn pri" data-act="bulk-extract">${I.list}${esc(t('Extract indicators'))}</button></div>
      </div></div></div>
    <div style="margin-top:16px" id="bulk-table">${this.table()}</div></div>`;
  },
  table() {
    if (!this.items.length) return '';
    const done = this.items.filter(x => x.d || x.err).length, todo = this.items.filter(x => ['ip', 'domain', 'url', 'file'].includes(x.kind)).length;
    const counts = { mal: 0, sus: 0, cln: 0, unk: 0 }; this.items.forEach(x => x.d && counts[x.d.verdict]++);
    return `<div class="card"><div class="card-h"><h3>${esc(t('Indicators'))} <span class="cnt">${this.items.length}</span></h3>
      <div class="btn-row">${this.running ? `<span class="note"><span class="spin sm"></span> ${esc(t('Checking {i} of {n}…', { i: done + 1, n: todo }))}</span>` : `<span class="note">${counts.mal ? vPill('mal') + ' ' + counts.mal + ' ' : ''}${counts.sus ? vPill('sus') + ' ' + counts.sus : ''}</span>`}
      <button class="btn sm" data-act="bulk-defang">${I.copy}${esc(t('Copy defanged'))}</button><button class="btn sm" data-act="bulk-case">${I.plus}${esc(t('Add all to case'))}</button><button class="btn sm pri" data-act="bulk-enrich" ${this.running ? 'disabled' : ''}>${I.search}${esc(t('Check all'))}</button></div></div>
      <div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Type'))}</th><th>${esc(t('Indicator'))}</th><th>${esc(t('Verdict'))}</th><th>${esc(t('Signals'))}</th><th></th></tr></thead><tbody>
      ${this.items.map((x, i) => `<tr><td><span class="pill">${esc(x.type)}</span></td><td class="mono wrap" style="font-size:12.5px">${esc(x.value)}</td>
        <td>${x.loading ? '<span class="spin sm"></span>' : x.d ? vPill(x.d.verdict) : x.err ? `<span class="pill mal" title="${esc(x.err)}">${esc(t('Error'))}</span>` : '<span class="muted">—</span>'}</td>
        <td class="note">${x.d ? esc(x.d.signal || '') : x.kind === 'cve' ? pivots('cve', x.value).map(([n, u]) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`).join(' · ') : ''}</td>
        <td style="white-space:nowrap">${['ip', 'domain', 'url', 'file'].includes(x.kind) ? `<a class="btn xs" href="${routeFor(x.kind, x.value)}">${esc(t('Open'))}</a>` : ''} <button class="btn xs ghost" data-act="bulk-del" data-i="${i}" aria-label="${esc(t('Remove'))}">✕</button></td></tr>`).join('')}
      </tbody></table></div></div>`;
  },
  redraw() { const el = $('#bulk-table'); if (el) el.innerHTML = this.table(); },
  add(list, src) {
    let n = 0;
    list.forEach(x => { if (!this.items.some(y => y.type === x.type && y.value === x.value)) { this.items.push({ ...x }); n++; } });
    if (src) Case.log(src + ': ' + n + ' indicators sent to bulk lookup');
    return n;
  },
  extract() {
    const ta = $('#bulk-in'); this.text = ta.value;
    const n = this.add(extractIOCs(ta.value, { hidePrivate: $('#bulk-priv').checked }));
    toast(n ? t('{n} new indicators found', { n }) : t('No new indicators found'));
    this.redraw();
  },
  async enrich() {
    if (this.running) return;
    const q = this.items.filter(x => !x.d && ['ip', 'domain', 'url', 'file'].includes(x.kind));
    if (!q.length) { toast(t('Nothing left to check')); return; }
    this.running = true; this.redraw();
    for (const x of q) {
      const key = x.kind + '|' + x.value;
      x.loading = true; x.err = null; this.redraw();
      try {
        const d = Cache[key] || await VIEWS[x.kind].load(x.value);
        Cache[key] = d; x.d = d;
        Case.upsert({ kind: x.kind, value: x.value, verdict: d.verdict, signal: d.signal, label: d.label, source: 'bulk' });
      } catch (e) { x.err = e.message; }
      x.loading = false; this.redraw();
      await sleep(1000);
    }
    this.running = false; this.redraw();
    Case.log('bulk lookup checked ' + q.length + ' indicators');
    toast(t('Bulk lookup complete'));
  },
  toCase() {
    let n = 0;
    this.items.filter(x => ['ip', 'domain', 'url', 'file'].includes(x.kind)).forEach(x => { if (!Case.find(x.kind, x.value) || x.d) { Case.upsert({ kind: x.kind, value: x.value, verdict: x.d?.verdict || 'unk', signal: x.d?.signal || t('Not checked yet'), label: x.d?.label || '', source: 'bulk' }); n++; } });
    toast(t('{n} indicators added to the case', { n }));
  },
};

/* ═════════════════════ Email header analyzer ═════════════════════ */
Tools.email = {
  text: '', res: null,
  page() {
    return `<div class="page-in">
    <div class="page-h"><div><h2>${esc(t('Email header analyzer'))}</h2><p>${esc(t('Paste the raw message source (headers, optionally with the body). Checks SPF, DKIM and DMARC, finds spoofing signs, rebuilds the delivery path and extracts every indicator.'))}</p></div></div>
    <div class="card"><div class="card-b"><textarea class="ta" id="em-in" style="min-height:220px" placeholder="Received: from mail.example.com (mail.example.com [203.0.113.5]) …&#10;From: &quot;IT Support&quot; &lt;support@examp1e.com&gt;&#10;Authentication-Results: …">${esc(this.text)}</textarea>
    <div class="btn-row" style="margin-top:12px;justify-content:flex-end"><button class="btn pri" data-act="email-run">${I.mail}${esc(t('Analyze headers'))}</button></div></div></div>
    <div id="em-out" style="margin-top:16px">${this.res ? this.render(this.res) : ''}</div></div>`;
  },
  analyze(raw) {
    raw = raw.replace(/\r/g, '');
    const i = raw.search(/\n\s*\n/), head = (i > -1 ? raw.slice(0, i) : raw).replace(/\n[ \t]+/g, ' '), body = i > -1 ? raw.slice(i) : '';
    const H = {}, rec = [];
    head.split('\n').forEach(l => { const m = l.match(/^([\w-]+):\s*(.*)$/); if (m) { const k = m[1].toLowerCase(); if (k === 'received') rec.push(m[2]); else H[k] = (H[k] ? H[k] + ' | ' : '') + m[2]; } });
    const addr = s => { s = s || ''; const a = s.match(/<\s*([\w.+-]+@[\w.-]+\.[a-z]{2,})\s*>\s*$/i) || s.match(/<\s*([\w.+-]+@[\w.-]+\.[a-z]{2,})\s*>/i); if (a) return a[1].toLowerCase(); const m = s.match(/[\w.+-]+@[\w.-]+\.[a-z]{2,}/i); return m ? m[0].toLowerCase() : ''; };
    const dom = a => (a.split('@')[1] || '').toLowerCase();
    const org = d => d.split('.').slice(-2).join('.');
    const from = addr(H.from), rp = addr(H['return-path']), rt = addr(H['reply-to']), sender = addr(H.sender);
    const auth = (H['authentication-results'] || '') + ' ' + (H['arc-authentication-results'] || '') + ' ' + (H['received-spf'] || '');
    const res = k => { const m = auth.match(new RegExp('\\b' + k + '\\s*[=:]\\s*(\\w+)', 'i')); if (m) return m[1].toLowerCase(); if (k === 'spf' && H['received-spf']) return (H['received-spf'].match(/^\s*(\w+)/) || [])[1]?.toLowerCase() || 'see header'; return 'not found'; };
    const spf = res('spf'), dkim = res('dkim'), dmarc = res('dmarc'), flags = [];
    if (from && rp && org(dom(from)) !== org(dom(rp))) flags.push(['sus', t('Return-Path domain ({a}) differs from From domain ({b})', { a: dom(rp), b: dom(from) })]);
    if (from && rt && org(dom(from)) !== org(dom(rt))) flags.push(['mal', t('Reply-To domain ({a}) differs from From domain ({b}) — replies go somewhere else', { a: dom(rt), b: dom(from) })]);
    const disp = (H.from || '').replace(/<[^<>]*>\s*$/, '');
    const dispAddr = addr(disp);
    if (dispAddr && dispAddr !== from) flags.push(['mal', t('Display name contains a different address ({a}) — classic spoofing trick', { a: dispAddr })]);
    [['SPF', spf], ['DKIM', dkim], ['DMARC', dmarc]].forEach(([n, v]) => { if (/fail|softfail|none|permerror|temperror|neutral/.test(v)) flags.push([/fail/.test(v) && v !== 'softfail' ? 'mal' : 'sus', n + ' = ' + v]); });
    const mid = (H['message-id'] || '').match(/@([^>\s]+)/)?.[1];
    if (mid && from && org(mid.toLowerCase()) !== org(dom(from))) flags.push(['sus', t('Message-ID domain ({a}) differs from From domain ({b})', { a: mid, b: dom(from) })]);
    if (/[^\x00-\x7f]/.test(dom(from)) || /xn--/.test(dom(from))) flags.push(['mal', t('Sender domain uses look-alike (IDN / punycode) characters')]);
    const hops = rec.slice().reverse().map((r, n) => {
      const ip = (r.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []).filter(p => !isPrivateIP(p));
      return { n: n + 1, fr: (r.match(/from\s+(\S+)/i) || [])[1] || '?', by: (r.match(/by\s+(\S+)/i) || [])[1] || '?', ip: uniq(ip), dt: (r.match(/;\s*(.+)$/) || [])[1] || '' };
    });
    hops.forEach((h, i) => { const d = new Date(h.dt); h.ts = isNaN(d) ? null : d; if (i && h.ts && hops[i - 1].ts) h.delay = Math.round((h.ts - hops[i - 1].ts) / 1000); });
    const atts = uniq([...raw.matchAll(/(?:file)?name\*?=\s*"?([^";\r\n]+\.[a-z0-9]{2,5})"?/gi)].map(m => m[1].trim()));
    atts.forEach(a => { if (/\.(exe|scr|js|jse|vbs|vbe|hta|lnk|iso|img|bat|cmd|ps1|wsf|jar|msi|one|html?|docm|xlsm|pptm)$/i.test(a)) flags.push(['mal', t('Risky attachment type: {a}', { a })]); });
    const iocs = extractIOCs(head + '\n' + body, { hidePrivate: true });
    return { H, from, rp, rt, sender, spf, dkim, dmarc, flags, hops, atts, iocs, origin: H['x-originating-ip'] || H['x-sender-ip'] || '' };
  },
  render(r) {
    const pill = v => `<span class="pill ${v === 'pass' ? 'cln' : /fail|permerror/.test(v) && v !== 'softfail' ? 'mal' : v === 'not found' ? 'unk' : 'sus'}">${esc(v)}</span>`;
    const worst = r.flags.some(f => f[0] === 'mal') ? 'mal' : r.flags.length ? 'sus' : 'cln';
    return `<div class="stack">
      <div class="card summary" style="grid-template-columns:1fr auto">
        <div><div class="banner ${worst}">${worst === 'cln' ? I.check : I.alert}<span>${esc(worst === 'cln' ? t('No spoofing indicators found') : t('{n} warning signs found', { n: r.flags.length }))}</span></div>
          <div class="sum-title">${esc(r.H.subject || t('(no subject)'))}</div>
          <div class="sum-sub">${esc(t('From'))}: <b style="color:var(--text)">${esc(r.H.from || '—')}</b>${r.H.date ? ' · ' + esc(r.H.date) : ''}</div></div>
        <div class="btn-row">SPF ${pill(r.spf)} DKIM ${pill(r.dkim)} DMARC ${pill(r.dmarc)}</div>
      </div>
      ${r.flags.length ? cardB('Warning signs', r.flags.map(([c, m]) => `<div class="callout ${c}" style="margin-bottom:6px">${I.alert}<span>${esc(m)}</span></div>`).join('')) : ''}
      ${cardB('Sender identity', kv([['From', r.from, 'mono'], ['Return-Path', r.rp, 'mono'], ['Reply-To', r.rt, 'mono'], ['Sender', r.sender, 'mono'], ['Message-ID', r.H['message-id'], 'mono'], ['Originating IP', r.origin ? `<a href="${routeFor('ip', r.origin.replace(/[[\]]/g, ''))}">${esc(r.origin)}</a>` : '', 'html'], ['Mailer', r.H['x-mailer'] || r.H['user-agent']], ['Attachments', r.atts.join(', ')]]))}
      ${card('Delivery path (oldest → newest)', r.hops.length ? `<div class="tbl-wrap"><table class="t"><thead><tr><th>#</th><th>${esc(t('From'))}</th><th>${esc(t('By'))}</th><th>${esc(t('Public IPs'))}</th><th>${esc(t('Delay'))}</th><th>${esc(t('Time'))}</th></tr></thead><tbody>${r.hops.map(h => `<tr><td>${h.n}</td><td class="wrap">${esc(h.fr)}</td><td class="wrap">${esc(h.by)}</td><td>${h.ip.map(ip => `<a class="mono" href="${routeFor('ip', ip)}">${esc(ip)}</a>`).join('<br>') || '—'}</td><td class="muted">${h.delay != null ? esc(h.delay + 's') : ''}</td><td class="muted" style="font-size:12px">${esc(h.dt)}</td></tr>`).join('')}</tbody></table></div>` : `<div class="card-b note">${esc(t('No Received headers found.'))}</div>`, '', r.hops.length)}
      ${card('Indicators found', r.iocs.length ? `<div class="tbl-wrap"><table class="t"><tbody>${r.iocs.slice(0, 80).map(x => `<tr><td style="width:90px"><span class="pill">${esc(x.type)}</span></td><td class="mono wrap" style="font-size:12.5px">${esc(defang(x.value, x.kind))}</td><td style="width:80px">${['ip', 'domain', 'url', 'file'].includes(x.kind) ? `<a href="${routeFor(x.kind, x.value)}">${esc(t('Look up'))}</a>` : ''}</td></tr>`).join('')}</tbody></table></div>` : `<div class="card-b note">${esc(t('No indicators found.'))}</div>`, r.iocs.length ? `<button class="btn sm pri" data-act="email-push">${esc(t('Send all to bulk lookup'))}</button>` : '', r.iocs.length)}
    </div>`;
  },
  run() {
    this.text = $('#em-in').value;
    if (!this.text.trim()) { toast(t('Paste the email headers first')); return; }
    this.res = this.analyze(this.text);
    $('#em-out').innerHTML = this.render(this.res);
    Case.log('email analyzed: SPF ' + this.res.spf + ', DKIM ' + this.res.dkim + ', DMARC ' + this.res.dmarc + ', ' + this.res.flags.length + ' flags');
  },
};

/* ═════════════════════ PCAP analyzer ═════════════════════ */
const LINK_TYPES = { 0: 'NULL / Loopback', 1: 'Ethernet', 101: 'Raw IP', 105: 'IEEE 802.11', 113: 'Linux cooked (SLL)', 127: '802.11 Radiotap', 228: 'Raw IPv4', 229: 'Raw IPv6', 276: 'Linux cooked v2 (SLL2)' };
const IP_PROTOS = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 89: 'OSPF', 132: 'SCTP' };
const PORT_NAMES = { 20: 'FTP', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 137: 'NetBIOS', 138: 'NetBIOS', 139: 'SMB', 143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 587: 'SMTP', 636: 'LDAPS', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 1900: 'SSDP', 3306: 'MySQL', 3389: 'RDP', 5353: 'mDNS', 5355: 'LLMNR', 5900: 'VNC', 8080: 'HTTP-alt', 8443: 'HTTPS-alt' };
const PROTO_COLORS = { TCP: '#5b7cff', UDP: '#06b6d4', ICMP: '#eab308', DNS: '#22c55e', HTTP: '#f97316', HTTPS: '#ef4444', SMB: '#a855f7', RDP: '#ec4899', SSH: '#14b8a6', ICMPv6: '#d946ef', OTHER: '#94a3b8' };

Tools.pcap = {
  r: null, name: '',
  page() {
    return `<div class="page-in">
    <div class="page-h"><div><h2>${esc(t('PCAP analyzer'))}</h2><p>${esc(t('Parses .pcap and .pcapng captures entirely in your browser — nothing is uploaded. Extracts hosts, conversations, DNS queries, TLS server names and HTTP hosts.'))}</p></div>${this.r ? `<button class="btn" data-act="pcap-reset">${esc(t('Analyze another capture'))}</button>` : ''}</div>
    ${this.r ? this.render() : `<label class="drop" data-drop="pcap" style="display:block;text-align:center">${I.wave}<b>${esc(t('Drop a capture file here or click to browse'))}</b><span class="note">.pcap · .pcapng · .cap</span><input type="file" class="hide" accept=".pcap,.pcapng,.cap,.dmp" data-in="pcap-file"></label>`}</div>`;
  },
  load(file) {
    const rd = new FileReader();
    rd.onload = () => {
      try { const r = this.parse(rd.result); if (r.err) { toast(r.err); return; } this.r = r; this.name = file.name; this.r.size = file.size; Case.log('pcap parsed: ' + file.name + ' (' + r.pkts + ' packets)'); App.render(); toast(t('Parsed {n} packets', { n: fmtN(r.pkts) })); }
      catch (e) { toast(t('Could not parse capture') + ': ' + e.message); }
    };
    rd.readAsArrayBuffer(file);
  },
  parse(buf) {
    const v = new DataView(buf);
    if (buf.byteLength < 24) return { err: t('File too small to be a capture') };
    const R = { format: '', link: 1, pkts: 0, bytes: 0, first: null, last: null, hosts: {}, protos: {}, dns: {}, tls: {}, http: {}, convs: {}, truncated: false };
    const MAX = 200000;
    const magic = v.getUint32(0, false);
    if (magic === 0x0a0d0d0a) {
      R.format = 'PCAPng';
      let o = 0; const ifs = []; let le = v.getUint32(8, true) === 0x1a2b3c4d;
      while (o + 12 <= buf.byteLength && R.pkts < MAX) {
        const type = v.getUint32(o, le), len = v.getUint32(o + 4, le);
        if (type === 0x0a0d0d0a) { le = v.getUint32(o + 8, true) === 0x1a2b3c4d; }
        if (len < 12 || o + len > buf.byteLength) break;
        if (type === 1) ifs.push(v.getUint16(o + 8, le));
        else if (type === 6) {
          const lt = ifs[v.getUint32(o + 8, le)] ?? 1, cap = v.getUint32(o + 20, le);
          const ts = (v.getUint32(o + 12, le) * 4294967296 + v.getUint32(o + 16, le)) / 1e6;
          this.pkt(R, v, o + 28, Math.min(cap, len - 32), lt, ts);
        } else if (type === 3) {
          const orig = v.getUint32(o + 8, le); this.pkt(R, v, o + 12, Math.min(orig, len - 16), ifs[0] ?? 1, null);
        } else if (type === 2) {
          const lt = ifs[v.getUint16(o + 8, le)] ?? 1, cap = v.getUint32(o + 20, le);
          this.pkt(R, v, o + 28, Math.min(cap, len - 32), lt, (v.getUint32(o + 12, le) * 4294967296 + v.getUint32(o + 16, le)) / 1e6);
        }
        o += len;
      }
      R.link = ifs[0] ?? 1;
    } else {
      let le, nano = false;
      if (magic === 0xd4c3b2a1) le = true; else if (magic === 0xa1b2c3d4) le = false;
      else if (magic === 0x4d3cb2a1) { le = true; nano = true; } else if (magic === 0xa1b23c4d) { le = false; nano = true; }
      else return { err: t('Not a PCAP/PCAPng file (unrecognised header)') };
      R.format = 'PCAP' + (nano ? ' (ns)' : '');
      R.link = v.getUint32(20, le) & 0xffff;
      let o = 24;
      while (o + 16 <= buf.byteLength && R.pkts < MAX) {
        const sec = v.getUint32(o, le), frac = v.getUint32(o + 4, le), cap = v.getUint32(o + 8, le);
        if (cap > 262144 || o + 16 + cap > buf.byteLength) break;
        this.pkt(R, v, o + 16, cap, R.link, sec + frac / (nano ? 1e9 : 1e6));
        o += 16 + cap;
      }
    }
    R.truncated = R.pkts >= MAX;
    R.linkName = LINK_TYPES[R.link] || 'Link type ' + R.link;
    R.duration = R.first != null && R.last != null ? R.last - R.first : 0;
    return R;
  },
  pkt(R, v, o, len, lt, ts) {
    R.pkts++; R.bytes += len;
    if (ts != null) { if (R.first == null || ts < R.first) R.first = ts; if (R.last == null || ts > R.last) R.last = ts; }
    try {
      const end = o + len; let et = -1, ip = -1;
      if (lt === 1) { if (len < 14) return; et = v.getUint16(o + 12); ip = o + 14; while ((et === 0x8100 || et === 0x88a8) && ip + 4 <= end) { et = v.getUint16(ip + 2); ip += 4; } }
      else if (lt === 113) { if (len < 16) return; et = v.getUint16(o + 14); ip = o + 16; }
      else if (lt === 276) { if (len < 20) return; et = v.getUint16(o); ip = o + 20; }
      else if (lt === 101 || lt === 228 || lt === 229 || lt === 12 || lt === 14) { const ver = v.getUint8(o) >> 4; et = ver === 6 ? 0x86dd : 0x0800; ip = o; }
      else if (lt === 0 || lt === 108) { if (len < 4) return; const fam = v.getUint32(o, true); et = fam === 2 ? 0x0800 : [24, 28, 30].includes(fam) ? 0x86dd : -1; ip = o + 4; }
      else { this.count(R.protos, 'OTHER'); return; }
      let proto, src, dst, l4;
      if (et === 0x0800) { if (ip + 20 > end) return; const ihl = (v.getUint8(ip) & 15) * 4; proto = v.getUint8(ip + 9); src = this.ip4(v, ip + 12); dst = this.ip4(v, ip + 16); l4 = ip + ihl; }
      else if (et === 0x86dd) { if (ip + 40 > end) return; proto = v.getUint8(ip + 6); src = this.ip6(v, ip + 8); dst = this.ip6(v, ip + 24); l4 = ip + 40; }
      else { this.count(R.protos, et === 0x0806 ? 'ARP' : 'OTHER'); return; }
      let sp = 0, dp = 0, pay = -1, name = IP_PROTOS[proto] || 'OTHER';
      if ((proto === 6 || proto === 17) && l4 + 8 <= end) {
        sp = v.getUint16(l4); dp = v.getUint16(l4 + 2);
        pay = proto === 6 ? l4 + ((v.getUint8(l4 + 12) >> 4) * 4) : l4 + 8;
        const svc = PORT_NAMES[dp] || PORT_NAMES[sp];
        if (svc) name = svc;
      }
      this.count(R.protos, name);
      this.host(R, src, 'tx', len, dp); this.host(R, dst, 'rx', len, dp);
      const svcPort = proto === 6 || proto === 17 ? (PORT_NAMES[dp] || dp < sp ? dp : sp) : '';
      const ck = src + ' → ' + dst + (svcPort ? ':' + svcPort : '') + ' ' + (IP_PROTOS[proto] || proto);
      const c = R.convs[ck] || (R.convs[ck] = { pkts: 0, bytes: 0, svc: name }); c.pkts++; c.bytes += len;
      if (pay < 0 || pay >= end) return;
      if (proto === 17 && (sp === 53 || dp === 53 || sp === 5353 || dp === 5353 || dp === 5355)) this.dns(R, v, pay, end);
      else if (proto === 6 && v.getUint8(pay) === 0x16) this.sni(R, v, pay, end, dst);
      else if (proto === 6) this.httpReq(R, v, pay, end, dst);
    } catch (e) { /* malformed packet */ }
  },
  count(o, k) { o[k] = (o[k] || 0) + 1; },
  host(R, ip, dir, len, port) {
    if (!ip || ip === '0.0.0.0') return;
    const h = R.hosts[ip] || (R.hosts[ip] = { tx: 0, rx: 0, bytes: 0, ports: new Set() });
    h[dir]++; h.bytes += len; if (port && h.ports.size < 50) h.ports.add(port);
  },
  ip4(v, o) { return v.getUint8(o) + '.' + v.getUint8(o + 1) + '.' + v.getUint8(o + 2) + '.' + v.getUint8(o + 3); },
  ip6(v, o) { const p = []; for (let i = 0; i < 8; i++) p.push(v.getUint16(o + i * 2).toString(16)); return p.join(':').replace(/(^|:)0(:0)+(:|$)/, '::').replace(/:{3,}/, '::'); },
  name(v, o, end, base) {
    const labels = []; let jumps = 0, next = -1;
    while (o < end && jumps < 12) {
      const l = v.getUint8(o);
      if (l === 0) { o++; break; }
      if ((l & 0xc0) === 0xc0) { if (next < 0) next = o + 2; o = base + (((l & 0x3f) << 8) | v.getUint8(o + 1)); jumps++; continue; }
      if (o + 1 + l > end || l > 63) return [null, end];
      let s = ''; for (let i = 1; i <= l; i++) s += String.fromCharCode(v.getUint8(o + i));
      labels.push(s); o += l + 1;
    }
    const n = labels.join('.').toLowerCase();
    return [/^[\x21-\x7e]+$/.test(n) ? n : null, next > 0 ? next : o];
  },
  dns(R, v, p, end) {
    if (p + 12 > end) return;
    const fl = v.getUint16(p + 2), qd = v.getUint16(p + 4), an = v.getUint16(p + 6), qr = fl >> 15;
    let o = p + 12; let q = null;
    for (let i = 0; i < Math.min(qd, 4); i++) {
      const [n, nx] = this.name(v, o, end, p); o = nx + 4; if (!n) return;
      q = n; const e = R.dns[n] || (R.dns[n] = { q: 0, ips: new Set(), types: new Set() });
      if (!qr) { e.q++; e.types.add({ 1: 'A', 28: 'AAAA', 5: 'CNAME', 15: 'MX', 16: 'TXT', 12: 'PTR', 33: 'SRV', 65: 'HTTPS' }[v.getUint16(nx)] || String(v.getUint16(nx))); }
    }
    if (qr && q) for (let i = 0; i < Math.min(an, 30) && o + 10 <= end; i++) {
      const [, nx] = this.name(v, o, end, p); const ty = v.getUint16(nx), rl = v.getUint16(nx + 8), rd = nx + 10;
      if (ty === 1 && rl === 4) R.dns[q].ips.add(this.ip4(v, rd)); else if (ty === 28 && rl === 16) R.dns[q].ips.add(this.ip6(v, rd));
      o = rd + rl;
    }
  },
  sni(R, v, p, end, dst) {
    if (p + 43 > end || v.getUint8(p + 5) !== 1) return;
    let o = p + 9 + 2 + 32;
    o += 1 + v.getUint8(o); o += 2 + v.getUint16(o); o += 1 + v.getUint8(o);
    const extEnd = Math.min(o + 2 + v.getUint16(o), end); o += 2;
    while (o + 4 <= extEnd) {
      const ty = v.getUint16(o), l = v.getUint16(o + 2);
      if (ty === 0 && o + 9 <= extEnd) {
        const nl = v.getUint16(o + 7); let s = '';
        for (let i = 0; i < nl && o + 9 + i < extEnd; i++) s += String.fromCharCode(v.getUint8(o + 9 + i));
        s = s.toLowerCase();
        if (/^[a-z0-9.-]+$/.test(s)) { const e = R.tls[s] || (R.tls[s] = { n: 0, ips: new Set() }); e.n++; e.ips.add(dst); }
        return;
      }
      o += 4 + l;
    }
  },
  httpReq(R, v, p, end, dst) {
    const n = Math.min(end - p, 2048); if (n < 16) return;
    let s = ''; for (let i = 0; i < n; i++) s += String.fromCharCode(v.getUint8(p + i));
    const m = s.match(/^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT) (\S+) HTTP\/1\.[01]\r?\n/);
    if (!m) return;
    const host = ((s.match(/\r?\nHost:\s*([^\r\n]+)/i) || [])[1] || dst).trim().toLowerCase().replace(/:\d+$/, '');
    const ua = (s.match(/\r?\nUser-Agent:\s*([^\r\n]+)/i) || [])[1] || '';
    const e = R.http[host] || (R.http[host] = { n: 0, ips: new Set(), reqs: [], uas: new Set() });
    e.n++; e.ips.add(dst); if (ua && e.uas.size < 5) e.uas.add(ua);
    if (e.reqs.length < 8) e.reqs.push(m[1] + ' ' + m[2].slice(0, 160));
  },
  domains() {
    const R = this.r, D = {};
    const add = (n, src, cnt, ips) => { if (!n || /\.(local|arpa|lan|internal|localdomain)$/.test(n) || RE_IPV4.test(n)) return; const e = D[n] || (D[n] = { src: new Set(), n: 0, ips: new Set() }); e.src.add(src); e.n += cnt; ips.forEach(i => e.ips.add(i)); };
    Object.entries(R.dns).forEach(([n, e]) => add(n, 'DNS', e.q, e.ips));
    Object.entries(R.tls).forEach(([n, e]) => add(n, 'TLS SNI', e.n, e.ips));
    Object.entries(R.http).forEach(([n, e]) => add(n, 'HTTP', e.n, e.ips));
    return Object.entries(D).sort((a, b) => b[1].n - a[1].n);
  },
  render() {
    const R = this.r;
    const hosts = Object.entries(R.hosts).sort((a, b) => b[1].bytes - a[1].bytes);
    const pub = hosts.filter(([ip]) => !isPrivateIP(ip));
    const doms = this.domains();
    const protoT = Object.values(R.protos).reduce((a, b) => a + b, 0) || 1;
    const protos = Object.entries(R.protos).sort((a, b) => b[1] - a[1]);
    const convs = Object.entries(R.convs).sort((a, b) => b[1].bytes - a[1].bytes).slice(0, 25);
    const httpE = Object.entries(R.http);
    const lk = (k, v) => `<a href="${routeFor(k, v)}">${esc(t('Look up'))}</a>`;
    const verdictOf = (k, v) => { const c = Cache[k + '|' + v]; return c ? vPill(c.verdict) : ''; };
    return `<div class="stack">
      <div class="card summary" style="grid-template-columns:1fr auto"><div><div class="sum-title">${esc(this.name)}</div><div class="sum-sub">${esc(R.format)} · ${esc(R.linkName)} · ${esc(fmtSize(R.size))}${R.truncated ? ' · ' + esc(t('first {n} packets only', { n: fmtN(R.pkts) })) : ''}${R.first ? ' · ' + esc(fmtDate(new Date(R.first * 1000))) : ''}</div></div>
        <div class="btn-row"><button class="btn sm" data-act="pcap-bulk">${esc(t('Send to bulk lookup'))}</button><button class="btn sm pri" data-act="pcap-case">${I.plus}${esc(t('Add public IPs & domains to case'))}</button></div></div>
      <div class="grid4">
        <div class="card stat"><div class="n">${fmtN(R.pkts)}</div><div class="l">${esc(t('Packets'))}</div></div>
        <div class="card stat"><div class="n">${R.duration ? (R.duration < 120 ? R.duration.toFixed(1) + 's' : (R.duration / 60).toFixed(1) + 'm') : '—'}</div><div class="l">${esc(t('Duration'))}</div></div>
        <div class="card stat"><div class="n">${fmtN(hosts.length)} <span class="muted" style="font-size:14px">/ ${fmtN(pub.length)} ${esc(t('public'))}</span></div><div class="l">${esc(t('Hosts'))}</div></div>
        <div class="card stat"><div class="n">${fmtN(doms.length)}</div><div class="l">${esc(t('Domains seen'))}</div></div>
      </div>
      ${cardB('Protocols', `<div class="protobar">${protos.map(([p, n]) => `<i style="flex:${n};background:${PROTO_COLORS[p] || PROTO_COLORS.OTHER}" title="${esc(p)}: ${n}"></i>`).join('')}</div><div class="legend">${protos.map(([p, n]) => `<span><i style="background:${PROTO_COLORS[p] || PROTO_COLORS.OTHER}"></i>${esc(p)} <b style="color:var(--text)">${(n / protoT * 100).toFixed(1)}%</b></span>`).join('')}</div>`)}
      ${card('Domains (DNS · TLS SNI · HTTP Host)', doms.length ? `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Domain'))}</th><th>${esc(t('Seen in'))}</th><th>${esc(t('Count'))}</th><th>${esc(t('Resolved / contacted IPs'))}</th><th></th></tr></thead><tbody>${doms.slice(0, 150).map(([n, e]) => `<tr><td class="mono wrap" style="font-size:12.5px">${esc(n)} ${verdictOf('domain', n)}</td><td>${[...e.src].map(s => `<span class="pill">${esc(s)}</span>`).join(' ')}</td><td>${fmtN(e.n)}</td><td class="mono" style="font-size:12px">${[...e.ips].slice(0, 4).map(esc).join('<br>')}</td><td>${lk('domain', n)}</td></tr>`).join('')}</tbody></table></div>` : `<div class="card-b note">${esc(t('No DNS queries, TLS server names or HTTP hosts found in this capture.'))}</div>`, '', doms.length || null)}
      ${card('Hosts', `<div class="tbl-wrap"><table class="t"><thead><tr><th>IP</th><th>${esc(t('Sent'))}</th><th>${esc(t('Received'))}</th><th>${esc(t('Bytes'))}</th><th>${esc(t('Ports'))}</th><th></th></tr></thead><tbody>${hosts.slice(0, 150).map(([ip, h]) => `<tr><td class="mono">${esc(ip)} ${isPrivateIP(ip) ? `<span class="pill">${esc(t('private'))}</span>` : `<span class="pill acc">${esc(t('public'))}</span>`} ${verdictOf('ip', ip)}</td><td>${fmtN(h.tx)}</td><td>${fmtN(h.rx)}</td><td>${esc(fmtSize(h.bytes))}</td><td class="note mono">${[...h.ports].slice(0, 8).join(', ')}</td><td>${isPrivateIP(ip) ? '' : lk('ip', ip)}</td></tr>`).join('')}</tbody></table></div>`, '', hosts.length)}
      ${card('Top conversations', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Conversation'))}</th><th>${esc(t('Service'))}</th><th>${esc(t('Packets'))}</th><th>${esc(t('Bytes'))}</th></tr></thead><tbody>${convs.map(([k, c]) => `<tr><td class="mono wrap" style="font-size:12.5px">${esc(k)}</td><td><span class="pill">${esc(c.svc)}</span></td><td>${fmtN(c.pkts)}</td><td>${esc(fmtSize(c.bytes))}</td></tr>`).join('')}</tbody></table></div>`)}
      ${httpE.length ? card('HTTP requests', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Host'))}</th><th>${esc(t('Requests'))}</th><th>${esc(t('User agents'))}</th></tr></thead><tbody>${httpE.map(([h, e]) => `<tr><td class="mono wrap" style="font-size:12.5px"><b>${esc(h)}</b>${e.reqs.map(r => `<div class="note">${esc(r)}</div>`).join('')}</td><td>${fmtN(e.n)}</td><td class="note wrap" style="font-size:12px">${[...e.uas].map(esc).join('<br>')}</td></tr>`).join('')}</tbody></table></div>`, '', httpE.length) : ''}
    </div>`;
  },
  indicators() {
    const R = this.r; if (!R) return [];
    return [...Object.keys(R.hosts).filter(ip => !isPrivateIP(ip) && RE_IPV4.test(ip)).map(v => ({ type: 'IPv4', value: v, kind: 'ip' })), ...this.domains().map(([n]) => ({ type: 'Domain', value: n, kind: 'domain' }))];
  },
};

/* ═════════════════════ Decoder ═════════════════════ */
Tools.decode = {
  input: '', output: '', op: '',
  OPS: [['b64', 'Base64 decode'], ['b64e', 'Base64 encode'], ['hex', 'Hex → text'], ['url', 'URL decode'], ['ps', 'PowerShell -enc'], ['rot13', 'ROT13'], ['xor', 'XOR brute force'], ['jwt', 'Decode JWT'], ['refang', 'Refang'], ['defang', 'Defang'], ['entropy', 'Entropy / DGA check']],
  page() {
    return `<div class="page-in">
    <div class="page-h"><div><h2>${esc(t('Decoder'))}</h2><p>${esc(t('Quickly decode obfuscated strings from scripts, logs and phishing pages. Everything runs locally.'))}</p></div></div>
    <div class="grid2">
      <div class="card"><div class="card-h"><h3>${esc(t('Input'))}</h3></div><div class="card-b"><textarea class="ta" id="dc-in" style="min-height:260px" placeholder="${esc(t('Paste an encoded string…'))}">${esc(this.input)}</textarea>
        <div class="btn-row" style="margin-top:12px">${this.OPS.map(([k, l]) => `<button class="btn sm ${this.op === k ? 'pri' : ''}" data-act="dec" data-op="${k}">${esc(t(l))}</button>`).join('')}</div></div></div>
      <div class="card"><div class="card-h"><h3>${esc(t('Output'))}</h3><div class="btn-row"><button class="btn sm" data-act="dec-swap">${esc(t('Use as input'))}</button><button class="btn sm" data-act="copy-pre" data-target="dc-out">${I.copy}${esc(t('Copy'))}</button><button class="btn sm" data-act="dec-bulk">${esc(t('Extract indicators'))}</button></div></div><div class="card-b"><pre class="code" id="dc-out" style="min-height:260px;max-height:520px">${esc(this.output || '—')}</pre></div></div>
    </div></div>`;
  },
  run(op) {
    const s = $('#dc-in').value; this.input = s; this.op = op;
    const b64 = x => { const c = x.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/'); return atob(c + '='.repeat((4 - c.length % 4) % 4)); };
    const utf8 = bin => { try { return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bin, c => c.charCodeAt(0))); } catch (e) { return bin; } };
    let o;
    try {
      if (op === 'b64') o = utf8(b64(s.trim()));
      else if (op === 'b64e') o = btoa(String.fromCharCode(...new TextEncoder().encode(s)));
      else if (op === 'hex') o = utf8((s.replace(/0x|\\x|[\s,:]/gi, '').match(/../g) || []).map(h => String.fromCharCode(parseInt(h, 16))).join(''));
      else if (op === 'url') { o = s; for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(o); i++) o = decodeURIComponent(o.replace(/\+/g, ' ')); }
      else if (op === 'ps') { const m = s.match(/-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]+)/i); const b = b64(m ? m[1] : s.trim()); let r = ''; for (let i = 0; i + 1 < b.length; i += 2) r += String.fromCharCode(b.charCodeAt(i) | (b.charCodeAt(i + 1) << 8)); o = r; }
      else if (op === 'rot13') o = s.replace(/[a-z]/gi, c => { const b = c <= 'Z' ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); });
      else if (op === 'xor') {
        let bytes; const hx = s.replace(/0x|\\x|[\s,]/gi, '');
        bytes = /^[0-9a-f]+$/i.test(hx) && hx.length % 2 === 0 ? hx.match(/../g).map(h => parseInt(h, 16)) : [...s].map(c => c.charCodeAt(0) & 255);
        const res = [];
        for (let k = 1; k < 256; k++) { const tx = bytes.map(b => b ^ k); const pr = tx.filter(b => (b >= 32 && b < 127) || b === 10 || b === 13 || b === 9).length / tx.length; if (pr > .9) res.push([pr, k, String.fromCharCode(...tx)]); }
        res.sort((a, b) => b[0] - a[0]);
        o = res.length ? res.slice(0, 8).map(([p, k, x]) => `key 0x${k.toString(16).padStart(2, '0')} (${Math.round(p * 100)}% printable)\n${x.slice(0, 400)}`).join('\n\n') : t('No single-byte XOR key produced readable text.');
      }
      else if (op === 'jwt') { const p = s.trim().split('.'); if (p.length < 2) throw new Error(t('Not a JWT')); o = JSON.stringify({ header: JSON.parse(utf8(b64(p[0]))), payload: JSON.parse(utf8(b64(p[1]))) }, null, 2); }
      else if (op === 'refang') o = refang(s);
      else if (op === 'defang') o = s.replace(/https?:\/\//gi, m => m.replace(/^http/i, 'hxxp')).replace(/(\w)\.(?=\w)/g, '$1[.]').replace(/@/g, '[@]');
      else {
        const x = s.trim(); const f = {}; for (const c of x) f[c] = (f[c] || 0) + 1;
        let h = 0; for (const c in f) { const p = f[c] / x.length; h -= p * Math.log2(p); }
        const lab = x.split('.')[0], vow = (lab.match(/[aeiou]/gi) || []).length / Math.max(lab.length, 1), dig = (lab.match(/\d/g) || []).length / Math.max(lab.length, 1);
        const dga = (h > 3.6 && lab.length > 12 && vow < .3) || dig > .3 ? 'HIGH' : h > 3.2 && lab.length > 10 ? 'MEDIUM' : 'LOW';
        o = `${t('Shannon entropy')}: ${h.toFixed(3)} bits/char\n${t('Length')}: ${x.length}\n${t('Vowel ratio')}: ${(vow * 100).toFixed(0)}%\n${t('Digit ratio')}: ${(dig * 100).toFixed(0)}%\n${t('DGA likelihood (heuristic)')}: ${t(dga)}`;
      }
    } catch (e) { o = t('Could not decode') + ': ' + e.message; }
    this.output = o; $('#dc-out').textContent = o;
    $$('[data-act="dec"]').forEach(b => b.classList.toggle('pri', b.dataset.op === op));
  },
};

/* JDLThreatIntel v4 — router, home page, navigation, event wiring */
'use strict';

const App = {
  nav: 0, homeTab: 'search',
  route() {
    const p = location.hash.replace(/^#\/?/, '').split('/');
    let arg = ''; try { arg = p[1] ? decodeURIComponent(p[1]) : ''; } catch (e) { arg = p[1] || ''; }
    return { name: p[0] || '', arg, tab: p[2] || '' };
  },
  go(h) { if (location.hash === h) this.render(); else location.hash = h; },

  async render() {
    const my = ++this.nav, r = this.route(), main = $('#main');
    $$('.menu.open').forEach(m => m.classList.remove('open'));
    $('#nav-search').classList.toggle('hide', r.name === '');
    $$('.nl[data-nav]').forEach(a => a.classList.toggle('on', a.dataset.nav === (r.name === 'tools' ? 'tools' : r.name)));
    document.title = (r.arg && r.name !== 'tools' ? r.arg.slice(0, 60) + ' — ' : '') + 'JDLThreatIntel';
    if (!VIEWS[r.name]) $('#nav-q').value = '';
    if (r.name === '') { main.innerHTML = this.home(); setTimeout(() => $('#home-q')?.focus(), 30); return; }
    if (r.name === 'case') { main.innerHTML = CaseView.page(); return; }
    if (r.name === 'tools') {
      const tool = Tools[r.arg];
      main.innerHTML = tool ? tool.page() : this.notFound();
      return;
    }
    const V = VIEWS[r.name];
    // Route values come from the URL, so only well-formed indicators of the right kind are looked up.
    if (!V || !r.arg || r.arg.length > 2048 || detect(r.arg)?.kind !== r.name) { main.innerHTML = this.notFound(); return; }
    const key = r.name + '|' + r.arg, tab = r.tab || 'detection';
    $('#nav-q').value = r.arg;
    if (!Cache[key]) {
      main.innerHTML = `<div class="loading"><span class="spin"></span><div>${esc(t('Checking {v} against threat intelligence sources…', { v: r.arg.length > 70 ? r.arg.slice(0, 70) + '…' : r.arg }))}</div></div>`;
      try {
        const d = await V.load(r.arg);
        if (my !== this.nav) return;
        Cache[key] = d;
        Recent.add(r.name, r.arg, d.verdict);
        Case.upsert({ kind: r.name, value: r.arg, verdict: d.verdict, signal: d.signal, label: d.label || '', source: 'lookup' });
        Case.log('looked up ' + r.name + ' ' + r.arg + ' → ' + d.verdict);
      } catch (e) {
        if (my !== this.nav) return;
        main.innerHTML = `<div class="page-in">${emptyState(t('Lookup failed'), esc(e.message || String(e)) + '<br><br>' + `<button class="btn" data-act="refresh">${I.refresh}${esc(t('Try again'))}</button>`, I.alert)}</div>`;
        return;
      }
    }
    const d = Cache[key];
    const m = V.model(d);
    if (!m.tabs.some(x => x.id === tab)) { this.go(routeFor(r.name, r.arg)); return; }
    main.innerHTML = entityPage(m, tab);
  },
  refreshPart(sel, fn) { const el = $(sel); if (el) el.innerHTML = fn(); },
  refreshSandbox() {
    const r = this.route(), d = Cache['file|' + r.arg];
    if (r.name === 'file' && d && (r.tab === 'behavior')) { d.sb = Sandbox.forHash(d.value, d.a); this.refreshPart('#sb-card', () => Sandbox.panel(d)); }
  },
  notFound() { return `<div class="page-in">${emptyState(t('Page not found'), `<a href="#/">${esc(t('Go to search'))}</a>`)}</div>`; },
  updateBadge() { const b = $('#case-n'); if (b) b.textContent = Case.d.items.length || ''; },

  home() {
    const rec = Recent.list();
    const ex = [['44d88612fea8a8f36de82e1278abb02f', 'EICAR test file'], ['185.220.101.1', 'Tor exit IP'], ['example.com', 'Domain'], ['http://malware.wicar.org/data/eicar.com', 'URL']];
    const feat = [['#/tools/bulk', I.list, 'Bulk lookup', 'Check hundreds of indicators from any text'], ['#/tools/email', I.mail, 'Email headers', 'Spot spoofing and trace delivery'], ['#/tools/pcap', I.wave, 'PCAP analyzer', 'Hosts, DNS, TLS and HTTP from captures'], ['#/tools/decode', I.code, 'Decoder', 'Base64, PowerShell, XOR, JWT and more']];
    return `<div class="home page-in">
      <svg class="home-logo" viewBox="0 0 32 32" aria-hidden="true">${LOGO}</svg>
      <h1>${esc(t('Investigate any file, URL, IP or domain'))} <span>${esc(t('in one search'))}</span></h1>
      <p class="lead">${esc(t('Results from VirusTotal, AbuseIPDB, GreyNoise, Shodan, AlienVault OTX, MalwareBazaar, URLhaus and sandboxes — explained in plain language.'))}</p>
      <div class="seg" role="tablist"><button role="tab" data-act="home-tab" data-t="file" class="${this.homeTab === 'file' ? 'on' : ''}">${esc(t('File'))}</button><button role="tab" data-act="home-tab" data-t="search" class="${this.homeTab === 'search' ? 'on' : ''}">${esc(t('Search'))}</button></div>
      ${this.homeTab === 'file' ? `
        <label class="drop" data-drop="file" style="display:block">${I.upload}<b>${esc(t('Drop a file here or click to choose'))}</b><span class="note">${esc(t('The file is hashed in your browser and looked up by its SHA-256.'))}</span><input type="file" class="hide" data-in="home-file"></label>
        <p class="fine">${I.shield.replace('<svg ', '<svg style="width:14px;height:14px;vertical-align:-2px" ')} ${esc(t('Your file never leaves this device unless you choose to detonate it in a sandbox.'))}</p>`
      : `<form class="bigsearch" data-form="search" autocomplete="off">${I.search}<input id="home-q" data-in="home-q" placeholder="${esc(t('URL, IP address, domain or file hash'))}" aria-label="${esc(t('Search'))}" spellcheck="false"><button class="btn pri" type="submit">${esc(t('Search'))}</button></form>
        <div class="detect-hint" id="detect-hint"></div>
        <div class="examples"><span class="note" style="align-self:center">${esc(t('Try'))}:</span>${ex.map(([v, l]) => `<button data-act="example" data-v="${esc(v)}" title="${esc(v)}">${esc(t(l))}</button>`).join('')}</div>`}
      <div class="feature-grid">${feat.map(([h, ic, a, b]) => `<a class="feature" href="${h}">${ic}<b>${esc(t(a))}</b><span>${esc(t(b))}</span></a>`).join('')}</div>
      ${rec.length ? `<div class="recent"><h4><span>${esc(t('Recent lookups'))}</span><button class="btn xs ghost" data-act="recent-clear">${esc(t('Clear'))}</button></h4><div class="recent-list">${rec.map(x => `<a href="${routeFor(x.kind, x.value)}"><span class="pill">${esc(kLabel(x.kind))}</span><span class="v">${esc(x.value)}</span>${vPill(x.verdict)}<span class="note ago">${esc(ago(x.ts))}</span></a>`).join('')}</div></div>` : ''}
    </div>`;
  },
  search(q) {
    const d = detect(q);
    if (!d) { toast(t('Enter a file hash (MD5, SHA-1, SHA-256), IP address, domain or URL')); return; }
    this.go(routeFor(d.kind, d.value));
  },
  async handleFile(file, from) {
    if (!file) return;
    toast(t('Hashing {f}…', { f: file.name }));
    try {
      Local.file = await analyzeLocalFile(file);
      Case.log('local file hashed: ' + file.name + ' sha256 ' + Local.file.sha256);
      if (from === 'sandbox') {
        const r = this.route();
        if (r.name === 'file' && ![Local.file.sha256, Local.file.sha1, Cache['file|' + r.arg]?.a?.md5].includes(r.arg)) toast(t('Note: this file’s hash differs from the one on this page'), 4000);
        this.refreshSandbox(); return;
      }
      this.go(routeFor('file', Local.file.sha256));
    } catch (e) { toast(t('Could not read the file') + ': ' + e.message); }
  },
  currentData() { const r = this.route(); return Cache[r.name + '|' + r.arg]; },
};

/* ── Actions (event delegation) ─────────────────────────────────── */
const ACTIONS = {
  menu(el) { const m = el.closest('.menu'); const open = !m.classList.contains('open'); $$('.menu.open').forEach(x => x.classList.remove('open')); m.classList.toggle('open', open); },
  copy(el) { copyText(el.dataset.v); },
  'copy-pre'(el) { const p = document.getElementById(el.dataset.target); if (p) copyText(p.textContent); },
  'copy-text'(el) { const x = $(el.dataset.sel); if (x) copyText(x.innerText); },
  refresh() { const r = App.route(); delete Cache[r.name + '|' + r.arg]; App.render(); },
  theme() { const d = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = d; store.set('jdl_theme', d); syncChrome(); },
  lang(el) { I18N.set(el.dataset.l); syncChrome(); App.render(); },
  'home-tab'(el) { App.homeTab = el.dataset.t; App.render(); },
  example(el) { App.search(el.dataset.v); },
  'recent-clear'() { Recent.clear(); App.render(); },
  'eng-filter'(el) { const s = ENG[el.dataset.id]; if (!s) return; s.cat = el.dataset.cat; $$(`[data-act="eng-filter"][data-id="${el.dataset.id}"]`).forEach(b => b.classList.toggle('on', b === el)); applyEng(el.dataset.id); },
  urlscan() { const d = App.currentData(); if (d?.kind === 'url') VIEWS.url.urlscan(d); },
  'sb-engine'(el) { Sandbox.engine = el.dataset.e; App.refreshSandbox(); },
  'sb-run'() { const d = App.currentData(); if (d) Sandbox.submit(d.value, Local.file?.file); },
  'sb-fetch'() { const d = App.currentData(); if (d) Sandbox.fetchTask(d.value, $('#sb-task')?.value.trim()); },
  'sb-enrich'() { const d = App.currentData(); if (d?.sb) Sandbox.enrich(d.sb); },
  'local-to-bulk'() { if (!Local.file) return; Tools.bulk.add(Local.file.static.iocs.filter(x => x.kind !== 'cve'), 'static analysis'); App.go('#/tools/bulk'); },
  'bulk-extract'() { Tools.bulk.extract(); },
  'bulk-enrich'() { Tools.bulk.enrich(); },
  'bulk-clear'() { Tools.bulk.items = []; Tools.bulk.text = ''; const ta = $('#bulk-in'); if (ta) ta.value = ''; Tools.bulk.redraw(); },
  'bulk-del'(el) { Tools.bulk.items.splice(+el.dataset.i, 1); Tools.bulk.redraw(); },
  'bulk-defang'() { copyText(Tools.bulk.items.map(x => defang(x.value, x.kind)).join('\n'), t('Defanged list copied')); },
  'bulk-case'() { Tools.bulk.toCase(); },
  'email-run'() { Tools.email.run(); },
  'email-push'() { const n = Tools.bulk.add(Tools.email.res?.iocs || [], 'email analysis'); toast(t('{n} new indicators found', { n })); App.go('#/tools/bulk'); },
  'pcap-reset'() { Tools.pcap.r = null; App.render(); },
  'pcap-bulk'() { Tools.bulk.add(Tools.pcap.indicators(), 'pcap'); App.go('#/tools/bulk'); },
  'pcap-case'() { const l = Tools.pcap.indicators(); l.forEach(x => { if (!Case.find(x.kind, x.value)) Case.upsert({ kind: x.kind, value: x.value, verdict: 'unk', signal: t('Seen in {f}', { f: Tools.pcap.name }), source: 'pcap' }); }); toast(t('{n} indicators added to the case', { n: l.length })); },
  dec(el) { Tools.decode.run(el.dataset.op); },
  'dec-swap'() { const o = $('#dc-out').textContent; if (o && o !== '—') { $('#dc-in').value = o; Tools.decode.input = o; } },
  'dec-bulk'() { const n = Tools.bulk.add(extractIOCs($('#dc-out').textContent, { hidePrivate: true }), 'decoder'); toast(t('{n} new indicators found', { n })); if (n) App.go('#/tools/bulk'); },
  'case-del'(el) { Case.remove(+el.dataset.i); App.render(); },
  'case-save'() { CaseView.save(); },
  'case-clear'() { if (confirm(t('Start a new case? The current case will be cleared from this browser — save it first if you need it.'))) { Case.clear(); App.render(); toast(t('New case started')); } },
  exp(el) { CaseView.export(el.dataset.f); },
  'rules-toggle'() { CaseView.showRules = !CaseView.showRules; App.render(); },
  'rpt-preview'() { CaseView.preview(); },
  'rpt-download'() { CaseView.download(); },
  'rpt-print'() { CaseView.print(); },
  'modal-close'() { $('#modal').classList.remove('open'); },
};

document.addEventListener('click', e => {
  const el = e.target.closest('[data-act]');
  if (!el) { if (!e.target.closest('.menu')) $$('.menu.open').forEach(m => m.classList.remove('open')); return; }
  const fn = ACTIONS[el.dataset.act];
  if (fn) { e.preventDefault(); fn(el, e); }
});
document.addEventListener('submit', e => {
  const f = e.target.closest('[data-form="search"]');
  if (f) { e.preventDefault(); App.search(f.querySelector('input').value); }
});
let noteTimer;
document.addEventListener('input', e => {
  const el = e.target, k = el.dataset?.in;
  if (k === 'eng-search') { const s = ENG[el.dataset.id]; if (s) { s.q = el.value; applyEng(el.dataset.id); } }
  else if (k === 'home-q') { const d = detect(el.value); const h = $('#detect-hint'); if (h) h.innerHTML = el.value.trim() ? (d ? `${I.check.replace('class="ic"', 'class="ic" style="color:var(--green);vertical-align:-3px"')} ${esc(t('Detected: {k}', { k: kLabel(d.kind) }))}` : esc(t('Not recognised yet — enter a hash, IP, domain or URL'))) : ''; }
  else if (k === 'case-note') { const x = Case.d.items[+el.dataset.i]; if (x) { x.notes = el.value; clearTimeout(noteTimer); noteTimer = setTimeout(() => Case.save(), 400); } }
  else if (k === 'analyst') { Case.d.analyst[el.dataset.k] = el.value; store.set('jdl_analyst', Case.d.analyst); Case.save(); clearTimeout(noteTimer); noteTimer = setTimeout(() => CaseView.reloadFrame(), 500); }
});
document.addEventListener('change', e => {
  const el = e.target, k = el.dataset?.in, f = el.files?.[0];
  if (!f) return;
  if (k === 'home-file') App.handleFile(f, 'home');
  else if (k === 'sb-file') App.handleFile(f, 'sandbox');
  else if (k === 'pcap-file') Tools.pcap.load(f);
  else if (k === 'case-load') CaseView.loadFile(f);
  el.value = '';
});
['dragover', 'dragleave', 'drop'].forEach(ev => document.addEventListener(ev, e => {
  const z = e.target.closest?.('[data-drop]');
  if (!z) { if (ev !== 'dragleave') e.preventDefault(); return; }
  e.preventDefault();
  z.classList.toggle('over', ev === 'dragover');
  if (ev === 'drop') { const f = e.dataTransfer.files[0]; if (!f) return; if (z.dataset.drop === 'pcap') Tools.pcap.load(f); else App.handleFile(f, 'home'); }
}));
document.addEventListener('keydown', e => {
  if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); ($('#home-q') || $('#nav-q')).focus(); }
  if (e.key === 'Escape') { $('#modal').classList.remove('open'); $$('.menu.open').forEach(m => m.classList.remove('open')); }
});
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') e.currentTarget.classList.remove('open'); });

/* ── Chrome (nav labels that depend on language / theme) ── */
const LOGO = '<rect width="32" height="32" rx="8" fill="#2f5bea"/><path d="M16 6.5 24 10v6c0 4.6-3.3 8.2-8 9.5-4.7-1.3-8-4.9-8-9.5v-6z" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"/><circle cx="15.2" cy="15.2" r="3.2" fill="none" stroke="#fff" stroke-width="1.8"/><path d="m17.6 17.6 2.6 2.6" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/>';
function syncChrome() {
  document.documentElement.lang = I18N.lang;
  $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); el.setAttribute('aria-label', t(el.dataset.i18nPh)); });
  const dark = document.documentElement.dataset.theme === 'dark';
  $('#theme-btn').innerHTML = dark ? I.sun : I.moon;
  $('#theme-btn').title = t(dark ? 'Switch to light mode' : 'Switch to dark mode');
  $('#lang-pop').innerHTML = I18N.list().map(([c, n]) => `<button data-act="lang" data-l="${c}" class="${c === I18N.lang ? 'on' : ''}">${esc(n)}</button>`).join('');
  $('#lang-cur').textContent = I18N.short();
  $('#tools-pop').innerHTML = [['bulk', I.list, 'Bulk lookup', 'Check hundreds of indicators from any text'], ['email', I.mail, 'Email headers', 'Spot spoofing and trace delivery'], ['pcap', I.wave, 'PCAP analyzer', 'Hosts, DNS, TLS and HTTP from captures'], ['decode', I.code, 'Decoder', 'Base64, PowerShell, XOR, JWT and more']].map(([k, ic, a, b]) => `<a href="#/tools/${k}">${ic}<div>${esc(t(a))}<small>${esc(t(b))}</small></div></a>`).join('');
  $('#footer-src').textContent = t('Sources: VirusTotal · AbuseIPDB · GreyNoise · Shodan · AlienVault OTX · MalwareBazaar · URLhaus · urlscan.io · RDAP · Triage · ANY.RUN');
  $('#footer-note').textContent = t('Automated findings — verify before acting.');
}

/* ── Backend health ── */
async function checkHealth() {
  const dot = $('#health'); if (!dot) return;
  try {
    const r = await fetch(WORKER + '/health', { signal: AbortSignal.timeout ? AbortSignal.timeout(5000) : undefined });
    dot.className = 'dot ' + (r.ok ? 'ok' : 'warn'); dot.title = r.ok ? t('Backend online') : t('Backend degraded');
  } catch (e) { dot.className = 'dot bad'; dot.title = t('Backend offline — lookups through the Worker will fail'); }
}

/* ── Boot ── */
(function init() {
  const th = store.get('jdl_theme', null) || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = th;
  $('#brand-logo').innerHTML = LOGO;
  syncChrome(); App.updateBadge();
  window.addEventListener('hashchange', () => App.render());
  App.render();
  checkHealth();
})();

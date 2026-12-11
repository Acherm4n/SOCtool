/* JDLThreatIntel v4 — entity views (file / ip / domain / url), sandbox, local static analysis */
'use strict';

const Cache = {};            // key "kind|value" → loaded data
const Local = { file: null }; // file chosen on the home page (never uploaded unless detonated)

/* ═════════════════════ Shared rendering pieces ═════════════════════ */
const ORDER = { malicious: 0, suspicious: 1, harmless: 3, undetected: 4, 'type-unsupported': 5, timeout: 6, 'confirmed-timeout': 6, failure: 7 };
const ENG = {};   // id → { list, cat, q }

function engineList(results) {
  return Object.entries(results || {}).map(([k, r]) => ({ engine: r.engine_name || k, cat: r.category || 'undetected', res: r.result }))
    .sort((a, b) => (ORDER[a.cat] ?? 9) - (ORDER[b.cat] ?? 9) || a.engine.localeCompare(b.engine));
}
function engRow(e) {
  let cls, icon, txt;
  if (e.cat === 'malicious') { cls = 'mal'; icon = I.alert; txt = e.res || t('Malicious'); }
  else if (e.cat === 'suspicious') { cls = 'sus'; icon = I.alert; txt = e.res || t('Suspicious'); }
  else if (e.cat === 'harmless') { cls = 'cln'; icon = I.check; txt = t('Clean'); }
  else if (e.cat === 'undetected') { cls = 'cln'; icon = I.check; txt = t('Undetected'); }
  else { cls = 'unk'; icon = I.minus; txt = e.cat === 'type-unsupported' ? t('Unable to process file type') : /timeout/.test(e.cat) ? t('Timeout') : t('Unavailable'); }
  return `<div class="eng"><div class="n" title="${esc(e.engine)}">${esc(e.engine)}</div><div class="r ${cls}">${icon}<span title="${esc(txt)}">${esc(txt)}</span></div></div>`;
}
function engGroup(e) { return e.cat === 'malicious' || e.cat === 'suspicious' ? 'flag' : (e.cat === 'harmless' || e.cat === 'undetected') ? 'clean' : 'other'; }
function enginesCard(results, id) {
  const list = engineList(results);
  ENG[id] = { list, cat: 'all', q: '' };
  if (!list.length) return '';
  const c = { all: list.length, flag: 0, clean: 0, other: 0 };
  list.forEach(e => c[engGroup(e)]++);
  const chip = (k, l) => c[k] || k === 'all' ? `<button class="chipbtn ${k === 'all' ? 'on' : ''}" data-act="eng-filter" data-id="${id}" data-cat="${k}">${esc(t(l))} ${c[k]}</button>` : '';
  return `<div class="card"><div class="card-h"><h3>${esc(t("Security vendors' analysis"))}</h3>
    <div class="eng-tools">${chip('all', 'All')}${chip('flag', 'Flagged')}${chip('clean', 'Clean')}${chip('other', 'Other')}
    <input class="search-sm" data-in="eng-search" data-id="${id}" placeholder="${esc(t('Filter vendors or results'))}" aria-label="${esc(t('Filter vendors or results'))}"></div></div>
    <div class="eng-grid" id="eng-${id}">${list.map(engRow).join('')}</div></div>`;
}
function applyEng(id) {
  const s = ENG[id]; if (!s) return;
  const q = s.q.toLowerCase();
  const l = s.list.filter(e => (s.cat === 'all' || engGroup(e) === s.cat) && (!q || e.engine.toLowerCase().includes(q) || (e.res || '').toLowerCase().includes(q)));
  const el = $('#eng-' + id);
  if (el) el.innerHTML = l.map(engRow).join('') || `<div class="empty" style="grid-column:1/-1">${esc(t('No vendors match this filter'))}</div>`;
}

const kv = rows => {
  const r = rows.filter(x => x && x[1] != null && x[1] !== '' && x[1] !== '—');
  return r.length ? `<div class="kv">${r.map(([k, v, raw]) => `<div class="k">${esc(t(k))}</div><div class="v ${raw === 'mono' ? 'mono' : ''}">${raw === 'html' ? v : esc(v)}</div>`).join('')}</div>` : '';
};
const card = (title, body, extra = '', cnt) => body ? `<div class="card"><div class="card-h"><h3>${esc(t(title))}${cnt != null ? ` <span class="cnt">${esc(cnt)}</span>` : ''}</h3>${extra}</div>${body}</div>` : '';
const cardB = (title, inner, extra, cnt) => inner ? card(title, `<div class="card-b">${inner}</div>`, extra, cnt) : '';
const emptyState = (title, text, icon = I.info) => `<div class="card"><div class="empty">${icon.replace('class="ic"', '')}<b>${esc(title)}</b><p>${text}</p></div></div>`;
const tagsHTML = tags => tags.filter(Boolean).map(x => typeof x === 'string' ? `<span class="tag">${esc(x)}</span>` : `<span class="tag ${x.c || ''}">${esc(x.t)}</span>`).join('');
function barList(entries, cls) {
  const max = Math.max(...entries.map(e => e[1]), 1);
  return `<div class="bars">${entries.map(([l, n]) => `<div class="bar ${cls || ''}"><span>${esc(l)}</span><div class="track"><i style="width:${(n / max * 100).toFixed(1)}%"></i></div><b style="text-align:right">${fmtN(n)}</b></div>`).join('')}</div>`;
}
function otxCard(otx) {
  const pi = otx?.pulse_info; if (!pi) return '';
  const pulses = pi.pulses || [];
  const fam = uniq(pulses.flatMap(p => (p.malware_families || []).map(m => m.display_name || m)));
  const adv = uniq(pulses.map(p => p.adversary));
  const body = pi.count ? `<div class="card-b">
      <p style="margin-bottom:10px">${esc(t('Referenced in {n} AlienVault OTX threat pulses.', { n: fmtN(pi.count) }))}</p>
      ${fam.length ? `<div class="sect-t">${esc(t('Malware families'))}</div><div class="tags" style="margin:0 0 12px">${tagsHTML(fam.slice(0, 12).map(x => ({ t: x, c: 'mal' })))}</div>` : ''}
      ${adv.length ? `<div class="sect-t">${esc(t('Adversaries'))}</div><div class="tags" style="margin:0 0 12px">${tagsHTML(adv.slice(0, 8).map(x => ({ t: x, c: 'sus' })))}</div>` : ''}
    </div>
    ${pulses.length ? `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Pulse'))}</th><th>${esc(t('Tags'))}</th><th>${esc(t('Created'))}</th></tr></thead><tbody>${pulses.slice(0, 10).map(p => `<tr><td><a href="https://otx.alienvault.com/pulse/${esc(p.id)}" target="_blank" rel="noopener noreferrer">${esc(p.name)}</a></td><td>${tagsHTML((p.tags || []).slice(0, 4))}</td><td class="muted" style="white-space:nowrap">${esc(ago(p.created))}</td></tr>`).join('')}</tbody></table></div>` : ''}`
    : `<div class="card-b note">${esc(t('Not referenced in any AlienVault OTX pulse.'))}</div>`;
  return card('AlienVault OTX', body, '', pi.count ? fmtN(pi.count) : null);
}
function pivotCard(kind, v) {
  return cardB('Pivot to other services', `<div class="btn-row">${pivots(kind, v).map(([n, u]) => `<a class="btn sm" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(n)} ${I.ext}</a>`).join('')}</div>`);
}

/* ═════════════════════ Plain-language response tab ═════════════════════ */
function responseTab(d) {
  const ex = (VIEWS[d.kind].explain?.(d) || []).filter(Boolean);
  const acts = (VIEWS[d.kind].actions?.(d) || []).filter(Boolean);
  const rules = detectionRules({ ips: d.kind === 'ip' ? [d.value] : [], domains: d.kind === 'domain' ? [d.value] : d.kind === 'url' && d.host ? [d.host] : [], hashes: d.kind === 'file' ? uniq([d.value, d.a?.sha256, d.a?.md5]) : [], urls: d.kind === 'url' ? [d.value] : [] });
  const pr = p => `<span class="pill ${p === 'Critical' ? 'mal' : p === 'High' ? 'sus' : 'acc'}">${esc(t(p))}</span>`;
  return `<div class="stack">
    ${cardB('What this means', `<div class="explain"><p><b>${esc(t('Verdict'))}:</b> ${vPill(d.verdict)}</p>${ex.length ? `<ol>${ex.map(x => `<li>${x}</li>`).join('')}</ol>` : `<p class="note">${esc(t('No intelligence sources returned data for this indicator.'))}</p>`}<p class="note" style="margin-top:10px">${esc(t('Automated summary — verify before acting.'))}</p></div>`, `<button class="btn sm" data-act="copy-text" data-sel=".explain">${I.copy}${esc(t('Copy'))}</button>`)}
    ${acts.length ? card('Recommended actions', `<div class="card-b steps">${acts.map(a => `<div class="step"><div><b>${esc(t(a[1]))}</b><span>${a[2]}</span></div>${pr(a[0])}</div>`).join('')}</div>`) : ''}
    ${card('Detection rules for this indicator', `<details class="more" style="border:0"><summary>${esc(t('Show Sigma, Splunk, KQL, Elastic and YARA rules'))}</summary><div class="card-b" style="padding-top:0">${rulesHTML(rules)}</div></details>`)}
  </div>`;
}

/* ═════════════════════ Entity page frame ═════════════════════ */
function entityPage(m, tab) {
  const inCase = !!Case.find(m.kind, m.value);
  return `<div class="page-in">
  <section class="card summary">
    <div><div class="ringwrap">${m.ring}</div><div class="ring-cap">${esc(m.ringCap || '')}</div></div>
    <div style="min-width:0">
      ${m.banner ? `<div class="banner ${m.banner.c}">${m.banner.c === 'cln' ? I.check : m.banner.c === 'unk' ? I.info : I.alert}<span>${esc(m.banner.t)}</span></div>` : ''}
      <div class="sum-title ${m.mono ? 'mono' : ''}">${esc(m.title)}</div>
      ${m.sub ? `<div class="sum-sub">${m.sub}</div>` : ''}
      ${m.tags?.length ? `<div class="tags">${tagsHTML(m.tags)}</div>` : ''}
    </div>
    <div class="sum-side">
      <dl class="kv-mini">${(m.meta || []).filter(x => x[1] && x[1] !== '—').map(([k, v]) => `<dt>${esc(t(k))}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
      <div class="actions">
        <button class="btn sm" data-act="copy" data-v="${esc(m.value)}" title="${esc(t('Copy'))}">${I.copy}${esc(t('Copy'))}</button>
        <button class="btn sm icon-btn" data-act="refresh" title="${esc(t('Re-run lookup'))}" aria-label="${esc(t('Re-run lookup'))}">${I.refresh}</button>
        <div class="menu"><button class="btn sm" data-act="menu">${I.ext}${esc(t('Pivot'))}</button><div class="menu-pop">${pivots(m.kind, m.value).map(([n, u]) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`).join('')}</div></div>
        <span class="pill ${inCase ? 'acc' : ''}" title="${esc(t('Every lookup is added to your case automatically'))}">${inCase ? '✓ ' + esc(t('In case')) : ''}</span>
      </div>
    </div>
  </section>
  <nav class="tabs" role="tablist">${m.tabs.map(x => `<a role="tab" href="${routeFor(m.kind, m.value, x.id)}" class="${x.id === tab ? 'on' : ''}" aria-selected="${x.id === tab}">${esc(t(x.label))}${x.n ? `<span class="cnt ${x.nc || ''}">${esc(x.n)}</span>` : ''}</a>`).join('')}</nav>
  <section id="tabbody">${m.render(tab)}</section></div>`;
}

/* ═════════════════════ FILE ═════════════════════ */
const VIEWS = {};
VIEWS.file = {
  async load(h) {
    const [vt, bz, otx] = await Promise.allSettled([
      api('/vt/' + encodeURIComponent(h)),
      api('/bazaar/' + encodeURIComponent(h)),
      getJSON(OTX + '/file/' + encodeURIComponent(h) + '/general'),
    ]);
    const d = { kind: 'file', value: h, vt: settled(vt), vtErr: failed(vt), otx: settled(otx) };
    const bzj = settled(bz); d.bz = bzj && bzj.query_status === 'ok' ? (bzj.data || [])[0] || null : null;
    if (d.vtErr && d.vtErr.status !== 404 && !d.bz && !d.otx) throw d.vtErr;
    d.a = d.vt?.data?.attributes || null;
    const s = d.a?.last_analysis_stats || {};
    d.mal = s.malicious || 0; d.susp = s.suspicious || 0;
    d.total = (s.malicious || 0) + (s.suspicious || 0) + (s.harmless || 0) + (s.undetected || 0);
    d.label = d.a?.popular_threat_classification?.suggested_threat_label || d.bz?.signature || null;
    d.pulses = d.otx?.pulse_info?.count ?? null;
    this.score(d);
    return d;
  },
  score(d) {
    const sb = Sandbox.forHash(d.value, d.a);
    d.sb = sb;
    d.verdict = (d.mal >= 3 || d.bz || (sb && sb.score >= 7)) ? 'mal' : (d.mal >= 1 || d.susp >= 1 || (sb && sb.score >= 4) || (d.pulses || 0) >= 3) ? 'sus' : d.total ? 'cln' : 'unk';
    d.signal = d.a ? t('{m}/{t} vendors', { m: d.mal, t: d.total }) + (d.label ? ' · ' + d.label : '') : d.bz ? 'MalwareBazaar: ' + (d.bz.signature || t('known malware')) : t('Not in VirusTotal');
  },
  model(d) {
    const a = d.a || {}, loc = Local.file && [Local.file.sha256, Local.file.sha1].includes(d.value) ? Local.file : null;
    const name = a.meaningful_name || (a.names || [])[0] || d.bz?.file_name || loc?.name || '';
    let banner;
    if (d.a) banner = d.mal ? { c: d.verdict === 'mal' ? 'mal' : 'sus', t: t('{m}/{t} security vendors flagged this file as malicious', { m: d.mal, t: d.total }) } : { c: 'cln', t: t('No security vendors flagged this file as malicious') };
    else if (d.bz) banner = { c: 'mal', t: t('Known malware in MalwareBazaar: {s}', { s: d.bz.signature || t('unnamed family') }) };
    else banner = { c: 'unk', t: t('This file has not been seen by VirusTotal yet') };
    const type = a.type_description || d.bz?.file_type || loc?.static?.type || '';
    const size = a.size || d.bz?.file_size || loc?.size;
    return {
      kind: 'file', value: d.value, mono: true, title: d.value,
      ring: d.a ? ring(d.mal, d.total, d.verdict, d.mal, '/ ' + d.total) : ring(0, 0, d.bz ? 'mal' : 'unk', d.bz ? '!' : '?', t('no data')),
      ringCap: a.reputation != null ? t('Community score') + ': ' + a.reputation : (d.a ? t('Detections') : ''),
      banner,
      sub: [name && `<b style="color:var(--text)">${esc(name)}</b>`, esc(type), size ? esc(fmtSize(size)) : ''].filter(Boolean).join(' · '),
      tags: [d.label && { t: d.label, c: 'mal' }, ...(a.tags || d.bz?.tags || []).slice(0, 8), d.sb && { t: t('Sandbox score {s}/10', { s: d.sb.score ?? '—' }), c: d.sb.score >= 7 ? 'mal' : d.sb.score >= 4 ? 'sus' : 'cln' }],
      meta: [['Size', size ? fmtSize(size) : '—'], ['Last analysis', a.last_analysis_date ? ago(fromUnix(a.last_analysis_date)) : '—'], ['First seen', a.first_submission_date ? fmtDate(fromUnix(a.first_submission_date)).slice(0, 10) : d.bz?.first_seen?.slice(0, 10) || '—']],
      tabs: [
        { id: 'detection', label: 'Detection', n: d.a ? d.mal : '', nc: d.mal ? 'mal' : '' },
        { id: 'details', label: 'Details' },
        { id: 'behavior', label: 'Behavior', n: d.sb ? '✓' : '' },
        { id: 'intel', label: 'Intel', n: d.pulses || (d.bz ? 1 : '') },
        { id: 'response', label: 'Response' },
      ],
      render: tab => this.tab(tab, d, loc),
    };
  },
  tab(tab, d, loc) {
    const a = d.a || {};
    if (tab === 'details') return this.details(d, loc);
    if (tab === 'behavior') return this.behavior(d);
    if (tab === 'intel') return this.intel(d);
    if (tab === 'response') return responseTab(d);
    // detection
    if (!d.a) return `<div class="stack">${emptyState(t('Not found in VirusTotal'), esc(t('No vendor has scanned this hash yet. That does not mean it is safe. Detonate the sample in a sandbox from the Behavior tab, or look at the local static analysis in Details.')))}${d.bz ? this.bazaarCard(d.bz) : ''}${loc ? localCard(loc) : ''}</div>`;
    const p = a.popular_threat_classification;
    const threat = p ? `<div class="card"><div class="threat-row">
        <div><div class="l">${esc(t('Popular threat label'))}</div><div class="v" style="color:var(--red)">${esc(p.suggested_threat_label || '—')}</div></div>
        <div><div class="l">${esc(t('Threat categories'))}</div><div class="v">${esc((p.popular_threat_category || []).map(x => x.value).join(', ') || '—')}</div></div>
        <div><div class="l">${esc(t('Family labels'))}</div><div class="v">${esc((p.popular_threat_name || []).map(x => x.value).join(', ') || '—')}</div></div></div></div>` : '';
    return `<div class="stack">${threat}${enginesCard(a.last_analysis_results, 'file')}</div>`;
  },
  details(d, loc) {
    const a = d.a || {}, pe = a.pe_info, sig = a.signature_info;
    const basic = kv([['MD5', a.md5 || (loc && d.value.length === 32 ? d.value : ''), 'mono'], ['SHA-1', a.sha1 || loc?.sha1, 'mono'], ['SHA-256', a.sha256 || loc?.sha256 || (d.value.length === 64 ? d.value : ''), 'mono'], ['Vhash', a.vhash, 'mono'], ['Authentihash', a.authentihash, 'mono'], ['Imphash', pe?.imphash, 'mono'], ['SSDEEP', a.ssdeep, 'mono'], ['TLSH', a.tlsh, 'mono'], ['File type', a.type_description], ['Magic', a.magic], ['File size', a.size ? fmtSize(a.size) + ' (' + fmtN(a.size) + ' bytes)' : '']]);
    const hist = kv([['Creation time', a.creation_date ? fmtDate(fromUnix(a.creation_date)) : ''], ['First seen in the wild', a.first_seen_itw_date ? fmtDate(fromUnix(a.first_seen_itw_date)) : ''], ['First submission', a.first_submission_date ? fmtDate(fromUnix(a.first_submission_date)) : ''], ['Last submission', a.last_submission_date ? fmtDate(fromUnix(a.last_submission_date)) : ''], ['Last analysis', a.last_analysis_date ? fmtDate(fromUnix(a.last_analysis_date)) : ''], ['Times submitted', a.times_submitted ? fmtN(a.times_submitted) : ''], ['Unique sources', a.unique_sources ? fmtN(a.unique_sources) : '']]);
    const names = (a.names || []).length ? `<div class="card-b">${(a.names || []).slice(0, 25).map(n => `<div class="mono" style="font-size:12.5px;padding:3px 0;word-break:break-all">${esc(n)}</div>`).join('')}</div>` : '';
    const trid = (a.trid || []).length ? barList(a.trid.slice(0, 6).map(x => [x.file_type, x.probability])) : '';
    const sigB = sig ? kv([['Verified', sig.verified], ['Product', sig.product], ['Description', sig.description], ['Original name', sig['original name']], ['Internal name', sig['internal name']], ['File version', sig['file version']], ['Copyright', sig.copyright], ['Signers', sig.signers], ['Signing date', sig['signing date']]]) : '';
    const secs = pe?.sections?.length ? `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Name'))}</th><th>${esc(t('Virtual size'))}</th><th>${esc(t('Raw size'))}</th><th>${esc(t('Entropy'))}</th><th>MD5</th></tr></thead><tbody>${pe.sections.map(s => `<tr><td class="mono">${esc(s.name)}</td><td>${fmtN(s.virtual_size)}</td><td>${fmtN(s.raw_size)}</td><td style="color:${s.entropy > 7.2 ? 'var(--red)' : 'inherit'}">${s.entropy != null ? (+s.entropy).toFixed(2) : '—'}</td><td class="mono" style="font-size:12px">${esc(s.md5 || '')}</td></tr>`).join('')}</tbody></table></div>` : '';
    const imps = pe?.import_list?.length ? `<details class="more"><summary>${esc(t('Imports'))} (${pe.import_list.length} ${esc(t('libraries'))})</summary><div class="card-b" style="padding-top:0">${pe.import_list.map(l => `<div style="margin:8px 0"><b class="mono" style="font-size:12.5px">${esc(l.library_name)}</b><div class="note mono" style="font-size:11.5px">${esc((l.imported_functions || []).join(', '))}</div></div>`).join('')}</div></details>` : '';
    const exif = a.exiftool ? `<details class="more"><summary>ExifTool</summary><div class="card-b" style="padding-top:0">${kv(Object.entries(a.exiftool).slice(0, 40).map(([k, v]) => [k, String(v)]))}</div></details>` : '';
    const body = [
      loc ? localCard(loc) : '',
      card('Basic properties', basic ? `<div class="card-b">${basic}</div>` : ''),
      card('History', hist ? `<div class="card-b">${hist}</div>` : ''),
      card('Names', names, '', (a.names || []).length || null),
      cardB('TrID file type identification', trid),
      card('Signature info', sigB ? `<div class="card-b">${sigB}</div>` : ''),
      (secs || imps) ? card('Portable Executable', (pe.timestamp ? `<div class="card-b">${kv([['Compilation timestamp', fmtDate(fromUnix(pe.timestamp))], ['Entry point', pe.entry_point], ['Machine type', pe.machine_type]])}</div>` : '') + secs + imps) : '',
      exif ? card('Metadata', exif) : '',
    ].filter(Boolean);
    return body.length ? `<div class="stack">${body.join('')}</div>` : emptyState(t('No details available'), esc(t('VirusTotal has no record of this hash. Drop the file on the home page to run local static analysis in your browser.')));
  },
  behavior(d) {
    const a = d.a || {};
    const sv = Object.values(a.sandbox_verdicts || {});
    const sigma = a.sigma_analysis_results || [];
    const ids = a.crowdsourced_ids_results || [];
    const vtSignals = [
      sv.length ? card('Third-party sandbox verdicts', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Sandbox'))}</th><th>${esc(t('Verdict'))}</th><th>${esc(t('Classification'))}</th></tr></thead><tbody>${sv.map(s => `<tr><td>${esc(s.sandbox_name)}</td><td>${vPill(s.category === 'malicious' ? 'mal' : s.category === 'suspicious' ? 'sus' : s.category === 'harmless' ? 'cln' : 'unk')}</td><td>${esc([...(s.malware_names || []), ...(s.malware_classification || [])].join(', ') || '—')}</td></tr>`).join('')}</tbody></table></div>`, '', sv.length) : '',
      sigma.length ? card('Sigma rules matched', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Rule'))}</th><th>${esc(t('Level'))}</th><th>${esc(t('Source'))}</th></tr></thead><tbody>${sigma.slice(0, 20).map(s => `<tr><td>${esc(s.rule_title)}</td><td><span class="pill ${/critical|high/.test(s.rule_level) ? 'mal' : s.rule_level === 'medium' ? 'sus' : ''}">${esc(s.rule_level)}</span></td><td class="muted">${esc(s.rule_source || '')}</td></tr>`).join('')}</tbody></table></div>`, '', sigma.length) : '',
      ids.length ? card('IDS rules matched', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Rule'))}</th><th>${esc(t('Severity'))}</th><th>${esc(t('Category'))}</th></tr></thead><tbody>${ids.slice(0, 20).map(s => `<tr><td>${esc(s.rule_msg)}</td><td>${esc(s.alert_severity)}</td><td class="muted">${esc(s.rule_category || '')}</td></tr>`).join('')}</tbody></table></div>`, '', ids.length) : '',
    ].join('');
    return `<div class="stack"><div id="sb-card">${Sandbox.panel(d)}</div>${vtSignals}</div>`;
  },
  bazaarCard(b) {
    return card('MalwareBazaar', `<div class="card-b">${kv([['Signature', b.signature], ['File name', b.file_name], ['File type', b.file_type], ['First seen', b.first_seen], ['Last seen', b.last_seen], ['Delivery method', b.delivery_method], ['Reporter', b.reporter], ['Tags', (b.tags || []).join(', ')], ['ClamAV', (b.intelligence?.clamav || []).join(', ')], ['Downloads', b.intelligence?.downloads]])}</div>`, `<a class="btn sm" href="https://bazaar.abuse.ch/sample/${esc(b.sha256_hash)}/" target="_blank" rel="noopener noreferrer">${I.ext}${esc(t('Open'))}</a>`);
  },
  intel(d) {
    const a = d.a || {};
    const yara = a.crowdsourced_yara_results || [];
    return `<div class="stack">
      ${d.bz ? this.bazaarCard(d.bz) : cardB('MalwareBazaar', `<span class="note">${esc(t('Not listed in MalwareBazaar.'))}</span>`)}
      ${otxCard(d.otx) || cardB('AlienVault OTX', `<span class="note">${esc(t('No OTX data returned.'))}</span>`)}
      ${yara.length ? card('Crowdsourced YARA rules', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Rule'))}</th><th>${esc(t('Ruleset'))}</th><th>${esc(t('Author'))}</th></tr></thead><tbody>${yara.map(y => `<tr><td><b>${esc(y.rule_name)}</b>${y.description ? `<div class="note">${esc(y.description)}</div>` : ''}</td><td>${esc(y.ruleset_name || '')}</td><td class="muted">${esc(y.author || '')}</td></tr>`).join('')}</tbody></table></div>`, '', yara.length) : ''}
      ${pivotCard('file', d.value)}</div>`;
  },
  explain(d) {
    const a = d.a || {}, out = [];
    if (d.a) out.push(t('<b>Antivirus engines:</b> {m} of {t} vendors flag this file ({p}%).', { m: d.mal, t: d.total, p: d.total ? Math.round(d.mal / d.total * 100) : 0 }) + (d.label ? ' ' + t('Most common label: <i>{l}</i>.', { l: esc(d.label) }) : ''));
    else out.push(t('<b>Antivirus engines:</b> VirusTotal has never seen this hash, so there is no vendor verdict. New or targeted malware often looks like this.'));
    if (d.bz) out.push(t('<b>MalwareBazaar:</b> listed as <i>{s}</i>, first seen {f}.', { s: esc(d.bz.signature || t('known malware')), f: esc(d.bz.first_seen || '—') }));
    if (d.pulses) out.push(t('<b>Threat intel:</b> referenced in {n} AlienVault OTX pulses.', { n: d.pulses }));
    if (d.sb) out.push(t('<b>Sandbox:</b> scored {s}/10 with {n} network connections, {f} dropped files and {k} ATT&CK techniques.', { s: d.sb.score ?? '—', n: d.sb.network.length, f: d.sb.files.length, k: d.sb.techniques.length }) + (d.sb.families.length ? ' ' + t('Family: {f}.', { f: esc(d.sb.families.join(', ')) }) : ''));
    if ((a.sigma_analysis_stats?.critical || 0) + (a.sigma_analysis_stats?.high || 0)) out.push(t('<b>Behaviour rules:</b> {n} high or critical Sigma rules matched in sandbox runs.', { n: (a.sigma_analysis_stats.critical || 0) + (a.sigma_analysis_stats.high || 0) }));
    const loc = Local.file && [Local.file.sha256, Local.file.sha1].includes(d.value) ? Local.file : null;
    if (loc?.static) out.push(t('<b>Static analysis:</b> {ty}, entropy {e} bits/byte{p}.', { ty: esc(loc.static.type), e: loc.static.entropy.toFixed(2), p: loc.static.entropy > 7.2 ? ' — ' + t('likely packed or encrypted') : '' }) + (loc.static.caps.length ? ' ' + t('Capabilities in strings: {c}.', { c: esc(loc.static.caps.map(c => t(c.cap)).join(', ')) }) : ''));
    return out;
  },
  actions(d) {
    const h = esc(d.a?.sha256 || d.value);
    if (d.verdict === 'mal') return [
      ['Critical', 'Isolate affected hosts', t('Use your EDR to network-isolate every endpoint where this file was written or executed.')],
      ['Critical', 'Block the hash', t('Add <span class="mono">{h}</span> to the EDR blocklist and email-gateway attachment filter.', { h })],
      ['High', 'Hunt across the fleet', t('Run the detection rules below in your SIEM/EDR to find other hosts that saw this file.')],
      ['High', 'Reset exposed credentials', t('If the file ran, assume credentials on the host are stolen: reset passwords and revoke sessions.')],
      ['Medium', 'Preserve evidence', t('Capture memory and disk images before cleaning the host.')]];
    if (d.verdict === 'sus') return [
      ['High', 'Detonate in a sandbox', t('Open the Behavior tab and run the sample to confirm what it does.')],
      ['High', 'Quarantine the file', t('Move the file to quarantine while the investigation continues.')],
      ['Medium', 'Hunt across the fleet', t('Run the detection rules below to see where else it appears.')]];
    if (d.verdict === 'unk') return [
      ['High', 'Detonate in a sandbox', t('No vendor has seen this file. Run it in Triage or ANY.RUN to observe its behaviour.')],
      ['Medium', 'Check where it came from', t('Find the email, download or USB device that delivered the file.')]];
    return [['Low', 'No action required', t('No engine detects this file. Keep monitoring and re-check if new alerts appear.')]];
  },
};

/* ═════════════════════ Local static analysis (in-browser, never uploaded) ═════════════════════ */
const CAPS = [
  [/VirtualAlloc(Ex)?|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|SetThreadContext/i, 'Process injection'],
  [/IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString/i, 'Anti-debugging'],
  [/URLDownloadToFile|InternetOpen(Url)?|WinHttpOpen|HttpSendRequest|DownloadString|DownloadFile|Invoke-WebRequest|curl |wget /i, 'Downloads content'],
  [/RegSetValue|CurrentVersion\\Run|schtasks|CreateService|StartupFolder|\\Startup\\/i, 'Persistence'],
  [/CryptEncrypt|CryptAcquireContext|BCryptEncrypt|vssadmin|wbadmin|bcdedit|shadowcopy|\.locked|your files/i, 'Encryption / ransomware traits'],
  [/powershell|cmd\.exe|WinExec|ShellExecute|CreateProcess|wscript|cscript|mshta|rundll32|regsvr32/i, 'Command execution'],
  [/-enc(odedcommand)?\b|FromBase64String|IEX\s*\(|Invoke-Expression/i, 'Obfuscated scripting'],
  [/mimikatz|sekurlsa|lsass|SamIConnect|LsaRetrievePrivateData/i, 'Credential theft'],
  [/GetAsyncKeyState|SetWindowsHookEx|GetKeyboardState/i, 'Keylogging'],
  [/VBoxService|vmtoolsd|VMware|SbieDll|wine_get_unix_file_name/i, 'Sandbox / VM evasion'],
  [/keyboard-interactive|Bitcoin|monero|stratum\+tcp/i, 'Crypto-mining / wallets'],
];
function entropy(u8) {
  if (!u8.length) return 0;
  const f = new Uint32Array(256); for (let i = 0; i < u8.length; i++) f[u8[i]]++;
  let h = 0; for (let i = 0; i < 256; i++) if (f[i]) { const p = f[i] / u8.length; h -= p * Math.log2(p); }
  return h;
}
function magicType(u8) {
  const s = (o, l) => String.fromCharCode(...u8.slice(o, o + l));
  const hex = (o, l) => [...u8.slice(o, o + l)].map(b => b.toString(16).padStart(2, '0')).join('');
  if (s(0, 2) === 'MZ') return 'PE';
  if (s(0, 4) === '\x7fELF') return 'ELF executable';
  if (s(0, 5) === '%PDF-') return 'PDF document';
  if (hex(0, 4) === '504b0304') {
    const head = s(0, Math.min(u8.length, 65536));
    return /word\//.test(head) ? 'Word document (OOXML)' : /xl\//.test(head) ? 'Excel workbook (OOXML)' : /ppt\//.test(head) ? 'PowerPoint (OOXML)' : /AndroidManifest/.test(head) ? 'Android package (APK)' : /META-INF\/MANIFEST/.test(head) ? 'Java archive (JAR)' : 'ZIP archive';
  }
  if (hex(0, 8) === 'd0cf11e0a1b11ae1') return 'OLE2 compound file (legacy Office / MSI)';
  if (s(0, 5) === '{\\rtf') return 'RTF document';
  if (s(0, 4) === 'Rar!') return 'RAR archive';
  if (hex(0, 6) === '377abcaf271c') return '7-Zip archive';
  if (hex(0, 2) === '1f8b') return 'GZIP archive';
  if (s(0, 4) === 'MSCF') return 'Cabinet archive';
  if (hex(0, 4) === '4c000000') return 'Windows shortcut (LNK)';
  if (['cafebabe', 'feedface', 'feedfacf', 'cefaedfe', 'cffaedfe'].includes(hex(0, 4))) return 'Mach-O / Java class';
  if (s(0, 2) === '#!') return 'Script (' + s(2, 30).split('\n')[0].trim() + ')';
  if (hex(0, 4) === '89504e47') return 'PNG image';
  if (hex(0, 3) === 'ffd8ff') return 'JPEG image';
  if (/^\s*<(\?xml|html|!doctype|svg|script)/i.test(s(0, 200))) return 'Markup (HTML / XML / SVG)';
  if (s(0, 8000).split('').every(c => { const k = c.charCodeAt(0); return k === 9 || k === 10 || k === 13 || (k >= 32 && k < 127); })) return 'Text / script';
  return 'Unknown binary';
}
function parsePE(u8) {
  try {
    const v = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const lfa = v.getUint32(0x3c, true);
    if (lfa + 24 > u8.length || v.getUint32(lfa, true) !== 0x4550) return null;
    const machine = v.getUint16(lfa + 4, true), nsec = v.getUint16(lfa + 6, true), ts = v.getUint32(lfa + 8, true), optSize = v.getUint16(lfa + 20, true), ch = v.getUint16(lfa + 22, true);
    const om = v.getUint16(lfa + 24, true);
    const sub = v.getUint16(lfa + 24 + 68, true);
    const secs = []; let o = lfa + 24 + optSize;
    for (let i = 0; i < Math.min(nsec, 40) && o + 40 <= u8.length; i++, o += 40) {
      const name = String.fromCharCode(...u8.slice(o, o + 8)).replace(/\0+$/, '');
      const vs = v.getUint32(o + 8, true), rs = v.getUint32(o + 16, true), rp = v.getUint32(o + 20, true);
      secs.push({ name, vs, rs, e: rs && rp + rs <= u8.length ? entropy(u8.subarray(rp, rp + rs)) : null });
    }
    return {
      arch: { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c0: 'ARM' }[machine] || '0x' + machine.toString(16),
      bits: om === 0x20b ? 'PE32+' : 'PE32', dll: !!(ch & 0x2000), ts: ts ? new Date(ts * 1000) : null,
      subsystem: { 2: 'GUI', 3: 'Console', 1: 'Native / driver', 9: 'Windows CE' }[sub] || String(sub), secs,
    };
  } catch (e) { return null; }
}
function extractStrings(u8, max = 30000) {
  const out = []; let cur = '';
  for (let i = 0; i < u8.length && out.length < max; i++) { const b = u8[i]; if (b >= 32 && b < 127) cur += String.fromCharCode(b); else { if (cur.length >= 6) out.push(cur); cur = ''; } }
  if (cur.length >= 6) out.push(cur);
  cur = ''; // UTF-16LE
  for (let i = 0; i + 1 < u8.length && out.length < max * 2; i += 2) { const b = u8[i]; if (u8[i + 1] === 0 && b >= 32 && b < 127) cur += String.fromCharCode(b); else { if (cur.length >= 6) out.push(cur); cur = ''; } }
  return out;
}
async function analyzeLocalFile(file) {
  const buf = await file.arrayBuffer();
  const u8 = new Uint8Array(buf);
  const [s256, s1] = await Promise.all([crypto.subtle.digest('SHA-256', buf), crypto.subtle.digest('SHA-1', buf)]);
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
  const sample = u8.subarray(0, Math.min(u8.length, 16 * 1024 * 1024));
  let type = magicType(u8);
  const pe = type === 'PE' ? parsePE(u8) : null;
  if (type === 'PE') type = pe ? `${pe.bits} ${pe.dll ? 'DLL' : 'executable'} (${pe.arch}, ${pe.subsystem})` : 'DOS / PE executable';
  const strs = extractStrings(sample);
  const joined = strs.join('\n');
  const caps = CAPS.map(([re, cap]) => { const m = joined.match(re); return m ? { cap, hit: m[0] } : null; }).filter(Boolean);
  const iocs = extractIOCs(joined, { hidePrivate: true, strictTLD: true }).filter(x => x.kind !== 'cve' || true).slice(0, 200);
  return {
    name: file.name, size: file.size, mime: file.type, file, sha256: hex(s256), sha1: hex(s1),
    static: { type, entropy: entropy(sample), pe, caps, iocs, strings: strs.length },
  };
}
function localCard(loc) {
  const s = loc.static, pe = s.pe;
  const iocRows = s.iocs.filter(x => ['URL', 'IPv4', 'Domain', 'Email'].includes(x.type)).slice(0, 40);
  return card('Local static analysis', `<div class="card-b">
    <div class="callout acc" style="margin-bottom:14px">${I.shield}<span>${esc(t('Computed in your browser. The file was not uploaded anywhere.'))}</span></div>
    ${kv([['File name', loc.name], ['Detected type', s.type], ['Entropy', s.entropy.toFixed(3) + ' bits/byte' + (s.entropy > 7.2 ? ' — ' + t('likely packed or encrypted') : '')], ['Strings found', fmtN(s.strings)], ['Compilation timestamp', pe?.ts ? fmtDate(pe.ts) : '']])}
    ${s.caps.length ? `<div class="sect-t" style="margin-top:16px">${esc(t('Capabilities suggested by strings'))}</div><div class="tags" style="margin:0">${s.caps.map(c => `<span class="tag sus" title="${esc(c.hit)}">${esc(t(c.cap))}</span>`).join('')}</div>` : ''}
    </div>
    ${pe?.secs?.length ? `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Section'))}</th><th>${esc(t('Virtual size'))}</th><th>${esc(t('Raw size'))}</th><th>${esc(t('Entropy'))}</th></tr></thead><tbody>${pe.secs.map(x => `<tr><td class="mono">${esc(x.name)}</td><td>${fmtN(x.vs)}</td><td>${fmtN(x.rs)}</td><td style="color:${x.e > 7.2 ? 'var(--red)' : 'inherit'}">${x.e != null ? x.e.toFixed(2) : '—'}</td></tr>`).join('')}</tbody></table></div>` : ''}
    ${iocRows.length ? `<details class="more"><summary>${esc(t('Indicators found in strings'))} (${iocRows.length})</summary><div class="tbl-wrap"><table class="t"><tbody>${iocRows.map(x => `<tr><td style="width:90px"><span class="pill">${esc(x.type)}</span></td><td class="mono wrap" style="font-size:12.5px">${esc(defang(x.value, x.kind))}</td><td style="width:80px">${x.kind !== 'email' ? `<a href="${routeFor(x.kind, x.value)}">${esc(t('Look up'))}</a>` : ''}</td></tr>`).join('')}</tbody></table></div><div class="card-b" style="padding-top:0"><button class="btn sm" data-act="local-to-bulk">${esc(t('Send all to bulk lookup'))}</button></div></details>` : ''}`);
}

/* ═════════════════════ IP ═════════════════════ */
const ABUSE_CATEGORIES = { 1: 'DNS Compromise', 2: 'DNS Poisoning', 3: 'Fraud Orders', 4: 'DDoS Attack', 5: 'FTP Brute-Force', 6: 'Ping of Death', 7: 'Phishing', 8: 'Fraud VoIP', 9: 'Open Proxy', 10: 'Web Spam', 11: 'Email Spam', 12: 'Blog Spam', 13: 'VPN IP', 14: 'Port Scan', 15: 'Hacking', 16: 'SQL Injection', 17: 'Spoofing', 18: 'Brute-Force', 19: 'Bad Web Bot', 20: 'Exploited Host', 21: 'Web App Attack', 22: 'SSH', 23: 'IoT Targeted' };
VIEWS.ip = {
  async load(ip) {
    const v6 = ip.includes(':');
    const [ab, gn, sh, otx] = await Promise.allSettled([
      api('/abuseipdb/' + encodeURIComponent(ip)),
      v6 ? Promise.reject(new HttpErr(0, 'n/a')) : api('/greynoise/' + encodeURIComponent(ip)),
      getJSON('https://internetdb.shodan.io/' + encodeURIComponent(ip)),
      getJSON(OTX + '/' + (v6 ? 'IPv6' : 'IPv4') + '/' + encodeURIComponent(ip) + '/general'),
    ]);
    const d = { kind: 'ip', value: ip, ab: settled(ab)?.data || null, abErr: failed(ab), gn: settled(gn), sh: settled(sh)?.ip ? settled(sh) : null, otx: settled(otx) };
    if (!d.ab && !d.gn && !d.sh && !d.otx) throw d.abErr || new HttpErr(0, t('No intelligence source returned data'));
    this.score(d);
    return d;
  },
  score(d) {
    const sc = d.ab?.abuseConfidenceScore, gnMal = /malicious/i.test(d.gn?.classification || ''), pulses = d.otx?.pulse_info?.count || 0;
    d.score = sc; d.pulses = pulses;
    d.verdict = (sc >= 75 || gnMal) ? 'mal' : (sc >= 25 || pulses >= 3 || d.ab?.isTor || (d.sh?.vulns || []).length >= 3) ? 'sus' : (sc != null || d.gn || d.sh) ? 'cln' : 'unk';
    if (d.gn?.riot && d.verdict !== 'mal') d.verdict = 'cln';
    d.signal = [sc != null ? t('Abuse {s}%', { s: sc }) : '', d.gn ? 'GreyNoise ' + (d.gn.riot ? 'RIOT' : d.gn.classification || '—') : '', pulses ? pulses + ' OTX' : '', d.sh?.ports?.length ? d.sh.ports.length + ' ' + t('ports') : ''].filter(Boolean).join(' · ');
    d.label = d.ab?.isp || '';
  },
  model(d) {
    const ab = d.ab || {}, sc = d.score;
    const cc = ab.countryCode || d.otx?.country_code;
    return {
      kind: 'ip', value: d.value, mono: true, title: d.value,
      ring: sc != null ? ring(sc, 100, d.verdict, sc, '/ 100') : ring(0, 0, d.verdict, '—', t('no score')),
      ringCap: t('Abuse confidence'),
      banner: sc != null ? { c: d.verdict, t: sc ? t('AbuseIPDB confidence {s}% from {r} reports by {u} users', { s: sc, r: fmtN(ab.totalReports || 0), u: fmtN(ab.numDistinctUsers || 0) }) : t('No abuse reports for this IP address') } : { c: d.verdict, t: t('AbuseIPDB returned no data') },
      sub: [cc ? flag(cc) + ' ' + esc(ab.countryName || d.otx?.country_name || cc) : '', esc(ab.isp || d.otx?.asn || ''), esc(ab.usageType || ''), isPrivateIP(d.value) ? esc(t('Private address')) : ''].filter(Boolean).join(' · '),
      tags: [ab.isTor && { t: 'Tor exit node', c: 'mal' }, ab.isWhitelisted && { t: t('Allow-listed'), c: 'cln' }, d.gn?.riot && { t: 'GreyNoise RIOT: ' + (d.gn.name || t('benign service')), c: 'cln' }, d.gn?.classification && !d.gn.riot && { t: 'GreyNoise: ' + d.gn.classification, c: d.gn.classification === 'malicious' ? 'mal' : '' }, d.gn?.noise && { t: t('Internet scanner'), c: 'sus' }, ...(d.sh?.tags || []), d.sh?.vulns?.length && { t: d.sh.vulns.length + ' CVEs', c: 'sus' }],
      meta: [['Reports', ab.totalReports != null ? fmtN(ab.totalReports) : '—'], ['Last reported', ab.lastReportedAt ? ago(ab.lastReportedAt) : '—'], ['Domain', ab.domain || '—']],
      tabs: [{ id: 'detection', label: 'Detection' }, { id: 'details', label: 'Details' }, { id: 'reports', label: 'Reports', n: ab.totalReports || '' }, { id: 'response', label: 'Response' }],
      render: tab => this.tab(tab, d),
    };
  },
  tab(tab, d) {
    const ab = d.ab || {};
    if (tab === 'response') return responseTab(d);
    if (tab === 'reports') {
      const reps = ab.reports || [];
      if (!reps.length) return emptyState(t('No reports'), esc(t('AbuseIPDB has no recent reports for this address.')), I.check);
      return card('Recent abuse reports', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Reported'))}</th><th>${esc(t('Categories'))}</th><th>${esc(t('Comment'))}</th><th>${esc(t('Reporter'))}</th></tr></thead><tbody>${reps.slice(0, 60).map(r => `<tr><td style="white-space:nowrap" class="muted">${esc(ago(r.reportedAt))}</td><td>${tagsHTML((r.categories || []).map(c => ABUSE_CATEGORIES[c] || 'Cat ' + c))}</td><td class="wrap" style="max-width:480px;font-size:12.5px">${esc((r.comment || '').slice(0, 400))}</td><td class="muted">${esc(flag(r.reporterCountryCode))} ${esc(r.reporterCountryCode || '')}</td></tr>`).join('')}</tbody></table></div>`, '', reps.length);
    }
    if (tab === 'details') {
      const sh = d.sh;
      return `<div class="stack">
        ${cardB('Network information', kv([['IP address', d.value, 'mono'], ['Version', 'IPv' + (ab.ipVersion || (d.value.includes(':') ? 6 : 4))], ['Country', ab.countryCode ? flag(ab.countryCode) + ' ' + (ab.countryName || ab.countryCode) : d.otx?.country_name], ['ISP', ab.isp], ['ASN', d.otx?.asn], ['Usage type', ab.usageType], ['Domain', ab.domain], ['Hostnames', (ab.hostnames || []).concat(sh?.hostnames || []).filter((x, i, a) => a.indexOf(x) === i).join(', ')], ['Public', ab.isPublic == null ? '' : ab.isPublic ? t('Yes') : t('No')], ['Tor exit node', ab.isTor == null ? '' : ab.isTor ? t('Yes') : t('No')]]))}
        ${sh ? card('Exposed services (Shodan InternetDB)', `<div class="card-b">${kv([['Open ports', sh.ports?.length ? `<div class="tags" style="margin:0">${sh.ports.map(p => `<span class="tag acc mono">${esc(p)}</span>`).join('')}</div>` : t('None seen'), 'html'], ['Software (CPE)', (sh.cpes || []).join(', ')], ['Tags', (sh.tags || []).join(', ')], ['Vulnerabilities', sh.vulns?.length ? sh.vulns.slice(0, 40).map(c => `<a href="https://nvd.nist.gov/vuln/detail/${esc(c)}" target="_blank" rel="noopener noreferrer">${esc(c)}</a>`).join(', ') : '', 'html']])}</div>`) : ''}
        ${d.gn ? cardB('GreyNoise', kv([['Classification', d.gn.classification], ['Name', d.gn.name], ['Internet noise', d.gn.noise ? t('Yes — scans the internet') : t('No')], ['Known benign service (RIOT)', d.gn.riot ? t('Yes') : t('No')], ['Last seen', d.gn.last_seen], ['Message', d.gn.message]]), safeUrl(d.gn.link) ? `<a class="btn sm" href="${esc(safeUrl(d.gn.link))}" target="_blank" rel="noopener noreferrer">${I.ext}${esc(t('Open'))}</a>` : '') : ''}
        ${otxCard(d.otx)}${pivotCard('ip', d.value)}</div>`;
    }
    // detection: per-source verdict list + abuse category chart
    const src = [];
    const sc = d.score;
    if (d.ab) src.push(['AbuseIPDB', sc >= 75 ? 'mal' : sc >= 25 ? 'sus' : 'cln', t('{s}% confidence · {r} reports', { s: sc, r: fmtN(ab.totalReports || 0) })]);
    else src.push(['AbuseIPDB', 'unk', d.abErr?.message || t('Unavailable')]);
    if (d.gn) src.push(['GreyNoise', /malicious/.test(d.gn.classification) ? 'mal' : d.gn.riot || d.gn.classification === 'benign' ? 'cln' : d.gn.noise ? 'sus' : 'unk', d.gn.riot ? t('Known benign service') + (d.gn.name ? ' — ' + d.gn.name : '') : (d.gn.classification || t('Not observed scanning'))]);
    else src.push(['GreyNoise', 'unk', t('Not observed')]);
    src.push(['Shodan InternetDB', d.sh ? ((d.sh.vulns || []).length ? 'sus' : 'cln') : 'unk', d.sh ? t('{p} open ports · {v} CVEs', { p: (d.sh.ports || []).length, v: (d.sh.vulns || []).length }) : t('No exposure data')]);
    src.push(['AlienVault OTX', d.pulses >= 3 ? 'sus' : d.pulses ? 'sus' : d.otx ? 'cln' : 'unk', d.otx ? t('{n} pulses', { n: d.pulses }) : t('Unavailable')]);
    const cats = {};
    (ab.reports || []).forEach(r => (r.categories || []).forEach(c => { const n = ABUSE_CATEGORIES[c] || 'Cat ' + c; cats[n] = (cats[n] || 0) + 1; }));
    const catE = Object.entries(cats).sort((a, b) => b[1] - a[1]).slice(0, 10);
    return `<div class="stack">
      ${card('Source verdicts', `<div class="eng-grid">${src.map(([n, v, txt]) => `<div class="eng"><div class="n">${esc(n)}</div><div class="r ${v}">${v === 'cln' ? I.check : v === 'unk' ? I.minus : I.alert}<span title="${esc(txt)}">${esc(txt)}</span></div></div>`).join('')}</div>`)}
      ${catE.length ? cardB('Reported abuse categories', barList(catE, 'mal')) : ''}</div>`;
  },
  explain(d) {
    const ab = d.ab || {}, out = [];
    if (d.ab) out.push(t('<b>AbuseIPDB:</b> {s}% abuse confidence from {r} reports in the last 90 days.', { s: d.score, r: fmtN(ab.totalReports || 0) }) + (ab.isTor ? ' ' + t('It is a Tor exit node, so traffic from it is anonymised.') : ''));
    if (d.gn) out.push(d.gn.riot ? t('<b>GreyNoise:</b> a known benign service ({n}) — usually safe to ignore.', { n: esc(d.gn.name || '—') }) : d.gn.noise ? t('<b>GreyNoise:</b> scans the internet ({c}). Hits from it are often opportunistic, not targeted.', { c: esc(d.gn.classification || '—') }) : t('<b>GreyNoise:</b> not seen mass-scanning. Traffic from it is more likely to be targeted.'));
    if (d.sh) out.push(t('<b>Exposure:</b> {p} open ports{v}.', { p: (d.sh.ports || []).length, v: (d.sh.vulns || []).length ? ', ' + t('{n} known vulnerabilities', { n: d.sh.vulns.length }) : '' }));
    if (d.pulses) out.push(t('<b>Threat intel:</b> referenced in {n} AlienVault OTX pulses.', { n: d.pulses }));
    return out;
  },
  actions(d) {
    const ip = esc(d.value);
    if (d.verdict === 'mal') return [
      ['Critical', 'Block at the perimeter', t('Add {ip} to the firewall, proxy and EDR network blocklists.', { ip })],
      ['High', 'Find internal hosts that talked to it', t('Run the rules below over the last 30 days of firewall, proxy and EDR logs.')],
      ['High', 'Investigate those hosts', t('Any host that connected out to this address should be triaged for compromise.')]];
    if (d.verdict === 'sus') return [
      ['High', 'Review related traffic', t('Search your logs for {ip} and check what systems and accounts were involved.', { ip })],
      ['Medium', 'Consider a temporary block', t('If the traffic is unexpected for your business, block it while you investigate.')]];
    return [['Low', 'No action required', t('Nothing indicates this address is malicious. Re-check if it appears in new alerts.')]];
  },
};

/* ═════════════════════ DOMAIN ═════════════════════ */
function rdapSummary(j) {
  if (!j) return null;
  const ev = k => (j.events || []).find(e => e.eventAction === k)?.eventDate;
  const reg = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
  const regName = reg?.vcardArray?.[1]?.find(x => x[0] === 'fn')?.[3] || reg?.handle;
  return { created: ev('registration'), expires: ev('expiration'), updated: ev('last changed') || ev('last update of RDAP database'), registrar: regName, status: (j.status || []).join(', '), ns: (j.nameservers || []).map(n => (n.ldhName || '').toLowerCase()).filter(Boolean) };
}
VIEWS.domain = {
  async load(dm) {
    const [vt, rd, otx] = await Promise.allSettled([
      api('/vt-domain/' + encodeURIComponent(dm)),
      getJSON('https://rdap.org/domain/' + encodeURIComponent(dm)),
      getJSON(OTX + '/domain/' + encodeURIComponent(dm) + '/general'),
    ]);
    const d = { kind: 'domain', value: dm, vt: settled(vt), vtErr: failed(vt), rdap: rdapSummary(settled(rd)), otx: settled(otx) };
    if (!d.vt && !d.rdap && !d.otx) throw d.vtErr || new HttpErr(0, t('No intelligence source returned data'));
    d.a = d.vt?.data?.attributes || null;
    this.score(d);
    return d;
  },
  score(d) {
    const s = d.a?.last_analysis_stats || {};
    d.mal = s.malicious || 0; d.susp = s.suspicious || 0;
    d.total = (s.malicious || 0) + (s.suspicious || 0) + (s.harmless || 0) + (s.undetected || 0);
    const created = d.rdap?.created || (d.a?.creation_date ? fromUnix(d.a.creation_date) : null);
    d.created = created; d.age = daysSince(created);
    d.pulses = d.otx?.pulse_info?.count || 0;
    d.verdict = d.mal >= 2 ? 'mal' : (d.mal >= 1 || d.susp >= 2 || (d.age != null && d.age < 30) || d.pulses >= 5) ? 'sus' : d.total ? 'cln' : 'unk';
    d.signal = [d.a ? t('{m}/{t} vendors', { m: d.mal, t: d.total }) : '', d.age != null ? t('{d} days old', { d: fmtN(d.age) }) : '', d.pulses ? d.pulses + ' OTX' : ''].filter(Boolean).join(' · ');
    d.label = uniq(Object.values(d.a?.categories || {})).slice(0, 2).join(', ');
  },
  model(d) {
    const a = d.a || {};
    const cats = uniq(Object.values(a.categories || {})).slice(0, 4);
    return {
      kind: 'domain', value: d.value, title: d.value,
      ring: d.a ? ring(d.mal, d.total, d.verdict, d.mal, '/ ' + d.total) : ring(0, 0, d.verdict, '?', t('no data')),
      ringCap: a.reputation != null ? t('Community score') + ': ' + a.reputation : t('Detections'),
      banner: d.a ? (d.mal ? { c: d.verdict, t: t('{m}/{t} security vendors flagged this domain as malicious', { m: d.mal, t: d.total }) } : { c: d.verdict === 'sus' ? 'sus' : 'cln', t: d.verdict === 'sus' ? t('No vendor flags it, but other signals are suspicious') : t('No security vendors flagged this domain as malicious') }) : { c: 'unk', t: t('No VirusTotal data for this domain') },
      sub: [d.rdap?.registrar || a.registrar ? esc(t('Registrar')) + ': ' + esc(d.rdap?.registrar || a.registrar) : '', d.created ? esc(t('Created')) + ' ' + esc(fmtDate(d.created).slice(0, 10)) : ''].filter(Boolean).join(' · '),
      tags: [d.age != null && d.age < 30 && { t: t('Newly registered ({d} days)', { d: d.age }), c: 'mal' }, d.age != null && d.age >= 30 && d.age < 180 && { t: t('Young domain ({d} days)', { d: d.age }), c: 'sus' }, ...cats.map(c => ({ t: c, c: /malic|phish|spam|malware|suspicious/i.test(c) ? 'mal' : '' })), ...(a.tags || []).slice(0, 4)],
      meta: [['Domain age', d.age != null ? t('{d} days', { d: fmtN(d.age) }) : '—'], ['Expires', d.rdap?.expires ? fmtDate(d.rdap.expires).slice(0, 10) : '—'], ['Last analysis', a.last_analysis_date ? ago(fromUnix(a.last_analysis_date)) : '—']],
      tabs: [{ id: 'detection', label: 'Detection', n: d.a ? d.mal : '', nc: d.mal ? 'mal' : '' }, { id: 'details', label: 'Details' }, { id: 'intel', label: 'Intel', n: d.pulses || '' }, { id: 'response', label: 'Response' }],
      render: tab => this.tab(tab, d),
    };
  },
  tab(tab, d) {
    const a = d.a || {};
    if (tab === 'response') return responseTab(d);
    if (tab === 'intel') return `<div class="stack">${otxCard(d.otx) || cardB('AlienVault OTX', `<span class="note">${esc(t('No OTX data returned.'))}</span>`)}${pivotCard('domain', d.value)}</div>`;
    if (tab === 'details') {
      const dns = a.last_dns_records || [];
      const cert = a.last_https_certificate;
      const ranks = Object.entries(a.popularity_ranks || {});
      return `<div class="stack">
        ${cardB('Registration', kv([['Registrar', d.rdap?.registrar || a.registrar], ['Created', d.created ? fmtDate(d.created) : ''], ['Updated', d.rdap?.updated ? fmtDate(d.rdap.updated) : ''], ['Expires', d.rdap?.expires ? fmtDate(d.rdap.expires) : ''], ['Status', d.rdap?.status], ['Name servers', (d.rdap?.ns || []).join(', ')]]) || `<span class="note">${esc(t('Registration data unavailable (RDAP).'))}</span>`)}
        ${dns.length ? card('DNS records', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Type'))}</th><th>${esc(t('Value'))}</th><th>TTL</th><th></th></tr></thead><tbody>${dns.map(r => `<tr><td><span class="pill">${esc(r.type)}</span></td><td class="mono wrap" style="font-size:12.5px">${esc(r.value)}</td><td class="muted">${esc(r.ttl)}</td><td>${r.type === 'A' || r.type === 'AAAA' ? `<a href="${routeFor('ip', r.value)}">${esc(t('Look up'))}</a>` : ''}</td></tr>`).join('')}</tbody></table></div>`, '', dns.length) : ''}
        ${cert ? cardB('HTTPS certificate', kv([['Subject', cert.subject?.CN], ['Issuer', [cert.issuer?.O, cert.issuer?.CN].filter(Boolean).join(' — ')], ['Valid from', cert.validity?.not_before], ['Valid until', cert.validity?.not_after], ['Alternative names', (cert.extensions?.subject_alternative_name || []).slice(0, 20).join(', ')], ['Thumbprint (SHA-256)', cert.thumbprint_sha256, 'mono']])) : ''}
        ${ranks.length ? cardB('Popularity ranks', kv(ranks.map(([k, v]) => [k, '#' + fmtN(v.rank)]))) : ''}
        ${a.whois ? card('WHOIS', `<details class="more" style="border:0"><summary>${esc(t('Show raw WHOIS'))}</summary><div class="card-b" style="padding-top:0"><pre class="code">${esc(a.whois)}</pre></div></details>`) : ''}</div>`;
    }
    if (!d.a) return emptyState(t('No VirusTotal data'), esc(t('VirusTotal returned no analysis for this domain. Check the Details and Intel tabs for registration and threat-intel data.')));
    return `<div class="stack">${enginesCard(a.last_analysis_results, 'domain')}</div>`;
  },
  explain(d) {
    const out = [];
    if (d.a) out.push(t('<b>Reputation engines:</b> {m} of {t} vendors flag this domain.', { m: d.mal, t: d.total }));
    if (d.age != null) out.push(d.age < 30 ? t('<b>Registration:</b> registered only {d} days ago. Most phishing and malware domains are used within their first month.', { d: d.age }) : t('<b>Registration:</b> registered {d} days ago.', { d: fmtN(d.age) }));
    if (d.pulses) out.push(t('<b>Threat intel:</b> referenced in {n} AlienVault OTX pulses.', { n: d.pulses }));
    if (d.label) out.push(t('<b>Categories:</b> {c}.', { c: esc(d.label) }));
    return out;
  },
  actions(d) {
    const dm = esc(d.value);
    if (d.verdict === 'mal') return [
      ['Critical', 'Block the domain', t('Sinkhole {d} in DNS and block it at the web proxy and email gateway.', { d: dm })],
      ['High', 'Find who visited it', t('Run the DNS and proxy rules below to list users and hosts that resolved or browsed it.')],
      ['High', 'Search email', t('Look for messages containing links to this domain and pull them from mailboxes.')]];
    if (d.verdict === 'sus') return [
      ['High', 'Review DNS and proxy logs', t('Check which users reached {d} and whether anything was downloaded.', { d: dm })],
      ['Medium', 'Watch new registrations', t('Treat recently registered domains with caution until they build reputation.')]];
    return [['Low', 'No action required', t('Nothing indicates this domain is malicious.')]];
  },
};

/* ═════════════════════ URL ═════════════════════ */
VIEWS.url = {
  async load(u) {
    let host = ''; try { host = new URL(u).hostname.toLowerCase(); } catch (e) { /* invalid */ }
    const [vt, uh] = await Promise.allSettled([api('/vt-url/' + encodeURIComponent(u)), api('/urlhaus/' + encodeURIComponent(u))]);
    const d = { kind: 'url', value: u, host, vt: settled(vt), vtErr: failed(vt), uh: settled(uh)?.query_status === 'ok' ? settled(uh) : null, us: null };
    if (!d.vt && !d.uh && d.vtErr && d.vtErr.status !== 404) throw d.vtErr;
    d.a = d.vt?.data?.attributes || null;
    this.score(d);
    return d;
  },
  score(d) {
    const s = d.a?.last_analysis_stats || {};
    d.mal = s.malicious || 0; d.susp = s.suspicious || 0;
    d.total = (s.malicious || 0) + (s.suspicious || 0) + (s.harmless || 0) + (s.undetected || 0);
    d.verdict = (d.mal >= 2 || d.uh || d.us?.mal) ? 'mal' : (d.mal >= 1 || d.susp >= 1) ? 'sus' : d.total ? 'cln' : 'unk';
    d.label = d.uh?.threat || (d.a?.threat_names || [])[0] || '';
    d.signal = [d.a ? t('{m}/{t} vendors', { m: d.mal, t: d.total }) : t('Not in VirusTotal'), d.uh ? 'URLhaus: ' + (d.uh.threat || t('listed')) : ''].filter(Boolean).join(' · ');
  },
  model(d) {
    const a = d.a || {};
    return {
      kind: 'url', value: d.value, mono: true, title: d.value,
      ring: d.a ? ring(d.mal, d.total, d.verdict, d.mal, '/ ' + d.total) : ring(0, 0, d.uh ? 'mal' : 'unk', d.uh ? '!' : '?', t('no data')),
      ringCap: t('Detections'),
      banner: d.a ? (d.mal ? { c: d.verdict, t: t('{m}/{t} security vendors flagged this URL as malicious', { m: d.mal, t: d.total }) } : { c: d.uh ? 'mal' : 'cln', t: d.uh ? t('Listed in URLhaus as {s}', { s: d.uh.threat || t('malicious') }) : t('No security vendors flagged this URL as malicious') }) : d.uh ? { c: 'mal', t: t('Listed in URLhaus as {s}', { s: d.uh.threat || t('malicious') }) } : { c: 'unk', t: t('VirusTotal has not analysed this URL yet') },
      sub: [d.host ? `<a href="${routeFor('domain', d.host)}">${esc(d.host)}</a>` : '', a.title ? esc(a.title) : '', a.last_http_response_code ? 'HTTP ' + esc(a.last_http_response_code) : ''].filter(Boolean).join(' · '),
      tags: [d.uh && { t: 'URLhaus: ' + (d.uh.url_status || 'listed'), c: 'mal' }, ...(d.uh?.tags || []).slice(0, 4), ...uniq(Object.values(a.categories || {})).slice(0, 3), ...(a.tags || []).slice(0, 3)],
      meta: [['Last analysis', a.last_analysis_date ? ago(fromUnix(a.last_analysis_date)) : '—'], ['First seen', a.first_submission_date ? fmtDate(fromUnix(a.first_submission_date)).slice(0, 10) : d.uh?.date_added?.slice(0, 10) || '—']],
      tabs: [{ id: 'detection', label: 'Detection', n: d.a ? d.mal : '', nc: d.mal ? 'mal' : '' }, { id: 'details', label: 'Details' }, { id: 'scan', label: 'Live scan', n: d.us?.state === 'done' ? '✓' : '' }, { id: 'response', label: 'Response' }],
      render: tab => this.tab(tab, d),
    };
  },
  tab(tab, d) {
    const a = d.a || {};
    if (tab === 'response') return responseTab(d);
    if (tab === 'scan') return `<div id="us-card">${this.scanCard(d)}</div>`;
    if (tab === 'details') {
      const hdr = Object.entries(a.last_http_response_headers || {});
      return `<div class="stack">
        ${cardB('HTTP response', kv([['Final URL', a.last_final_url, 'mono'], ['Page title', a.title], ['Status code', a.last_http_response_code], ['Content length', a.last_http_response_content_length ? fmtSize(a.last_http_response_content_length) : ''], ['Content SHA-256', a.last_http_response_content_sha256, 'mono'], ['Redirect chain', (a.redirection_chain || []).join(' → ')], ['First submission', a.first_submission_date ? fmtDate(fromUnix(a.first_submission_date)) : ''], ['Times submitted', a.times_submitted]]) || `<span class="note">${esc(t('No HTTP data from VirusTotal.'))}</span>`)}
        ${hdr.length ? card('Response headers', `<details class="more" style="border:0"><summary>${esc(t('Show headers'))} (${hdr.length})</summary><div class="card-b" style="padding-top:0">${kv(hdr.map(([k, v]) => [k, String(v)]))}</div></details>`) : ''}
        ${d.uh ? card('URLhaus', `<div class="card-b">${kv([['Threat', d.uh.threat], ['Status', d.uh.url_status], ['Date added', d.uh.date_added], ['Tags', (d.uh.tags || []).join(', ')], ['Reporter', d.uh.reporter]])}</div>${(d.uh.payloads || []).length ? `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Payload'))}</th><th>${esc(t('Type'))}</th><th>${esc(t('Signature'))}</th></tr></thead><tbody>${d.uh.payloads.slice(0, 10).map(p => `<tr><td class="mono wrap" style="font-size:12px"><a href="${routeFor('file', p.response_sha256)}">${esc(p.filename || p.response_sha256)}</a></td><td>${esc(p.file_type)}</td><td>${esc(p.signature || '—')}</td></tr>`).join('')}</tbody></table></div>` : ''}`) : ''}
        ${d.host ? cardB('Host', `<a class="btn sm" href="${routeFor('domain', d.host)}">${I.globe}${esc(t('Investigate {h}', { h: d.host }))}</a>`) : ''}
        ${pivotCard('url', d.value)}</div>`;
    }
    if (!d.a) return emptyState(t('No VirusTotal analysis'), esc(t('VirusTotal has not scanned this URL. Use the Live scan tab to have urlscan.io visit it safely.')));
    return `<div class="stack">${enginesCard(a.last_analysis_results, 'url')}</div>`;
  },
  scanCard(d) {
    const us = d.us;
    if (!us) return cardB('Live scan with urlscan.io', `<p style="margin-bottom:12px">${esc(t('urlscan.io visits the page from its own servers, takes a screenshot and records every request — your network never touches it. The scan is submitted as unlisted.'))}</p><button class="btn pri" data-act="urlscan">${I.play}${esc(t('Start live scan'))}</button>`);
    if (us.state === 'pending') return cardB('Live scan with urlscan.io', `<div style="display:flex;gap:10px;align-items:center"><span class="spin sm"></span>${esc(t('Scanning… this usually takes 20–60 seconds.'))}</div>`);
    if (us.state === 'error') return cardB('Live scan with urlscan.io', `<div class="callout mal">${I.alert}<span>${esc(us.err)}</span></div><div style="margin-top:12px"><button class="btn" data-act="urlscan">${esc(t('Try again'))}</button></div>`);
    const okId = /^[0-9a-f-]{36}$/i.test(us.uuid);
    return cardB('Live scan with urlscan.io', `<div class="grid2"><div>${kv([['Verdict', vPill(us.mal ? 'mal' : us.score > 0 ? 'sus' : 'cln'), 'html'], ['Score', us.score], ['Page', us.page?.url, 'mono'], ['Server IP', us.page?.ip ? `<a href="${routeFor('ip', us.page.ip)}">${esc(us.page.ip)}</a>` : '', 'html'], ['Country', us.page?.country], ['Server', us.page?.server], ['Brands targeted', (us.brands || []).join(', ')]])}${okId ? `<div style="margin-top:12px"><a class="btn sm" href="https://urlscan.io/result/${esc(us.uuid)}/" target="_blank" rel="noopener noreferrer">${I.ext}${esc(t('Full urlscan report'))}</a></div>` : ''}</div><div>${okId ? `<img class="shot" alt="${esc(t('Page screenshot'))}" src="https://urlscan.io/screenshots/${esc(us.uuid)}.png" loading="lazy">` : ''}</div></div>`);
  },
  async urlscan(d) {
    if (!confirm(t('urlscan.io will visit this URL from its own servers (unlisted scan). Continue?'))) return;
    d.us = { state: 'pending' }; App.refreshPart('#us-card', () => this.scanCard(d));
    try {
      const r = await fetch(WORKER + '/urlscan/submit', { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' }, await Turnstile.headers()), body: JSON.stringify({ url: d.value }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !/^[0-9a-f-]{36}$/i.test(j.uuid || '')) throw new Error(String(j.error || j.message || 'HTTP ' + r.status).slice(0, 200));
      d.us = { state: 'pending', uuid: j.uuid };
      Case.log('urlscan submitted: ' + d.value);
      for (let i = 0; i < 16; i++) {
        await sleep(6000);
        const rr = await fetch(WORKER + '/urlscan/result/' + j.uuid);
        if (rr.status === 404) continue;
        if (!rr.ok) throw new Error('HTTP ' + rr.status);
        const res = await rr.json(), v = res.verdicts?.overall || {};
        d.us = { state: 'done', uuid: j.uuid, score: v.score || 0, mal: !!v.malicious, brands: (v.brands || []).map(b => b.name || b), page: res.page || {} };
        this.score(d); Case.upsert({ kind: 'url', value: d.value, verdict: d.verdict, signal: d.signal + ' · urlscan ' + d.us.score, label: d.label, source: 'lookup' });
        App.render(); return;
      }
      throw new Error(t('urlscan is still processing — open the report link later.'));
    } catch (e) { d.us = { state: 'error', err: e.message, uuid: d.us?.uuid }; App.refreshPart('#us-card', () => this.scanCard(d)); }
  },
  explain(d) {
    const out = [];
    if (d.a) out.push(t('<b>Reputation engines:</b> {m} of {t} vendors flag this URL.', { m: d.mal, t: d.total }));
    if (d.uh) out.push(t('<b>URLhaus:</b> listed as a malware distribution URL ({s}, status {st}).', { s: esc(d.uh.threat || '—'), st: esc(d.uh.url_status || '—') }));
    if (d.us?.state === 'done') out.push(t('<b>Live scan:</b> urlscan.io scored it {s}{m}.', { s: d.us.score, m: d.us.mal ? ' ' + t('and marked it malicious') : '' }) + (d.us.brands?.length ? ' ' + t('It imitates: {b}.', { b: esc(d.us.brands.join(', ')) }) : ''));
    if (d.a?.title) out.push(t('<b>Page title:</b> “{t}”.', { t: esc(d.a.title) }));
    return out;
  },
  actions(d) {
    if (d.verdict === 'mal') return [
      ['Critical', 'Block the URL and host', t('Block the URL and {h} at the web proxy and email gateway.', { h: esc(d.host || '—') })],
      ['High', 'Pull matching emails', t('Search the mail gateway for messages containing this link and remove them.')],
      ['High', 'Reset credentials of users who clicked', t('If the page is phishing, reset passwords and revoke sessions for anyone who visited it.')]];
    if (d.verdict === 'sus' || d.verdict === 'unk') return [
      ['High', 'Run a live scan', t('Open the Live scan tab to see the page without visiting it yourself.')],
      ['Medium', 'Check who visited it', t('Search proxy logs for the URL and its host.')]];
    return [['Low', 'No action required', t('Nothing indicates this URL is malicious.')]];
  },
};

/* ═════════════════════ Sandbox (Triage / ANY.RUN) ═════════════════════ */
const Sandbox = {
  engine: 'triage', run: null, // run = {hash, state, pct, phase, taskId, err}
  forHash(h, a) {
    const ids = uniq([h, a?.sha256, a?.sha1, a?.md5]);
    return Case.d.sandbox.find(s => ids.includes(s.hash)) || null;
  },
  normalize(engine, raw) {
    const d = raw || {};
    if (engine === 'triage') {
      return {
        score: d.triage_score ?? d.score ?? null, families: d.triage_families || d.families || [], url: safeUrl(d.triage_url),
        processes: (d.process_list || []).map(p => ({ name: p.name || 'unknown', pid: p.pid || '', parent: p.parent || '' })),
        network: (d.network_connections || []).map(n => ({ ip: n.ip || '', host: n.host || '', port: n.port || '', proto: n.protocol || 'TCP' })).filter(n => n.ip || n.host),
        files: (d.files_created || d.dropped_files || []).map(f => ({ name: f.name || f.path || 'unknown', size: f.size || 0 })),
        techniques: (d.attack_techniques || []).map(x => ({ id: x.id || x.technique_id || '', name: x.name || '' })).filter(x => x.id || x.name),
        shots: (d.screenshots || []).map(s => safeUrl(s.url || s)).filter(Boolean),
      };
    }
    const rp = d.processes || d.process_list || d.processList || [];
    const rn = d.network || d.network_connections || d.connections || [];
    const rf = d.modified_files || d.dropped_files || d.files_created || d.files || [];
    const rs = d.signatures || d.attack_techniques || d.mitre || [];
    const ss = d.content?.screenshots || d.screenshots || [];
    return {
      score: d.scores?.verdict?.score != null ? Math.round(d.scores.verdict.score / 10) : (d.score ?? null), families: d.tags || d.malware_families || [], url: safeUrl(d.permanentUrl || d.url),
      processes: rp.map(p => ({ name: p.name || p.image || p.fileName || 'unknown', pid: p.pid || '', parent: p.parentName || p.ppid || '' })),
      network: rn.map(n => ({ ip: n.ip || n.dst_ip || '', host: n.host || n.domain || n.hostname || '', port: n.port || n.dst_port || '', proto: n.protocol || n.proto || 'TCP' })).filter(n => n.ip || n.host),
      files: rf.map(f => ({ name: f.name || f.fileName || f.path || 'unknown', size: f.size || 0 })),
      techniques: rs.map(s => ({ id: s.mitre_attack || s.technique_id || s.id || (s.tags || []).find?.(x => /^T\d{4}/.test(x)) || '', name: s.name || s.title || '' })).filter(x => x.id || x.name),
      shots: ss.map(s => safeUrl(s.url || s.src || s)).filter(Boolean),
    };
  },
  panel(d) {
    const sb = d.sb, run = this.run && this.run.hash === d.value ? this.run : null;
    const loc = Local.file && [Local.file.sha256, Local.file.sha1].includes(d.value) ? Local.file : null;
    const engSeg = `<div class="seg-sm" role="group" aria-label="${esc(t('Sandbox engine'))}"><button data-act="sb-engine" data-e="triage" class="${this.engine === 'triage' ? 'on' : ''}">Triage</button><button data-act="sb-engine" data-e="anyrun" class="${this.engine === 'anyrun' ? 'on' : ''}">ANY.RUN</button></div>`;
    let ctrl;
    if (run && (run.state === 'running' || run.state === 'uploading')) {
      ctrl = `<div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:8px"><span>${esc(run.phase)}</span><span class="muted mono">${esc(run.taskId || '')}</span></div><div class="progress"><i style="width:${run.pct}%"></i></div>`;
    } else {
      ctrl = `<div class="btn-row" style="justify-content:space-between">${engSeg}
        <div class="btn-row">${loc ? `<span class="note">${esc(loc.name)} · ${esc(fmtSize(loc.size))}</span><button class="btn pri" data-act="sb-run">${I.play}${esc(t('Detonate sample'))}</button>` : `<label class="btn pri" style="cursor:pointer">${I.upload}${esc(t('Choose sample to detonate'))}<input type="file" class="hide" data-in="sb-file"></label>`}</div></div>
        <details class="more" style="margin:14px -18px -16px"><summary>${esc(t('Load an existing task by ID'))}</summary><div class="card-b" style="padding-top:0;display:flex;gap:8px"><input class="field mono" id="sb-task" placeholder="${esc(t('Task ID'))}" style="flex:1"><button class="btn" data-act="sb-fetch">${esc(t('Load'))}</button></div></details>
        ${run?.state === 'error' ? `<div class="callout mal" style="margin-top:14px">${I.alert}<span>${esc(run.err)}</span></div>` : ''}`;
    }
    const head = cardB('Dynamic analysis (sandbox)', `<p class="note" style="margin-bottom:14px">${esc(t('Runs the sample in an isolated Windows VM and records processes, network traffic, dropped files and ATT&CK techniques. Submissions to Triage / ANY.RUN may be public — never upload customer or confidential files.'))}</p>${ctrl}`);
    return head + (sb ? this.results(sb) : '');
  },
  results(sb) {
    const order = ['Recon', 'Weaponize', 'Deliver', 'Exploit', 'Install', 'C2', 'Actions'];
    let cur = 3; if (sb.files.length) cur = 4; if (sb.network.length) cur = 5; if (sb.techniques.some(x => /^T14(85|86|90)/.test(x.id))) cur = 6;
    const alerts = [];
    sb.processes.forEach(p => { const n = p.name.toLowerCase(); if (/lsass|mimikatz/.test(n)) alerts.push(['mal', t('Credential access — {p}', { p: p.name })]); else if (/powershell|wscript|cscript|mshta|regsvr32|rundll32|certutil|bitsadmin/.test(n)) alerts.push(['sus', t('Living-off-the-land binary executed — {p}', { p: p.name })]); });
    if (sb.network.length) alerts.push(['mal', t('{n} outbound network connections (possible C2)', { n: sb.network.length })]);
    if (sb.files.length) alerts.push(['sus', t('{n} files written to disk', { n: sb.files.length })]);
    const scCls = sb.score >= 7 ? 'mal' : sb.score >= 4 ? 'sus' : 'cln';
    const abuse = ip => { const c = Cache['ip|' + ip]; return c ? `<span class="pill ${c.verdict}">${c.score != null ? c.score + '%' : vLabel(c.verdict)}</span>` : '<span class="muted">—</span>'; };
    return `
    <div class="grid4">
      <div class="card stat"><div class="n" style="color:var(--${scCls === 'mal' ? 'red' : scCls === 'sus' ? 'amber' : 'green'})">${esc(sb.score ?? '—')}<span class="muted" style="font-size:14px">/10</span></div><div class="l">${esc(t('Sandbox score'))} · ${esc(sb.engine === 'anyrun' ? 'ANY.RUN' : 'Triage')}</div></div>
      <div class="card stat"><div class="n">${sb.network.length}</div><div class="l">${esc(t('Network connections'))}</div></div>
      <div class="card stat"><div class="n">${sb.files.length}</div><div class="l">${esc(t('Dropped files'))}</div></div>
      <div class="card stat"><div class="n">${sb.techniques.length}</div><div class="l">${esc(t('ATT&CK techniques'))}</div></div>
    </div>
    ${cardB('Highlights', `${sb.families.length ? `<div class="tags" style="margin:0 0 12px">${sb.families.map(f => `<span class="tag mal">${esc(f)}</span>`).join('')}</div>` : ''}${alerts.length ? alerts.map(([c, m]) => `<div class="callout ${c}" style="margin-bottom:6px">${I.alert}<span>${esc(m)}</span></div>`).join('') : `<span class="note">${esc(t('No notable behaviour recorded.'))}</span>`}<div class="sect-t" style="margin-top:16px">${esc(t('Cyber kill chain'))}</div><div class="kc">${order.map((p, i) => `<div class="${i < cur ? 'past' : i === cur ? 'now' : ''}">${esc(t(p))}</div>`).join('')}</div>`, sb.url ? `<a class="btn sm" href="${esc(sb.url)}" target="_blank" rel="noopener noreferrer">${I.ext}${esc(t('Full sandbox report'))}</a>` : '')}
    ${sb.techniques.length ? cardB('MITRE ATT&CK techniques', `<div class="mitre">${sb.techniques.map(x => `<div class="mt"><b>${x.id ? `<a href="https://attack.mitre.org/techniques/${esc(x.id.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer">${esc(x.id)}</a>` : '—'}</b>${esc(x.name)}</div>`).join('')}</div>`, '', sb.techniques.length) : ''}
    ${sb.network.length ? card('Network activity', `<div class="tbl-wrap"><table class="t"><thead><tr><th>IP</th><th>${esc(t('Host'))}</th><th>${esc(t('Port'))}</th><th>${esc(t('Protocol'))}</th><th>${esc(t('Reputation'))}</th></tr></thead><tbody>${sb.network.map(n => `<tr><td class="mono">${n.ip ? `<a href="${routeFor('ip', n.ip)}">${esc(n.ip)}</a>` : '—'}</td><td class="wrap">${n.host ? `<a href="${routeFor('domain', n.host)}">${esc(n.host)}</a>` : '—'}</td><td>${esc(n.port || '—')}</td><td>${esc(n.proto)}</td><td>${n.ip ? abuse(n.ip) : ''}</td></tr>`).join('')}</tbody></table></div>`, `<button class="btn sm" data-act="sb-enrich">${esc(t('Check all IPs'))}</button>`, sb.network.length) : ''}
    ${sb.processes.length ? card('Processes', `<div class="card-b">${sb.processes.map((p, i) => { const bad = /lsass|mimikatz|powershell|cmd\.exe|wscript|cscript|regsvr32|rundll32|mshta|certutil/i.test(p.name); return `<div class="mono" style="font-size:12.5px;padding:4px 0 4px ${Math.min(i, 4) * 18}px">${i ? '└ ' : ''}<span style="color:${bad ? 'var(--red)' : 'inherit'};font-weight:${bad ? 600 : 400}">${esc(p.name)}</span> <span class="muted">${p.pid ? 'PID ' + esc(p.pid) : ''}</span></div>`; }).join('')}</div>`, '', sb.processes.length) : ''}
    ${sb.files.length ? card('Dropped files', `<div class="tbl-wrap"><table class="t"><tbody>${sb.files.slice(0, 60).map(f => `<tr><td class="mono wrap" style="font-size:12.5px">${esc(f.name)}</td><td class="muted" style="white-space:nowrap">${f.size ? esc(fmtSize(f.size)) : ''}</td></tr>`).join('')}</tbody></table></div>`, '', sb.files.length) : ''}
    ${sb.shots.length ? cardB('Screenshot', `<img class="shot" src="${esc(sb.shots[0])}" alt="${esc(t('Sandbox screenshot'))}" loading="lazy">`) : ''}`;
  },
  setRun(patch) { this.run = Object.assign(this.run || {}, patch); App.refreshSandbox(); },
  async submit(hash, file) {
    if (!file) { toast(t('Choose the sample file first')); return; }
    if (file.size > MAX_UPLOAD_BYTES) { toast(t('File too large — the limit is {n} MB', { n: MAX_UPLOAD_BYTES / 1048576 })); return; }
    if (!confirm(t('Sandbox submissions (Triage / ANY.RUN) may be PUBLIC or shared with the vendor. Do not upload customer or sensitive files. Continue?'))) return;
    this.run = { hash, state: 'uploading', pct: 5, phase: t('Uploading sample…'), taskId: null };
    App.refreshSandbox();
    try {
      const fd = new FormData(); fd.append('file', file);
      const r = await fetch(WORKER + '/sandbox/' + this.engine, { method: 'POST', headers: await Turnstile.headers(), body: fd });
      if (!r.ok) { let m = ''; try { const j = await r.json(); m = String(j.error || j.message || '').slice(0, 200); } catch (e) { /* ignore */ } throw new Error(t('Submission failed') + ' (HTTP ' + r.status + ')' + (m ? ': ' + m : '')); }
      const j = await r.json();
      const id = j?.data?.taskid || j?.data?.taskId || j?.data?.id || j?.taskid || j?.taskId || j?.id || null;
      if (!id) { if (j?.data?.status === 'completed') return this.finish(hash, this.engine, null, j.data); throw new Error(t('The sandbox did not return a task ID')); }
      Case.log('sandbox submitted (' + this.engine + '): ' + file.name + ' task ' + id);
      this.poll(hash, this.engine, id);
    } catch (e) { this.setRun({ state: 'error', err: e.message }); }
  },
  async poll(hash, engine, id) {
    const MAX = 60, label = engine === 'triage' ? 'Triage' : 'ANY.RUN';
    this.run = { hash, state: 'running', pct: 15, phase: t('{e} is running the sample…', { e: label }), taskId: id };
    App.refreshSandbox();
    for (let i = 1; i <= MAX; i++) {
      await sleep(8000);
      if (!this.run || this.run.taskId !== id) return;
      this.setRun({ pct: Math.min(15 + Math.round(i / MAX * 80), 95), phase: t('{e} is running the sample… ({i}/{n})', { e: label, i, n: MAX }) });
      try {
        const r = await fetch(WORKER + '/result/' + engine + '/' + encodeURIComponent(id));
        if (r.status === 404 || r.status === 202) continue;
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const res = await r.json();
        const st = String(res?.data?.status || res?.data?.state || res?.status || '').toLowerCase();
        if (st === 'completed' || st === 'reported' || st === 'done') return this.finish(hash, engine, id, res.data || res);
        if (st === 'failed') throw new Error(t('The sandbox task failed'));
      } catch (e) { if (/failed|HTTP 4/.test(e.message)) return this.setRun({ state: 'error', err: e.message }); }
    }
    this.setRun({ state: 'error', err: t('Timed out waiting for the sandbox. Load task {id} later.', { id }) });
  },
  async fetchTask(hash, id) {
    if (!id) { toast(t('Enter a task ID')); return; }
    this.run = { hash, state: 'running', pct: 40, phase: t('Loading task…'), taskId: id }; App.refreshSandbox();
    try {
      const res = await getJSON(WORKER + '/result/' + this.engine + '/' + encodeURIComponent(id));
      const st = String(res?.data?.status || res?.data?.state || res?.status || '').toLowerCase();
      if (st === 'running' || st === 'waiting' || st === 'pending') return this.poll(hash, this.engine, id);
      if (st === 'failed') throw new Error(t('The sandbox task failed'));
      this.finish(hash, this.engine, id, res.data || res);
    } catch (e) { this.setRun({ state: 'error', err: e.message }); }
  },
  finish(hash, engine, id, raw) {
    const n = this.normalize(engine, raw);
    const rec = sanitizeSandbox(Object.assign({ hash, engine, taskId: id, ts: new Date().toISOString() }, n));
    Case.d.sandbox = Case.d.sandbox.filter(s => s.hash !== hash); Case.d.sandbox.unshift(rec);
    Case.addMitre(n.techniques.map(x => x.id).filter(Boolean));
    n.network.forEach(c => {
      if (c.ip && detect(c.ip)?.kind === 'ip' && !isPrivateIP(c.ip) && !Case.find('ip', c.ip)) Case.upsert({ kind: 'ip', value: c.ip, verdict: 'unk', signal: t('Contacted by sample'), source: 'sandbox' });
      if (c.host && detect(c.host)?.kind === 'domain' && !Case.find('domain', c.host)) Case.upsert({ kind: 'domain', value: c.host, verdict: 'unk', signal: t('Contacted by sample'), source: 'sandbox' });
    });
    Case.log('sandbox finished (' + engine + ') score ' + (n.score ?? '—') + ' for ' + hash);
    this.run = null;
    const d = Cache['file|' + hash];
    if (d) { VIEWS.file.score(d); Case.upsert({ kind: 'file', value: hash, verdict: d.verdict, signal: d.signal, label: d.label, source: 'lookup' }); }
    toast(t('Sandbox analysis complete'));
    App.render();
  },
  async enrich(sb) {
    const ips = uniq(sb.network.map(n => n.ip)).filter(ip => !isPrivateIP(ip) && !Cache['ip|' + ip]);
    if (!ips.length) { toast(t('All IPs already checked')); return; }
    toast(t('Checking {n} IP addresses…', { n: ips.length }));
    for (const ip of ips) {
      try { const d = await VIEWS.ip.load(ip); Cache['ip|' + ip] = d; Case.upsert({ kind: 'ip', value: ip, verdict: d.verdict, signal: d.signal, label: d.label, source: 'sandbox' }); } catch (e) { /* skip */ }
      App.refreshSandbox(); await sleep(800);
    }
    toast(t('IP enrichment complete'));
  },
};

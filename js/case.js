/* JDLThreatIntel v4 — case management, exports and the incident report */
'use strict';

const CaseView = {
  showRules: false,
  groups() {
    const by = k => Case.d.items.filter(x => x.kind === k && x.verdict !== 'cln').map(x => x.value);
    return { ips: by('ip'), domains: by('domain'), hashes: by('file'), urls: by('url') };
  },
  page() {
    const d = Case.d, c = Case.counts();
    if (!d.items.length && !d.sandbox.length) {
      return `<div class="page-in"><div class="page-h"><div><h2>${esc(t('Case'))}</h2><p>${esc(t('Everything you investigate is collected here automatically, ready to export or turn into a report.'))}</p></div><div class="btn-row"><label class="btn">${I.folder}${esc(t('Load case file'))}<input type="file" class="hide" accept=".json" data-in="case-load"></label></div></div>
      ${emptyState(t('Your case is empty'), esc(t('Search for a hash, IP, domain or URL — or use bulk lookup — and the results will appear here.')), I.folder)}</div>`;
    }
    const worst = Case.worst();
    const rows = d.items.map((x, i) => `<tr>
      <td><span class="pill">${esc(kLabel(x.kind))}</span></td>
      <td class="mono wrap" style="font-size:12.5px;max-width:360px"><a href="${routeFor(x.kind, x.value)}">${esc(x.value)}</a>${x.source && x.source !== 'lookup' ? ` <span class="note">· ${esc(t(x.source))}</span>` : ''}</td>
      <td>${vPill(x.verdict)}</td>
      <td class="note" style="max-width:260px">${esc(x.signal || '')}</td>
      <td><input class="inline" data-in="case-note" data-i="${i}" value="${esc(x.notes || '')}" placeholder="${esc(t('Add a note…'))}" aria-label="${esc(t('Note'))}"></td>
      <td><button class="btn xs ghost" data-act="case-del" data-i="${i}" aria-label="${esc(t('Remove'))}">✕</button></td></tr>`).join('');
    return `<div class="page-in">
    <div class="page-h"><div><h2>${esc(t('Case'))} <span class="mono muted" style="font-size:15px;font-weight:500">${esc(d.id || '')}</span></h2><p>${esc(t('Opened {d}. Everything you investigate is added here automatically.', { d: d.created ? fmtDate(d.created).slice(0, 16) : '—' }))}</p></div>
      <div class="btn-row"><button class="btn pri" data-act="rpt-preview">${I.doc}${esc(t('Create report'))}</button>
      <div class="menu"><button class="btn" data-act="menu">${esc(t('Export'))} ▾</button><div class="menu-pop">
        <button data-act="exp" data-f="txt">${esc(t('Blocklist (.txt)'))}</button><button data-act="exp" data-f="csv">CSV</button><button data-act="exp" data-f="json">JSON</button><button data-act="exp" data-f="stix">STIX 2.1</button><button data-act="exp" data-f="layer">${esc(t('ATT&CK Navigator layer'))}</button><button data-act="exp" data-f="defang">${esc(t('Copy defanged list'))}</button></div></div>
      <div class="menu"><button class="btn icon-btn" data-act="menu" aria-label="${esc(t('More'))}">⋯</button><div class="menu-pop">
        <button data-act="case-save">${esc(t('Save case file'))}</button><label style="display:flex;padding:9px 11px;border-radius:8px;cursor:pointer;font-size:13.5px;font-weight:500">${esc(t('Load case file'))}<input type="file" class="hide" accept=".json" data-in="case-load"></label><button data-act="case-clear" style="color:var(--red)">${esc(t('Start a new case'))}</button></div></div></div></div>
    <div class="grid4">
      <div class="card stat"><div class="n">${d.items.length}</div><div class="l">${esc(t('Indicators'))}</div></div>
      <div class="card stat"><div class="n" style="color:var(--red)">${c.mal}</div><div class="l">${esc(t('Malicious'))}</div></div>
      <div class="card stat"><div class="n" style="color:var(--amber)">${c.sus}</div><div class="l">${esc(t('Suspicious'))}</div></div>
      <div class="card stat"><div class="n">${d.mitre.length}</div><div class="l">${esc(t('ATT&CK techniques'))}</div></div>
    </div>
    <div class="card" style="margin-top:16px"><div class="card-h"><h3>${esc(t('Overall verdict'))}: ${vPill(worst)}</h3><span class="note">${esc(t('Based on the worst finding in the case'))}</span></div>
      <div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Type'))}</th><th>${esc(t('Indicator'))}</th><th>${esc(t('Verdict'))}</th><th>${esc(t('Key finding'))}</th><th>${esc(t('Notes'))}</th><th></th></tr></thead><tbody>${rows || `<tr><td colspan="6" class="note">${esc(t('No indicators.'))}</td></tr>`}</tbody></table></div></div>
    ${d.mitre.length ? `<div style="margin-top:16px">${cardB('MITRE ATT&CK techniques', `<div class="tags" style="margin:0">${d.mitre.map(m => `<a class="tag acc mono" href="https://attack.mitre.org/techniques/${esc(m.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer">${esc(m)}</a>`).join('')}</div>`)}</div>` : ''}
    ${d.sandbox.length ? `<div style="margin-top:16px">${card('Sandbox runs', `<div class="tbl-wrap"><table class="t"><thead><tr><th>${esc(t('Sample'))}</th><th>${esc(t('Engine'))}</th><th>${esc(t('Score'))}</th><th>${esc(t('Families'))}</th><th>${esc(t('Activity'))}</th></tr></thead><tbody>${d.sandbox.map(s => `<tr><td class="mono wrap" style="font-size:12px"><a href="${routeFor('file', s.hash, 'behavior')}">${esc(s.hash.slice(0, 24))}…</a></td><td>${esc(s.engine === 'anyrun' ? 'ANY.RUN' : 'Triage')}</td><td>${esc(s.score ?? '—')}/10</td><td>${esc((s.families || []).join(', ') || '—')}</td><td class="note">${esc(t('{n} connections · {f} files · {k} techniques', { n: s.network.length, f: s.files.length, k: s.techniques.length }))}</td></tr>`).join('')}</tbody></table></div>`)}</div>` : ''}
    <div style="margin-top:16px">${card('Detection rules', this.showRules ? `<div class="card-b" style="padding-top:4px">${rulesHTML(detectionRules(this.groups()))}</div>` : `<div class="card-b note">${esc(t('Sigma, Splunk, KQL, Elastic and YARA rules for every non-clean indicator in the case.'))}</div>`, `<button class="btn sm" data-act="rules-toggle">${esc(this.showRules ? t('Hide') : t('Generate'))}</button>`)}</div>
    ${d.log.length ? `<div style="margin-top:16px">${card('Activity log', `<details class="more" style="border:0"><summary>${esc(t('Show {n} entries', { n: d.log.length }))}</summary><div class="card-b" style="padding-top:0"><pre class="code">${esc(d.log.slice().reverse().join('\n'))}</pre></div></details>`)}</div>` : ''}
    </div>`;
  },

  /* ── exports ── */
  blocklist() {
    const d = Case.d, L = ['; JDLThreatIntel IOC blocklist', '; Case: ' + (d.id || '—'), '; Generated: ' + new Date().toISOString(), ';'];
    const sect = (k, title, fmt) => { const xs = d.items.filter(x => x.kind === k && x.verdict !== 'cln'); if (xs.length) { L.push('; === ' + title + ' ==='); xs.forEach(x => L.push(fmt(x) + (x.label ? '\t# ' + x.label : '') + '\t# ' + vLabel(x.verdict))); } };
    sect('file', 'FILE HASHES', x => 'HASH\t' + x.value);
    sect('ip', 'IP BLOCKLIST', x => 'BLOCK\tIP\t' + x.value);
    sect('domain', 'DOMAIN BLOCKLIST', x => 'BLOCK\tDOMAIN\t' + x.value);
    sect('url', 'URL BLOCKLIST', x => 'BLOCK\tURL\t' + x.value);
    if (d.mitre.length) { L.push('; === MITRE ATT&CK ==='); d.mitre.forEach(m => L.push('MITRE\t' + m)); }
    return L.join('\n');
  },
  export(f) {
    const d = Case.d, id = d.id || 'case';
    if (!d.items.length && f !== 'layer') { toast(t('The case is empty')); return; }
    if (f === 'txt') download(id + '_blocklist.txt', this.blocklist());
    else if (f === 'csv') { const rows = [['type', 'indicator', 'verdict', 'finding', 'label', 'notes', 'source', 'added']].concat(d.items.map(x => [x.kind, x.value, x.verdict, x.signal || '', x.label || '', x.notes || '', x.source || '', new Date(x.added).toISOString()])); download(id + '.csv', rows.map(r => r.map(c => '"' + String(c).replace(/"/g, '""') + '"').join(',')).join('\n'), 'text/csv'); }
    else if (f === 'json') download(id + '.json', JSON.stringify({ case: d.id, generated: new Date().toISOString(), indicators: d.items, mitre: d.mitre, sandbox: d.sandbox }, null, 2), 'application/json');
    else if (f === 'stix') {
      const now = new Date().toISOString();
      const pat = x => x.kind === 'ip' ? `[${x.value.includes(':') ? 'ipv6' : 'ipv4'}-addr:value = '${x.value}']` : x.kind === 'domain' ? `[domain-name:value = '${x.value}']` : x.kind === 'url' ? `[url:value = '${x.value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']` : x.kind === 'file' ? `[file:hashes.'${x.value.length === 64 ? 'SHA-256' : x.value.length === 40 ? 'SHA-1' : 'MD5'}' = '${x.value}']` : null;
      const objs = d.items.filter(x => x.verdict !== 'cln' && pat(x)).map(x => ({ type: 'indicator', spec_version: '2.1', id: 'indicator--' + uuid(), created: now, modified: now, name: kLabel(x.kind) + ': ' + x.value, description: [x.signal, x.notes].filter(Boolean).join(' — '), indicator_types: [x.verdict === 'mal' ? 'malicious-activity' : 'anomalous-activity'], pattern: pat(x), pattern_type: 'stix', valid_from: now, labels: [x.verdict, x.label].filter(Boolean) }));
      download(id + '.stix.json', JSON.stringify({ type: 'bundle', id: 'bundle--' + uuid(), objects: objs }, null, 2), 'application/json');
    }
    else if (f === 'layer') { if (!d.mitre.length) { toast(t('No ATT&CK techniques in this case yet — run a sandbox analysis first')); return; } download(id + '_attack-layer.json', JSON.stringify({ name: 'JDLThreatIntel ' + id, versions: { attack: '16', navigator: '5.1.0', layer: '4.5' }, domain: 'enterprise-attack', description: 'Techniques observed in ' + id, techniques: d.mitre.map(x => ({ techniqueID: x, score: 1, color: '#ef4444' })), gradient: { colors: ['#ffffff', '#ef4444'], minValue: 0, maxValue: 1 } }, null, 2), 'application/json'); }
    else if (f === 'defang') { copyText(d.items.filter(x => x.verdict !== 'cln').map(x => defang(x.value, x.kind)).join('\n'), t('Defanged list copied')); return; }
    Case.log('exported ' + f);
    toast(t('Export downloaded'));
  },
  save() { download((Case.d.id || 'case') + '.case.json', JSON.stringify(Object.assign({ v: 4, saved: new Date().toISOString() }, Case.d), null, 2), 'application/json'); Case.log('case saved'); },
  loadFile(file) {
    if (!file || file.size > 5 * 1024 * 1024) { toast(t('That is not a valid case file')); return; }
    const r = new FileReader();
    r.onload = () => {
      try {
        const j = JSON.parse(r.result);
        const okKind = k => ['file', 'ip', 'domain', 'url'].includes(k);
        let items = [];
        if (Array.isArray(j.items) && j.items.every(x => x && typeof x.value === 'string')) {
          // v4 case files carry kind; v3 workbench files carry type (IPv4/Domain/URL/SHA256…)
          items = j.items.map(x => {
            const kind = okKind(x.kind) ? x.kind : ({ IPv4: 'ip', Domain: 'domain', URL: 'url', SHA256: 'file', SHA1: 'file', MD5: 'file' })[x.type];
            return kind ? { kind, value: String(x.value).slice(0, 2048), verdict: VERDICT[x.verdict] ? x.verdict : ({ Malicious: 'mal', Suspicious: 'sus', Clean: 'cln' })[x.override] || 'unk', signal: String(x.signal || ''), label: String(x.label || ''), notes: String(x.notes || ''), source: String(x.source || 'imported'), added: +x.added || Date.now() } : null;
          }).filter(Boolean);
        }
        Case.d = sanitizeCase({ id: typeof j.id === 'string' ? j.id.slice(0, 40) : null, created: j.created || null, items, mitre: Array.isArray(j.mitre) ? j.mitre.map(String).filter(m => /^T\d{4}(\.\d{3})?$/.test(m)) : [], sandbox: Array.isArray(j.sandbox) ? j.sandbox.filter(s => s && typeof s.hash === 'string' && Array.isArray(s.network) && Array.isArray(s.files) && Array.isArray(s.techniques)) : [], log: Array.isArray(j.log) ? j.log.map(String).slice(-400) : [], analyst: Case.d.analyst });
        Case.ensureId(); Case.log('case loaded from ' + file.name); App.render(); toast(t('Case loaded'));
      } catch (e) { toast(t('That is not a valid case file')); }
    };
    r.readAsText(file);
  },

  /* ── report ── */
  reportHTML() {
    const d = Case.d, an = d.analyst || {}, c = Case.counts(), worst = Case.worst(), now = new Date();
    const col = { mal: '#d92d20', sus: '#b54708', cln: '#067a48', unk: '#5b6678' };
    const pill = v => `<span class="pill" style="background:${col[v]}1a;color:${col[v]}">${esc(vLabel(v))}</span>`;
    const techs = d.mitre, sbs = d.sandbox;
    const has = k => d.items.some(x => x.kind === k && x.verdict === 'mal');
    const cred = techs.some(x => /^T1(003|555|110|078|552)/.test(x));
    const pers = techs.some(x => /^T1(547|053|543|546|037|136)/.test(x));
    const anyMal = worst === 'mal';
    const sec = (n, title, body) => body ? `<section><h2><span>${String(n).padStart(2, '0')}</span>${esc(t(title))}</h2>${body}</section>` : '';
    let n = 0;
    const summary = t('This case contains {n} indicators: {m} malicious, {s} suspicious, {c} clean and {u} not yet classified.', { n: d.items.length, m: c.mal, s: c.sus, c: c.cln, u: c.unk }) + ' ' + (anyMal ? t('Confirmed malicious activity was found. Containment is required.') : worst === 'sus' ? t('Suspicious activity was found and needs further investigation.') : t('No confirmed malicious activity was found.')) + (sbs.length ? ' ' + t('{n} sample(s) were detonated in a sandbox.', { n: sbs.length }) : '');
    const iocTable = d.items.length ? `<table><thead><tr><th>${esc(t('Type'))}</th><th>${esc(t('Indicator (defanged)'))}</th><th>${esc(t('Verdict'))}</th><th>${esc(t('Key finding'))}</th><th>${esc(t('Notes'))}</th></tr></thead><tbody>${d.items.map(x => `<tr><td>${esc(kLabel(x.kind))}</td><td class="mono">${esc(defang(x.value, x.kind))}</td><td>${pill(x.verdict)}</td><td>${esc(x.label && !(x.signal || '').includes(x.label) ? x.label + ' — ' + (x.signal || '') : (x.signal || ''))}</td><td>${esc(x.notes || '')}</td></tr>`).join('')}</tbody></table>` : '';
    const sbHTML = sbs.map(s => `<div class="box"><b class="mono">${esc(s.hash)}</b><div class="muted">${esc(s.engine === 'anyrun' ? 'ANY.RUN' : 'Triage')} · ${esc(t('score'))} ${esc(s.score ?? '—')}/10 · ${esc(fmtDate(s.ts))}</div>${(s.families || []).length ? `<p><b>${esc(t('Families'))}:</b> ${esc(s.families.join(', '))}</p>` : ''}<p>${esc(t('{n} connections · {f} files · {k} techniques', { n: s.network.length, f: s.files.length, k: s.techniques.length }))}</p>${s.network.length ? `<table><thead><tr><th>IP</th><th>${esc(t('Host'))}</th><th>${esc(t('Port'))}</th></tr></thead><tbody>${s.network.slice(0, 25).map(x => `<tr><td class="mono">${esc(defang(x.ip || '', 'ip'))}</td><td class="mono">${esc(defang(x.host || '', 'domain'))}</td><td>${esc(x.port || '')}</td></tr>`).join('')}</tbody></table>` : ''}</div>`).join('');
    const phase = (title, status, color, steps) => `<div class="phase" style="border-left-color:${color}"><div class="ph"><b>${esc(t(title))}</b><span style="color:${color}">${esc(t(status))}</span></div><ol>${steps.filter(Boolean).map(x => `<li>${x}</li>`).join('')}</ol></div>`;
    const bad = k => d.items.filter(x => x.kind === k && x.verdict === 'mal').map(x => esc(defang(x.value, x.kind)));
    const plan = d.items.length ? [
      phase('1. Identification', 'Completed', '#067a48', [t('{m} malicious and {s} suspicious indicators identified across {n} lookups.', { m: c.mal, s: c.sus, n: d.items.length }), sbs.length ? t('Behaviour confirmed in {n} sandbox run(s).', { n: sbs.length }) : t('No sandbox detonation yet — run one to confirm behaviour.'), t('Record first-seen time, affected hosts and users in the case notes.')]),
      phase('2. Containment', anyMal ? 'Required now' : 'Monitor', anyMal ? '#d92d20' : '#b54708', [anyMal ? t('Isolate every endpoint where malicious files ran or that contacted malicious infrastructure.') : t('No containment required yet. Monitor the hosts involved.'), bad('file').length ? t('Block these hashes in EDR and the email gateway: {x}.', { x: bad('file').slice(0, 5).join(', ') }) : '', bad('ip').length ? t('Block these IPs at the firewall and proxy: {x}.', { x: bad('ip').slice(0, 8).join(', ') }) : '', bad('domain').length || bad('url').length ? t('Block or sinkhole these domains/URLs: {x}.', { x: [...bad('domain'), ...bad('url')].slice(0, 8).join(', ') }) : '', cred ? t('Credential-access techniques were seen: reset passwords and revoke sessions for affected accounts.') : '']),
      phase('3. Eradication', pers || sbs.some(s => s.files.length) ? 'Required' : 'Verify', pers ? '#c2410c' : '#b54708', [sbs.some(s => s.files.length) ? t('Delete files dropped by the sample after preserving copies as evidence.') : t('Check common drop locations for copies of the sample.'), pers ? t('Remove persistence: scheduled tasks, Run keys and services created by the sample.') : t('Review autostart locations for unexpected entries.'), t('Confirm no processes or outbound connections from the sample remain.')]),
      phase('4. Recovery', anyMal ? 'Planned' : 'Optional', '#2f5bea', [t('Return hosts to service only after EDR reports them clean; reimage if persistence or credential theft is suspected.'), t('Restore changed or encrypted data from backups taken before the first infection.'), t('Monitor restored hosts and accounts for at least 30 days.')]),
      phase('5. Lessons learned', 'Action items', '#2f5bea', [t('Deploy the detection rules from this case to the SIEM and EDR.'), t('Identify how the threat arrived (email, download, USB) and close that gap.'), t('Update the playbook and share this report with the team.')]),
    ].join('') : '';
    const rules = detectionRules(this.groups()).slice(0, 8).map(b => `<h3>${esc(b.t)}</h3><pre>${esc(b.c)}</pre>`).join('');
    const css = `*{box-sizing:border-box;margin:0;padding:0}body{font:13.5px/1.6 Inter,system-ui,-apple-system,'Segoe UI',sans-serif;color:#131824;background:#fff;max-width:900px;margin:0 auto;padding:44px 48px}.mono{font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}header{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;padding-bottom:18px;border-bottom:2px solid #e3e6eb}h1{font-size:22px;letter-spacing:-.02em}.muted{color:#5b6678;font-size:12.5px}.verdict{margin:20px 0;padding:14px 18px;border-radius:10px;font-weight:600;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:16px 0}.stats div{border:1px solid #e3e6eb;border-radius:10px;padding:12px 14px}.stats b{display:block;font-size:22px}section{margin-top:30px;break-inside:avoid-page}h2{font-size:15px;display:flex;align-items:center;gap:10px;padding-bottom:8px;border-bottom:1px solid #eef0f3;margin-bottom:12px}h2 span{font-size:11px;color:#2f5bea;background:#edf2ff;border-radius:5px;padding:2px 7px}h3{font-size:12.5px;margin:14px 0 6px}table{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:8px}th{text-align:left;background:#f8f9fb;color:#5b6678;font-weight:600;padding:7px 10px;border-bottom:1px solid #e3e6eb}td{padding:7px 10px;border-bottom:1px solid #eef0f3;vertical-align:top}.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}.box{border:1px solid #e3e6eb;border-radius:10px;padding:14px 16px;margin-top:10px}.phase{border:1px solid #e3e6eb;border-left:3px solid;border-radius:10px;padding:12px 16px;margin-top:10px;break-inside:avoid}.ph{display:flex;justify-content:space-between;margin-bottom:4px}.ph span{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase}ol{margin-left:18px}li{margin:3px 0}pre{background:#f8f9fb;border:1px solid #eef0f3;border-radius:8px;padding:10px 12px;font:11px/1.55 'JetBrains Mono',ui-monospace,monospace;white-space:pre-wrap;word-break:break-all}.tags span{display:inline-block;margin:2px;padding:2px 8px;border-radius:6px;background:#edf2ff;color:#2f5bea;font:600 11.5px 'JetBrains Mono',monospace}footer{margin-top:40px;padding-top:14px;border-top:1px solid #e3e6eb;display:flex;justify-content:space-between;color:#8f99a8;font-size:11.5px}@media print{body{padding:0}@page{margin:1.6cm}}`;
    return `<!DOCTYPE html><html lang="${esc(I18N.lang)}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"><meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(d.id || 'Report')} — JDLThreatIntel</title><style>${css}</style></head><body>
<header><div><h1>${esc(t('Incident investigation report'))}</h1><div class="muted">JDLThreatIntel · ${esc(t('Generated'))} ${esc(fmtDate(now))}</div></div><div style="text-align:right"><div class="mono" style="font-size:14px;font-weight:700;color:#2f5bea">${esc(d.id || '—')}</div><div class="muted">${esc(t('Analyst'))}: ${esc([an.name, an.title].filter(Boolean).join(' · ') || t('not set'))}</div><div class="muted">${esc(t('Opened'))}: ${esc(d.created ? fmtDate(d.created) : '—')}</div></div></header>
<div class="verdict" style="background:${col[worst]}14;color:${col[worst]}"><span>${esc(t('Overall verdict'))}: ${esc(vLabel(worst).toUpperCase())}</span><span style="font-weight:500">${esc(t('For internal use only'))}</span></div>
<div class="stats"><div><b>${d.items.length}</b><span class="muted">${esc(t('Indicators'))}</span></div><div><b style="color:${col.mal}">${c.mal}</b><span class="muted">${esc(t('Malicious'))}</span></div><div><b style="color:${col.sus}">${c.sus}</b><span class="muted">${esc(t('Suspicious'))}</span></div><div><b>${techs.length}</b><span class="muted">${esc(t('ATT&CK techniques'))}</span></div></div>
${sec(++n, 'Executive summary', `<p>${esc(summary)}</p>`)}
${sec(++n, 'Indicators of compromise', iocTable)}
${sbs.length ? sec(++n, 'Sandbox analysis', sbHTML) : ''}
${techs.length ? sec(++n, 'MITRE ATT&CK techniques', `<div class="tags">${techs.map(x => `<span>${esc(x)}</span>`).join('')}</div>`) : ''}
${sec(++n, 'Remediation plan', `<p class="muted">${esc(t('Structured with the SANS incident-handling process: identification, containment, eradication, recovery and lessons learned.'))}</p>${plan}`)}
${rules ? sec(++n, 'Detection rules', rules) : ''}
${d.items.length ? sec(++n, 'Appendix — IOC blocklist', `<pre>${esc(this.blocklist())}</pre>`) : ''}
<footer><span>JDLThreatIntel · ${esc(d.id || '')}</span><span>${esc(t('Automated findings — verify before acting.'))}</span></footer></body></html>`;
  },
  preview() {
    if (!Case.d.items.length && !Case.d.sandbox.length) { toast(t('The case is empty')); return; }
    const m = $('#modal'), an = Case.d.analyst || {};
    $('#modal-box').innerHTML = `<div class="card-h"><h3>${I.doc}${esc(t('Report preview'))}</h3><div class="btn-row">
      <input class="field" style="width:170px;height:32px" placeholder="${esc(t('Analyst name'))}" data-in="analyst" data-k="name" value="${esc(an.name || '')}">
      <input class="field" style="width:150px;height:32px" placeholder="${esc(t('Role / team'))}" data-in="analyst" data-k="title" value="${esc(an.title || '')}">
      <button class="btn sm" data-act="rpt-print">${esc(t('Print / PDF'))}</button><button class="btn sm pri" data-act="rpt-download">${esc(t('Download HTML'))}</button><button class="btn sm ghost" data-act="modal-close" aria-label="${esc(t('Close'))}">✕</button></div></div>
      <iframe id="rpt-frame" sandbox="allow-same-origin allow-modals" title="${esc(t('Report preview'))}"></iframe>`;
    m.classList.add('open'); this.reloadFrame();
  },
  reloadFrame() {
    const f = $('#rpt-frame'); if (!f) return;
    if (this._url) URL.revokeObjectURL(this._url);
    this._url = URL.createObjectURL(new Blob([this.reportHTML()], { type: 'text/html' }));
    f.src = this._url;
  },
  download() { download((Case.d.id || 'report') + '_report.html', this.reportHTML(), 'text/html'); Case.log('report downloaded'); },
  print() { const f = $('#rpt-frame'); try { f.contentWindow.focus(); f.contentWindow.print(); } catch (e) { this.download(); } },
};

/* JDLThreatIntel v4 — interface languages.
 * Keys are the English strings themselves, so anything not yet translated falls back to English.
 * Placeholders like {n} are filled by t('…', { n: 5 }). Add a language by adding an entry to LANGS
 * and a dictionary in js/lang-*.js (loaded before this file, registering on window.JDL_LANG). */
'use strict';

const I18N = {
  LANGS: { en: ['English', 'EN', 'en-US'], fil: ['Filipino', 'FIL', 'fil-PH'], es: ['Español', 'ES', 'es-ES'] },
  dict: {},
  lang: 'en',
  init() {
    this.dict = window.JDL_LANG || {};
    let l = null;
    try { l = JSON.parse(localStorage.getItem('jdl_lang')); } catch (e) { /* ignore */ }
    if (!l) { const nav = (navigator.language || 'en').toLowerCase(); l = nav.startsWith('es') ? 'es' : (nav.startsWith('fil') || nav.startsWith('tl')) ? 'fil' : 'en'; }
    this.lang = this.LANGS[l] ? l : 'en';
  },
  set(l) { if (!this.LANGS[l]) return; this.lang = l; try { localStorage.setItem('jdl_lang', JSON.stringify(l)); } catch (e) { /* ignore */ } },
  list() { return Object.entries(this.LANGS).map(([c, v]) => [c, v[0]]); },
  short() { return this.LANGS[this.lang][1]; },
  locale() { return this.LANGS[this.lang][2]; },
};

function t(key, vars) {
  const d = I18N.dict[I18N.lang];
  let s = (d && d[key]) || key;
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => vars[k] != null ? vars[k] : m);
  return s;
}
I18N.init();

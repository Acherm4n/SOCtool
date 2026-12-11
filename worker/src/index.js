/**
 * JDLThreatIntel backend — Cloudflare Worker (hardened)
 *
 * Holds the third-party API keys (as Worker secrets) and proxies a fixed set of
 * read-only lookups plus sandbox / urlscan submissions for the front end.
 *
 * Security controls (see SECURITY.md):
 *  - Origin allow-list: API routes refuse requests from any other origin.
 *  - Per-IP rate limits (Workers Rate Limiting bindings RL / RL_SUBMIT).
 *  - Cloudflare Turnstile on uploads and scan submissions (when TURNSTILE_SECRET is set).
 *  - Strict input validation on every parameter; nothing user-controlled is sent upstream unchecked.
 *  - Method allow-list per route, request size limits, upstream timeouts.
 *  - Generic error messages; details go to Worker logs only.
 *  - Security headers on every response.
 *
 * Secrets (wrangler secret put …): VT_KEY, ABUSEIPDB_KEY, GREYNOISE_KEY, ABUSECH_KEY,
 *   URLSCAN_KEY, ANYRUN_KEY, TRIAGE_KEY, TURNSTILE_SECRET (optional)
 * Vars (wrangler.toml): ALLOWED_ORIGINS, MAX_UPLOAD_MB, TURNSTILE_HOSTNAME
 */

const DEFAULT_ORIGINS = ["https://jdlimpag.github.io"]
const UPSTREAM_TIMEOUT_MS = 20000
const MAX_JSON_BYTES = 8 * 1024
const MAX_URL_LEN = 2048

const BASE_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Permissions-Policy": "interest-cohort=()",
}

// ── Validation ────────────────────────────────────────────────────────
const RE = {
  hash: /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i,
  ipv4: /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/,
  domain: /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i,
  uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  taskId: /^[0-9a-z][0-9a-z-]{4,63}$/i,
}

function isIPv6(s) {
  if (!/^[0-9a-f:.]{2,45}$/i.test(s) || !s.includes(":")) return false
  try { return new URL(`http://[${s}]/`).hostname.length > 2 } catch { return false }
}
const isIP = s => RE.ipv4.test(s) || isIPv6(s)

function httpUrl(s) {
  if (typeof s !== "string" || !s || s.length > MAX_URL_LEN) return null
  try {
    const u = new URL(s)
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null
  } catch { return null }
}

// Single path segment after a prefix, decoded once; rejects extra segments.
function segment(pathname, prefix) {
  const rest = pathname.slice(prefix.length)
  if (!rest || rest.includes("/")) return null
  try { return decodeURIComponent(rest) } catch { return null }
}

// ── Response helpers ──────────────────────────────────────────────────
function corsHeaders(req, env) {
  const origin = req.headers.get("Origin")
  const h = { "Vary": "Origin" }
  if (origin && allowedOrigins(env).includes(origin)) {
    h["Access-Control-Allow-Origin"] = origin
    h["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    h["Access-Control-Allow-Headers"] = "Content-Type, X-Turnstile-Token"
    h["Access-Control-Max-Age"] = "600"
  }
  return h
}

function respond(ctx, status, body) {
  return new Response(typeof body === "string" ? body : JSON.stringify(body), {
    status, headers: { ...BASE_HEADERS, ...ctx.cors },
  })
}
const ok = (ctx, body) => respond(ctx, 200, body)
const fail = (ctx, status, msg) => respond(ctx, status, { error: msg })

// Pass an upstream JSON response through. Error bodies are replaced with a
// generic message so upstream details (and anything about our keys) never leak.
async function pass(ctx, r, label) {
  if (r.ok || r.status === 404) {
    const text = await r.text()
    try { JSON.parse(text) } catch { return fail(ctx, 502, `${label} returned an invalid response`) }
    return respond(ctx, r.status, text)
  }
  console.warn(`${label} upstream HTTP ${r.status}`)
  if (r.status === 429) return fail(ctx, 429, "Rate limit reached at the provider")
  if (r.status === 400 || r.status === 422) return fail(ctx, 400, `${label} rejected the request`)
  return fail(ctx, 502, `${label} is unavailable`)
}

function upstream(url, init = {}) {
  return fetch(url, { ...init, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) })
}

function allowedOrigins(env) {
  const extra = String(env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean)
  return extra.length ? extra : DEFAULT_ORIGINS
}

function originAllowed(req, env) {
  const allowed = allowedOrigins(env)
  const origin = req.headers.get("Origin")
  if (origin) return allowed.includes(origin)
  const ref = req.headers.get("Referer")
  if (ref) { try { return allowed.includes(new URL(ref).origin) } catch { return false } }
  return false
}

async function rateLimited(env, binding, key) {
  const rl = env[binding]
  if (!rl || typeof rl.limit !== "function") return false
  try { const { success } = await rl.limit({ key }); return !success } catch { return false }
}

async function turnstileOk(req, env, ip) {
  if (!env.TURNSTILE_SECRET) return true
  const token = req.headers.get("X-Turnstile-Token") || ""
  if (!token || token.length > 2048) return false
  try {
    const fd = new FormData()
    fd.append("secret", env.TURNSTILE_SECRET)
    fd.append("response", token)
    if (ip) fd.append("remoteip", ip)
    const r = await upstream("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: fd })
    const j = await r.json()
    if (!j.success) return false
    if (env.TURNSTILE_HOSTNAME && j.hostname !== env.TURNSTILE_HOSTNAME) return false
    return true
  } catch (e) { console.error("turnstile", e.message); return false }
}

const need = (ctx, env, name) => env[name] ? null : (console.error(`${name} not configured`), fail(ctx, 503, "This lookup is not configured"))

// ── Routes ────────────────────────────────────────────────────────────
// [method, matcher, handler, options]
const ROUTES = [
  ["GET", p => p === "/" || p === "/health", async ctx => ok(ctx, { status: "ok" }), { public: true }],

  ["GET", p => p.startsWith("/vt/"), async (ctx, env) => {
    const h = segment(ctx.path, "/vt/")
    if (!h || !RE.hash.test(h)) return fail(ctx, 400, "Invalid hash")
    return need(ctx, env, "VT_KEY") || pass(ctx, await upstream("https://www.virustotal.com/api/v3/files/" + h.toLowerCase(), { headers: { "x-apikey": env.VT_KEY } }), "VirusTotal")
  }],

  ["GET", p => p.startsWith("/vt-domain/"), async (ctx, env) => {
    const d = (segment(ctx.path, "/vt-domain/") || "").toLowerCase()
    if (!RE.domain.test(d)) return fail(ctx, 400, "Invalid domain")
    return need(ctx, env, "VT_KEY") || pass(ctx, await upstream("https://www.virustotal.com/api/v3/domains/" + d, { headers: { "x-apikey": env.VT_KEY } }), "VirusTotal")
  }],

  ["GET", p => p.startsWith("/vt-url/"), async (ctx, env) => {
    const u = httpUrl(segment(ctx.path, "/vt-url/"))
    if (!u) return fail(ctx, 400, "Invalid URL")
    return need(ctx, env, "VT_KEY") || pass(ctx, await upstream("https://www.virustotal.com/api/v3/urls/" + b64u(u), { headers: { "x-apikey": env.VT_KEY } }), "VirusTotal")
  }],

  ["GET", p => p.startsWith("/abuseipdb/"), async (ctx, env) => {
    const ip = segment(ctx.path, "/abuseipdb/")
    if (!ip || !isIP(ip)) return fail(ctx, 400, "Invalid IP address")
    return need(ctx, env, "ABUSEIPDB_KEY") || pass(ctx, await upstream(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose=true`,
      { headers: { "Key": env.ABUSEIPDB_KEY, "Accept": "application/json" } }), "AbuseIPDB")
  }],

  ["GET", p => p.startsWith("/greynoise/"), async (ctx, env) => {
    const ip = segment(ctx.path, "/greynoise/")
    if (!ip || !RE.ipv4.test(ip)) return fail(ctx, 400, "Invalid IPv4 address")
    return need(ctx, env, "GREYNOISE_KEY") || pass(ctx, await upstream("https://api.greynoise.io/v3/community/" + ip,
      { headers: { "key": env.GREYNOISE_KEY, "Accept": "application/json" } }), "GreyNoise")
  }],

  ["GET", p => p.startsWith("/bazaar/"), async (ctx, env) => {
    const h = segment(ctx.path, "/bazaar/")
    if (!h || !RE.hash.test(h)) return fail(ctx, 400, "Invalid hash")
    return need(ctx, env, "ABUSECH_KEY") || pass(ctx, await upstream("https://mb-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Auth-Key": env.ABUSECH_KEY, "Content-Type": "application/x-www-form-urlencoded" },
      body: "query=get_info&hash=" + encodeURIComponent(h.toLowerCase()),
    }), "MalwareBazaar")
  }],

  ["GET", p => p.startsWith("/urlhaus/"), async (ctx, env) => {
    const u = httpUrl(segment(ctx.path, "/urlhaus/"))
    if (!u) return fail(ctx, 400, "Invalid URL")
    return need(ctx, env, "ABUSECH_KEY") || pass(ctx, await upstream("https://urlhaus-api.abuse.ch/v1/url/", {
      method: "POST",
      headers: { "Auth-Key": env.ABUSECH_KEY, "Content-Type": "application/x-www-form-urlencoded" },
      body: "url=" + encodeURIComponent(u),
    }), "URLhaus")
  }],

  ["POST", p => p === "/urlscan/submit", async (ctx, env, req) => {
    const miss = need(ctx, env, "URLSCAN_KEY"); if (miss) return miss
    if (!(req.headers.get("Content-Type") || "").includes("application/json")) return fail(ctx, 415, "JSON body required")
    const raw = await req.text()
    if (raw.length > MAX_JSON_BYTES) return fail(ctx, 413, "Request too large")
    let body; try { body = JSON.parse(raw) } catch { return fail(ctx, 400, "Invalid JSON") }
    const target = httpUrl(body && body.url)
    if (!target) return fail(ctx, 400, "A valid http(s) URL is required")
    return pass(ctx, await upstream("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: { "API-Key": env.URLSCAN_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ url: target, visibility: "unlisted" }),
    }), "urlscan.io")
  }, { submit: true }],

  ["GET", p => p.startsWith("/urlscan/result/"), async ctx => {
    const id = segment(ctx.path, "/urlscan/result/")
    if (!id || !RE.uuid.test(id)) return fail(ctx, 400, "Invalid scan id")
    return pass(ctx, await upstream("https://urlscan.io/api/v1/result/" + id.toLowerCase() + "/"), "urlscan.io")
  }],

  ["POST", p => p === "/sandbox/anyrun", async (ctx, env, req) => {
    const miss = need(ctx, env, "ANYRUN_KEY"); if (miss) return miss
    const file = await readUpload(ctx, env, req); if (file instanceof Response) return file
    const out = new FormData()
    out.append("file", file, safeName(file.name))
    out.append("env_os", "Windows"); out.append("env_bitness", "64"); out.append("env_version", "10")
    out.append("obj_type", "file"); out.append("opt_network_connect", "true")
    const r = await upstream("https://api.any.run/v1/analysis", { method: "POST", headers: { "Authorization": "API-Key " + env.ANYRUN_KEY }, body: out })
    const j = await r.json().catch(() => null)
    if (!r.ok || !j) { console.warn("ANY.RUN submit HTTP", r.status, j && (j.message || j.error)); return fail(ctx, r.status === 429 ? 429 : 502, "ANY.RUN rejected the submission") }
    const taskid = j?.data?.taskid || j?.data?.taskId || j?.data?.id || j?.taskid || j?.taskId || j?.id
    if (!taskid || !RE.taskId.test(String(taskid))) return fail(ctx, 502, "ANY.RUN gave no task ID")
    return ok(ctx, { data: { taskid: String(taskid), engine: "anyrun" } })
  }, { submit: true }],

  ["GET", p => p.startsWith("/result/anyrun/"), async (ctx, env) => {
    const task = segment(ctx.path, "/result/anyrun/")
    if (!task || !RE.taskId.test(task)) return fail(ctx, 400, "Invalid task ID")
    const miss = need(ctx, env, "ANYRUN_KEY"); if (miss) return miss
    const r = await upstream("https://api.any.run/v1/analysis/" + encodeURIComponent(task), { headers: { "Authorization": "API-Key " + env.ANYRUN_KEY } })
    if (r.status === 202) return ok(ctx, { data: { status: "running", taskid: task, engine: "anyrun" } })
    if (!r.ok) { console.warn("ANY.RUN result HTTP", r.status); return fail(ctx, r.status === 404 ? 404 : 502, "ANY.RUN result unavailable") }
    const payload = await r.json().catch(() => ({}))
    const inner = payload.data || payload
    return ok(ctx, { data: { ...inner, engine: "anyrun" }, analysis: analyzeSandbox(inner) })
  }],

  ["POST", p => p === "/sandbox/triage", async (ctx, env, req) => {
    const miss = need(ctx, env, "TRIAGE_KEY"); if (miss) return miss
    const file = await readUpload(ctx, env, req); if (file instanceof Response) return file
    const out = new FormData()
    out.append("file", file, safeName(file.name))
    out.append("_json", JSON.stringify({ kind: "file" }))
    const r = await upstream("https://tria.ge/api/v0/samples", { method: "POST", headers: { "Authorization": "Bearer " + env.TRIAGE_KEY }, body: out })
    const j = await r.json().catch(() => null)
    if (!r.ok || !j) { console.warn("Triage submit HTTP", r.status, j && (j.error || j.message)); return fail(ctx, r.status === 429 ? 429 : 502, "Triage rejected the submission") }
    if (!j.id || !RE.taskId.test(String(j.id))) return fail(ctx, 502, "Triage gave no sample ID")
    return ok(ctx, { data: { taskid: String(j.id), engine: "triage", status: String(j.status || "") } })
  }, { submit: true }],

  ["GET", p => p.startsWith("/result/triage/"), async (ctx, env) => {
    const id = segment(ctx.path, "/result/triage/")
    if (!id || !RE.taskId.test(id)) return fail(ctx, 400, "Invalid sample ID")
    const miss = need(ctx, env, "TRIAGE_KEY"); if (miss) return miss
    const auth = { headers: { "Authorization": "Bearer " + env.TRIAGE_KEY } }
    const sr = await upstream(`https://tria.ge/api/v0/samples/${encodeURIComponent(id)}`, auth)
    if (!sr.ok) { console.warn("Triage status HTTP", sr.status); return fail(ctx, sr.status === 404 ? 404 : 502, "Triage result unavailable") }
    const meta = await sr.json().catch(() => ({}))
    const status = meta.status || "pending"
    if (status === "failed") return ok(ctx, { data: { status: "failed", taskid: id, engine: "triage" } })
    if (status !== "reported") return ok(ctx, { data: { status: mapTriageStatus(status), taskid: id, engine: "triage", triage_status: String(status) } })
    const rr = await upstream(`https://tria.ge/api/v0/samples/${encodeURIComponent(id)}/behavioral1/report_triage.json`, auth)
    const report = rr.ok ? await rr.json().catch(() => ({})) : {}
    const norm = normaliseTriageReport(id, meta, report)
    return ok(ctx, { data: norm, analysis: analyzeSandbox(norm) })
  }],
]

async function readUpload(ctx, env, req) {
  const max = (Number(env.MAX_UPLOAD_MB) || 32) * 1024 * 1024
  const len = Number(req.headers.get("Content-Length") || 0)
  if (len && len > max + 64 * 1024) return fail(ctx, 413, "File too large")
  if (!(req.headers.get("Content-Type") || "").startsWith("multipart/form-data")) return fail(ctx, 415, "multipart/form-data required")
  let form; try { form = await req.formData() } catch { return fail(ctx, 400, "Invalid upload") }
  const file = form.get("file")
  if (!file || typeof file === "string") return fail(ctx, 400, "No file provided")
  if (!file.size) return fail(ctx, 400, "Empty file")
  if (file.size > max) return fail(ctx, 413, "File too large")
  return file
}

function safeName(n) {
  const s = String(n || "sample").replace(/[^\w.\- ]+/g, "_").replace(/^\.+/, "").slice(0, 120)
  return s || "sample"
}

// ── Entry point ───────────────────────────────────────────────────────
export default {
  async fetch(req, env) {
    const url = new URL(req.url)
    const ctx = { path: url.pathname, cors: corsHeaders(req, env) }
    const ip = req.headers.get("CF-Connecting-IP") || "unknown"

    try {
      if (req.method === "OPTIONS") {
        return new Response(null, { status: ctx.cors["Access-Control-Allow-Origin"] ? 204 : 403, headers: { ...BASE_HEADERS, ...ctx.cors } })
      }

      const matches = ROUTES.filter(([, match]) => match(ctx.path))
      if (!matches.length) return fail(ctx, 404, "Not found")
      const route = matches.find(([m]) => m === req.method)
      if (!route) return new Response(JSON.stringify({ error: "Method not allowed" }), { status: 405, headers: { ...BASE_HEADERS, ...ctx.cors, "Allow": matches.map(r => r[0]).join(", ") } })
      const [, , handler, opts = {}] = route

      if (!opts.public) {
        if (!originAllowed(req, env)) return fail(ctx, 403, "Origin not allowed")
        if (await rateLimited(env, "RL", ip)) return fail(ctx, 429, "Too many requests — slow down")
      }
      if (opts.submit) {
        if (await rateLimited(env, "RL_SUBMIT", ip)) return fail(ctx, 429, "Too many submissions — try again later")
        if (!(await turnstileOk(req, env, ip))) return fail(ctx, 403, "Bot check failed — reload the page and try again")
      }

      return await handler(ctx, env, req)
    } catch (err) {
      console.error("Unhandled", ctx.path, err && err.stack || err)
      const timeout = err && (err.name === "TimeoutError" || err.name === "AbortError")
      return fail(ctx, timeout ? 504 : 500, timeout ? "The provider took too long to respond" : "Internal error")
    }
  },
}

// ── Helpers ───────────────────────────────────────────────────────────
function b64u(s) {
  const bytes = new TextEncoder().encode(s)
  let bin = ""; bytes.forEach(b => { bin += String.fromCharCode(b) })
  return btoa(bin).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_")
}

function mapTriageStatus(s) {
  switch (s) {
    case "reported": return "completed"
    case "failed": return "failed"
    case "running": case "processing": return "running"
    default: return "waiting"
  }
}

const str = (v, n = 512) => (v == null ? "" : String(v)).slice(0, n)

function normaliseTriageReport(sampleId, meta, report) {
  const process_list = (report.processes || []).slice(0, 500).map(p => ({
    name: str(p.proc_name || p.image || "unknown", 260),
    pid: str(p.pid, 16),
    parent: str(p.ppid, 16),
  }))

  const network_connections = []
  ;((report.network || {}).requests || []).slice(0, 1000).forEach(req => {
    const flow = req.flow || {}
    if (flow.dst) {
      network_connections.push({
        ip: str(flow.dst, 64),
        host: str(req.dns && req.dns[0] && req.dns[0].request, 253),
        port: str(flow.dst_port, 8),
        protocol: str(flow.transport || "TCP", 16),
      })
    }
    ;(req.dns || []).forEach(d => {
      if (d.request && !network_connections.find(n => n.host === d.request)) {
        network_connections.push({ ip: str(d.answers && d.answers[0], 64), host: str(d.request, 253), port: "", protocol: "DNS" })
      }
    })
  })

  const files_created = (report.dump || [])
    .filter(d => d.kind === "file" || d.file)
    .slice(0, 500)
    .map(d => ({ name: str(d.name || d.file || "unknown", 260), size: Number(d.size) || 0 }))

  const attack_techniques = []
  ;(report.signatures || []).slice(0, 300).forEach(sig => {
    const ids = Array.isArray(sig.mitre_attack) ? sig.mitre_attack : []
    if (ids.length) ids.forEach(id => attack_techniques.push({ id: str(id, 16), name: str(sig.name, 200), description: str(sig.desc, 500) }))
    else if (sig.name) attack_techniques.push({ id: "", name: str(sig.name, 200), description: str(sig.desc, 500) })
  })

  return {
    status: "completed",
    engine: "triage",
    taskid: sampleId,
    triage_url: `https://tria.ge/${encodeURIComponent(sampleId)}`,
    process_list,
    network_connections,
    files_created,
    attack_techniques,
    screenshots: [],
    triage_score: typeof report.sample?.score === "number" ? report.sample.score : null,
    triage_families: (report.sample?.family || []).slice(0, 20).map(f => str(f, 100)),
    triage_tags: (report.sample?.tags || []).slice(0, 50).map(f => str(f, 100)),
  }
}

// ── SOC analysis engine ───────────────────────────────────────────────
function analyzeSandbox(d) {
  let risk = 0
  const mitre = []
  let ransomware = false
  let lateral = false
  const iocs = []

  const arr = v => Array.isArray(v) ? v : []
  const procs = arr(d.processes || d.process_list || d.processList)
  const net = arr(d.network || d.network_connections || d.connections || d.networkConnections)
  const files = arr(d.modified_files || d.files_created || d.dropped_files || d.files)
  const signatures = arr(d.signatures || d.attack_techniques || d.mitre)

  if (typeof d.triage_score === "number") risk += Math.round(d.triage_score * 8)

  procs.forEach(p => {
    const n = String(p.name || p.proc_name || p.image || "").toLowerCase()
    if (n.includes("powershell")) { mitre.push("T1059 - Command Execution"); risk += 10 }
    if (n.includes("wmic")) { mitre.push("T1047 - WMI Execution"); lateral = true; risk += 20 }
    if (n.includes("psexec")) { mitre.push("T1569 - Service Execution"); lateral = true; risk += 20 }
    if (n.includes("vssadmin")) { mitre.push("T1490 - Shadow Delete"); ransomware = true; risk += 30 }
    if (n.includes("lsass")) { mitre.push("T1003 - Credential Dumping"); risk += 30 }
    if (n.includes("mimikatz")) { mitre.push("T1003.001 - LSASS Memory"); risk += 40 }
    if (n.includes("cmd.exe")) { mitre.push("T1059.003 - Windows Command Shell"); risk += 8 }
    if (n.includes("regsvr32")) { mitre.push("T1218.010 - Regsvr32"); risk += 15 }
    if (n.includes("rundll32")) { mitre.push("T1218.011 - Rundll32"); risk += 15 }
  })

  signatures.forEach(s => {
    const id = str(s.mitre_attack || s.technique_id || s.id || "", 32)
    const name = str(s.name || s.title || s.rule_name || "", 200)
    if (id || name) mitre.push([id, name].filter(Boolean).join(" - "))
    risk += 15
  })

  if (files.length > 20 || ransomware) { ransomware = true; risk += 30 }

  net.forEach(n => {
    const ip = str(n.ip || n.dst_ip || n.dest_ip || "", 64)
    const host = str(n.host || n.domain || n.hostname || "", 253)
    if (ip) iocs.push({ type: "IP", value: ip })
    if (host) iocs.push({ type: "DOMAIN", value: host })
    risk += 5
  })

  return {
    mitre: [...new Set(mitre)].slice(0, 300),
    ransomware,
    lateral,
    risk_score: Math.min(risk, 100),
    iocs: iocs.slice(0, 2000),
    stats: { processes: procs.length, network: net.length, files: files.length },
  }
}

// clash.js — Clash Verge (Rev) provider, cross-platform (macOS / Windows).
//
// The user runs Clash Verge / Clash Verge Rev with its verge-mihomo core. The
// core exposes an external controller and an HTTP/SOCKS mixed proxy:
//   - macOS: controller over a UNIX socket (no secret on the local socket)
//       /var/run/clash-verge-service/users/<uid>/verge-mihomo.sock
//   - Windows: controller over TCP 127.0.0.1:<port> (default 9097) with a
//       secret (read from verge.yaml, or set clashControllerSecret)
//   - mixed proxy port: read from GET /configs (default 7897 / 7890)
//
// This provider ADOPTS that tunnel — it never spawns its own core and never
// kills the app (same "external GUI" contract as v2rayN):
//   - detect: the controller answers /version;
//   - port: mixed-port from GET /configs (fallback clashPort config);
//   - verify: TLS probe of google/github through the proxy port;
//   - node health (clashAutoSelectNode, default on): when the tunnel probe
//     fails, delay-test the group members and select the best healthy node
//     through the controller API — Vless preferred, Shadowsocks never;
//   - smart node switching (AI-driven): selectNode() picks a node by exact
//     name or by COUNTRY (Chinese / English / short-code text matching) from
//     a target pool and applies it via PUT /proxies/<group>;
//   - launch (clashStartApp, default on): if the core is down, launch the app
//     (macOS: `open -a`; Windows: spawn the exe) and wait for the controller.
//
// Config (all optional):
//   - clashAppPath: app bundle/exe (auto-detected per platform)
//   - clashSocketPath: macOS controller socket (auto-derived from uid)
//   - clashControllerHost / clashControllerPort / clashControllerSecret:
//     Windows TCP controller (secret auto-read from verge.yaml if unset)
//   - clashPort: explicit mixed port (0 = read from /configs)
//   - clashStartApp: launch the app when the core is down (default true)
//   - clashAutoSelectNode: pick a healthy node when the tunnel probe fails
//   - clashDelayTestUrl / clashDelayTimeoutMs: node latency test params
//   - clashMaxNodeTries: how many candidate nodes to test before giving up
//   - clashStartTimeoutMs: how long to wait for the core after launching
//   - clashPreferTypes: protocols auto-selected first (default ['Vless'])
//   - clashBanTypes: protocols never auto-selected (default ['Shadowsocks'])
//
// Upgrade safety: builtins only (plus tcpAlive from ./veee.js), same as the
// rest of the plugin.
import net from 'node:net'
import fs from 'node:fs'
import path from 'node:path'
import http from 'node:http'
import tls from 'node:tls'
import { spawn } from 'node:child_process'
import { tcpAlive } from './veee.js'

const IS_WIN = process.platform === 'win32'

const PROBE_TARGETS = [
  { host: 'www.google.com', port: 443, label: 'google' },
  { host: 'github.com', port: 443, label: 'github' },
]
const SLEEP = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// Node classification by TYPE (state), never by name:
//  - GROUP_TYPES: proxies whose role is a group (route through members);
//  - SPECIAL_TYPES: pseudo-proxies (DIRECT/REJECT/COMPATIBLE/PASS/...);
//  - everything else with a protocol type (Vless/Shadowsocks/Http/...) is a
//    real leaf node. Clash node names may start with "[vless]" etc. — that
//    name prefix is NOT a state and must never drive logic.
const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay'])
const SPECIAL_TYPES = new Set(['Direct', 'Reject', 'RejectDrop', 'Compatible', 'Pass', 'PassRule'])

function isLeafProxy(p) {
  return !!p && typeof p.type === 'string' && p.type.length > 0
    && !GROUP_TYPES.has(p.type)
    && !SPECIAL_TYPES.has(p.type)
}

// ── country detection by TEXT (Chinese / English / short code) ───────────────
// Node region is matched against these aliases — the emoji flag in a node
// name is only a visual hint and is NOT used for matching.

const COUNTRY_ALIASES = {
  US: ['美国', 'us', 'usa', 'united states', 'america', '美西', '美东', '加州', '圣克拉拉', 'santa clara', '硅谷', '洛杉矶', '纽约'],
  HK: ['香港', 'hk', 'hong kong', 'hongkong'],
  JP: ['日本', 'jp', 'japan', '东京', 'tokyo', '大阪', 'osaka'],
  SG: ['新加坡', 'sg', 'singapore'],
  TW: ['台湾', 'tw', 'taiwan'],
  KR: ['韩国', 'kr', 'korea', 'seoul', '首尔'],
  GB: ['英国', 'gb', 'uk', 'united kingdom', 'london', '伦敦'],
  DE: ['德国', 'de', 'germany', 'frankfurt', '法兰克福'],
  FR: ['法国', 'fr', 'france', 'paris', '巴黎'],
  IN: ['印度', 'in', 'india'],
  NG: ['尼日利亚', 'ng', 'nigeria'],
  CA: ['加拿大', 'ca', 'canada'],
  AU: ['澳大利亚', 'au', 'australia'],
  NL: ['荷兰', 'nl', 'netherlands'],
  TR: ['土耳其', 'tr', 'turkey'],
  RU: ['俄罗斯', 'ru', 'russia'],
  IT: ['意大利', 'it', 'italy'],
  ES: ['西班牙', 'es', 'spain'],
  BR: ['巴西', 'br', 'brazil'],
  MX: ['墨西哥', 'mx', 'mexico'],
  TH: ['泰国', 'th', 'thailand'],
  MY: ['马来西亚', 'my', 'malaysia'],
  VN: ['越南', 'vn', 'vietnam'],
  PH: ['菲律宾', 'ph', 'philippines'],
  ID: ['印尼', 'id', 'indonesia'],
  AE: ['阿联酋', 'ae', 'uae', 'dubai', '迪拜'],
  SA: ['沙特', 'sa', 'saudi'],
  IL: ['以色列', 'il', 'israel'],
  PL: ['波兰', 'pl', 'poland'],
  SE: ['瑞典', 'se', 'sweden'],
  CH: ['瑞士', 'ch', 'switzerland'],
  BE: ['比利时', 'be', 'belgium'],
  AT: ['奥地利', 'at', 'austria'],
  PT: ['葡萄牙', 'pt', 'portugal'],
  NO: ['挪威', 'no', 'norway'],
  FI: ['芬兰', 'fi', 'finland'],
  DK: ['丹麦', 'dk', 'denmark'],
  CZ: ['捷克', 'cz', 'czech'],
  RO: ['罗马尼亚', 'ro', 'romania'],
  UA: ['乌克兰', 'ua', 'ukraine'],
  AR: ['阿根廷', 'ar', 'argentina'],
  CL: ['智利', 'cl', 'chile'],
  CO: ['哥伦比亚', 'co', 'colombia'],
  PE: ['秘鲁', 'pe', 'peru'],
  ZA: ['南非', 'za', 'south africa'],
  EG: ['埃及', 'eg', 'egypt'],
  NZ: ['新西兰', 'nz', 'new zealand'],
  CN: ['中国', 'cn', 'china', '国内', '南京', '广州', '北京', '上海', '苏州', '保定', '联通', '电信', '移动'],
}

// Resolve a user query ("美国" / "US" / "us" / "United States") into a
// country code, or '' when unknown. Matching is case-insensitive text.
function resolveCountryCode(query) {
  const q = String(query || '').trim().toLowerCase()
  if (!q) return ''
  if (COUNTRY_ALIASES[q]) return q.toUpperCase()
  for (const [code, aliases] of Object.entries(COUNTRY_ALIASES)) {
    if (aliases.includes(q)) return code
  }
  return ''
}

// Does a node name belong to the given country code? Text matching against
// the alias table (Chinese / English / short code); the flag emoji is not
// used. Returns true/false.
function nodeMatchesCountry(nodeName, countryCode) {
  const aliases = COUNTRY_ALIASES[countryCode]
  if (!aliases) return false
  const name = String(nodeName || '').toLowerCase()
  return aliases.some((a) => a.length > 0 && name.includes(a.toLowerCase()))
}

function defaultSocketPath() {
  try {
    const uid = typeof process.getuid === 'function' ? process.getuid() : 501
    return `/var/run/clash-verge-service/users/${uid}/verge-mihomo.sock`
  } catch {
    return '/var/run/clash-verge-service/users/501/verge-mihomo.sock'
  }
}

// Platform-specific app path candidates.
function defaultAppPath() {
  if (IS_WIN) {
    const localAppData = process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || '', 'AppData', 'Local')
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files'
    const candidates = [
      path.join(localAppData, 'Programs', 'clash-verge', 'Clash Verge.exe'),
      path.join(localAppData, 'Programs', 'Clash Verge', 'Clash Verge.exe'),
      path.join(localAppData, 'Programs', 'clash-verge-rev', 'Clash Verge.exe'),
      path.join(localAppData, 'clash-verge', 'Clash Verge.exe'),
      path.join(programFiles, 'Clash Verge', 'Clash Verge.exe'),
    ]
    for (const c of candidates) {
      if (fs.existsSync(c)) return c
    }
    return candidates[0]
  }
  if (fs.existsSync('/Applications/Clash Verge.app')) return '/Applications/Clash Verge.app'
  if (fs.existsSync('/Applications/Clash Verge Rev.app')) return '/Applications/Clash Verge Rev.app'
  return '/Applications/Clash Verge.app'
}

// Windows: find the Clash Verge config dir and read controller settings
// (host:port + secret) from verge.yaml, mirroring Clash Verge Rev's layout.
function readWindowsVergeSettings() {
  const appData = process.env.APPDATA || path.join(process.env.USERPROFILE || '', 'AppData', 'Roaming')
  const dirs = [
    path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev'),
    path.join(appData, 'clash-verge'),
  ]
  for (const dir of dirs) {
    const file = path.join(dir, 'verge.yaml')
    if (!fs.existsSync(file)) continue
    try {
      const text = fs.readFileSync(file, 'utf8')
      let host = '127.0.0.1'
      let port = 9097
      let secret = ''
      const ctl = text.match(/external-controller\s*:\s*([^\n\r]+)/i)
      if (ctl) {
        const raw = ctl[1].trim().replace(/['"]/g, '')
        const m = raw.match(/^(.*?):(\d+)$/)
        if (m) {
          host = m[1] || host
          port = Number(m[2]) || port
        } else {
          host = raw || host
        }
      }
      const sec = text.match(/secret\s*:\s*([^\n\r]+)/i)
      if (sec) secret = sec[1].trim().replace(/['"]/g, '')
      return { host, port, secret }
    } catch { /* fall through */ }
  }
  return { host: '127.0.0.1', port: 9097, secret: '' }
}

// ── tiny HTTP/1.1 client over a stream (UNIX socket or TCP) ──────────────────

function dechunk(buf) {
  const out = []
  let rest = buf
  while (rest.length > 0) {
    const idx = rest.indexOf(Buffer.from('\r\n'))
    if (idx < 0) break
    const size = parseInt(rest.slice(0, idx).toString('utf8').trim(), 16)
    if (!Number.isFinite(size) || size < 0) break
    rest = rest.subarray(idx + 2)
    if (size === 0) break
    if (rest.length < size + 2) break // truncated frame — stop, keep what we have
    out.push(rest.subarray(0, size))
    rest = rest.subarray(size + 2)
  }
  return Buffer.concat(out)
}

// connectTarget: { socket: path } for UNIX socket, { host, port } for TCP.
function streamRequest(connectTarget, method, requestPath, body, timeoutMs = 5000, secret = '') {
  return new Promise((resolve) => {
    let done = false
    const finish = (error, status, data) => {
      if (done) return
      done = true
      try { sock.destroy() } catch { /* noop */ }
      resolve({ ok: !error && status >= 200 && status < 300, status, data, error })
    }
    let sock
    try {
      sock = connectTarget.socket
        ? net.connect(connectTarget.socket)
        : net.connect(connectTarget.port, connectTarget.host)
    } catch (err) {
      finish(err.message, 0, null)
      return
    }
    const chunks = []
    sock.setTimeout(timeoutMs)
    sock.on('connect', () => {
      const payload = body ? JSON.stringify(body) : ''
      const head = [
        `${method} ${requestPath} HTTP/1.1`,
        `Host: ${connectTarget.host || 'localhost'}`,
        'Connection: close',
        'User-Agent: dsh-vpn',
      ]
      if (secret) head.push(`Authorization: Bearer ${secret}`)
      if (payload) head.push('Content-Type: application/json', `Content-Length: ${Buffer.byteLength(payload)}`)
      sock.write(head.join('\r\n') + '\r\n\r\n' + payload)
    })
    sock.on('data', (chunk) => { chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)) })
    sock.on('timeout', () => finish('timeout', 0, null))
    sock.on('error', (err) => finish(err.message, 0, null))
    sock.on('close', () => {
      if (done) return
      const raw = Buffer.concat(chunks)
      const sep = raw.indexOf(Buffer.from('\r\n\r\n'))
      if (sep < 0) return finish('bad response', 0, null)
      const head = raw.subarray(0, sep).toString('utf8')
      const status = Number((head.split('\r\n')[0].match(/HTTP\/1\.[01]\s+(\d+)/) || [])[1] || 0)
      let bodyBuf = raw.subarray(sep + 4)
      if (/transfer-encoding:\s*chunked/i.test(head)) bodyBuf = dechunk(bodyBuf)
      let data = null
      const bodyText = bodyBuf.toString('utf8')
      try { data = bodyText ? JSON.parse(bodyText) : null } catch { data = bodyText }
      finish(null, status, data)
    })
  })
}

// TLS CONNECT probe through the proxy port (same semantics as index.js).
function tlsProbeViaProxy(proxyPort, host, port, timeoutMs = 9000) {
  return new Promise((resolve) => {
    let tunnel = null
    let done = false
    const finish = (ok) => {
      if (done) return
      done = true
      try { req.destroy() } catch { /* noop */ }
      try { if (tunnel) tunnel.destroy() } catch { /* noop */ }
      resolve(ok)
    }
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${host}:${port}`,
      timeout: timeoutMs,
    })
    req.once('connect', (res, socket) => {
      if (!res || res.statusCode !== 200) {
        try { socket.destroy() } catch { /* noop */ }
        finish(false)
        return
      }
      // The handed-over CONNECT socket has no other listener, and a reset that
      // arrives while the TLS handshake runs would be an unhandled 'error'
      // event — an uncaught exception that exits the whole host (crash
      // 2026-10-04 / 2026-10-10). Guard it before tls.connect wraps it.
      socket.on('error', () => { /* consumed by the tls layer below */ })
      tunnel = tls.connect({ socket, servername: host, timeout: timeoutMs }, () => finish(true))
      tunnel.on('timeout', () => finish(false))
      tunnel.on('error', () => finish(false))
    })
    req.once('timeout', () => finish(false))
    // Permanent (never `once`): finish() destroys this request, and destroying a
    // request whose only error listener was already consumed would surface as an
    // unhandled 'error' event on the host.
    req.on('error', () => finish(false))
    req.end()
  })
}

// ── manager ──────────────────────────────────────────────────────────────────

function createClashManager(config = {}) {
  const verge = IS_WIN ? readWindowsVergeSettings() : null
  const cfg = {
    appPath: String(config.clashAppPath || defaultAppPath()),
    socketPath: String(config.clashSocketPath || defaultSocketPath()),
    controllerHost: String(config.clashControllerHost || verge?.host || '127.0.0.1'),
    controllerPort: Number(config.clashControllerPort) > 0 ? Number(config.clashControllerPort) : (verge?.port || 9097),
    controllerSecret: String(config.clashControllerSecret !== undefined ? config.clashControllerSecret : (verge?.secret || '')),
    port: Number(config.clashPort) > 0 ? Number(config.clashPort) : 0,
    startApp: config.clashStartApp !== false,
    autoSelectNode: config.clashAutoSelectNode !== false,
    delayTestUrl: String(config.clashDelayTestUrl || 'https://www.gstatic.com/generate_204'),
    delayTimeoutMs: Math.max(1000, Number(config.clashDelayTimeoutMs) || 3000),
    maxNodeTries: Math.max(1, Number(config.clashMaxNodeTries) || 20),
    startTimeoutMs: Math.max(5000, Number(config.clashStartTimeoutMs) || 30000),
    probeTargets: PROBE_TARGETS,
    // Protocol preference: only these leaf types are auto-selected (Vless
    // first); banTypes are NEVER selected even as a fallback. ss is banned.
    preferTypes: Array.isArray(config.clashPreferTypes) && config.clashPreferTypes.length > 0
      ? config.clashPreferTypes.map(String)
      : ['Vless'],
    banTypes: Array.isArray(config.clashBanTypes) && config.clashBanTypes.length > 0
      ? config.clashBanTypes.map(String)
      : ['Shadowsocks'],
  }
  const state = {
    mode: 'stopped', // stopped | running | degraded
    port: 0,
    node: '',
    group: '',
    lastError: null,
    startedAt: null,
    busy: null,
  }

  function controllerTarget() {
    if (IS_WIN) return { host: cfg.controllerHost, port: cfg.controllerPort }
    return { socket: cfg.socketPath }
  }

  function api(method, requestPath, body, timeoutMs) {
    return streamRequest(controllerTarget(), method, requestPath, body, timeoutMs, cfg.controllerSecret)
  }

  function appExists() {
    return cfg.appPath && fs.existsSync(cfg.appPath)
  }

  async function coreAlive() {
    const r = await api('GET', '/version', null, 2000)
    return r.ok && r.data && r.data.version
  }

  async function readConfigs() {
    const r = await api('GET', '/configs', null, 4000)
    if (!r.ok || !r.data) return { mode: '', port: 0 }
    let port = cfg.port
    if (!port && Number(r.data['mixed-port']) > 0) port = Number(r.data['mixed-port'])
    if (!port && Number(r.data.port) > 0) port = Number(r.data.port)
    return { mode: String(r.data.mode || ''), port }
  }

  // Resolve the currently selected real node: walk the groups (Selector /
  // URLTest / Fallback), return the first `now` that is an actual node.
  // Two passes: pass 0 prefers a `now` whose leaf type is Vless (the plugin's
  // preferred protocol — see clashPreferTypes), pass 1 accepts any non-special.
  // All matching is by proxy TYPE (state), never by node name.
  async function currentSelection() {
    const r = await api('GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) return { node: '', group: '' }
    const proxies = r.data.proxies
    for (let pass = 0; pass < 2; pass += 1) {
      for (const [name, p] of Object.entries(proxies)) {
        if (!p || !GROUP_TYPES.has(p.type)) continue // only groups are walked
        const now = String(p.now || '')
        if (!now) continue
        const leaf = proxies[now]
        if (!leaf || SPECIAL_TYPES.has(leaf.type)) continue // DIRECT/REJECT/etc. by type
        if (pass === 0 && !cfg.preferTypes.includes(leaf.type)) continue
        return { node: now, group: name }
      }
    }
    return { node: '', group: '' }
  }

  async function nodeDelay(nodeName) {
    const url = encodeURIComponent(cfg.delayTestUrl)
    const name = encodeURIComponent(nodeName)
    const r = await api('GET', `/proxies/${name}/delay?url=${url}&timeout=${cfg.delayTimeoutMs}`, null, cfg.delayTimeoutMs + 2000)
    if (!r.ok || !r.data) return null
    const delay = Number(r.data.delay)
    return Number.isFinite(delay) && delay >= 0 ? delay : null
  }

  // Delay-test up to cfg.maxNodeTries candidates (concurrently, batched) and
  // return the lowest-latency healthy node name, or ''.
  async function bestInPool(pool) {
    const tries = Math.min(cfg.maxNodeTries, pool.length)
    const batchSize = 8
    const results = []
    for (let i = 0; i < tries; i += batchSize) {
      const batch = pool.slice(i, Math.min(i + batchSize, tries))
      const delays = await Promise.all(batch.map(async (l) => ({ name: l.name, delay: await nodeDelay(l.name) })))
      for (const d of delays) {
        if (d.delay !== null) results.push(d)
      }
      if (results.length >= 5) break // enough healthy candidates — stop probing
    }
    if (results.length === 0) return ''
    results.sort((a, b) => a.delay - b.delay)
    return results[0].name
  }

  // Pick the best healthy node from the whole proxy pool:
  //  1. only nodes whose protocol type is in cfg.preferTypes (default Vless)
  //     are considered — Shadowsocks and other types are never selected;
  //  2. all candidates are delay-tested and the LOWEST-latency healthy node
  //     wins ("自动选择最优");
  //  3. if the preferred pool yields nothing healthy, fall back to any other
  //     leaf node type (still never ss) so the tunnel can still come up.
  // Only called when the tunnel probe failed, so a working user selection is
  // never touched. Returns the selected node name or ''.
  async function pickBestNode() {
    const r = await api('GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) return ''
    const proxies = r.data.proxies
    const members = new Set()
    for (const p of Object.values(proxies)) {
      if (!p || !GROUP_TYPES.has(p.type)) continue
      for (const member of Array.isArray(p.all) ? p.all : []) {
        if (typeof member === 'string' && member.length > 0) members.add(member)
      }
    }
    // Leaf nodes only — state matching by proxy type: a leaf is neither a
    // group type nor a special type. No name-prefix/name-string matching:
    // real node names like "[vless]HK..." are leaves and must survive.
    const leaves = []
    for (const name of members) {
      const p = proxies[name]
      if (!p || !isLeafProxy(p)) continue
      leaves.push({ name, type: p.type })
    }
    if (leaves.length === 0) return ''
    // Preferred pool first (Vless), then any other non-ss leaf as fallback.
    const preferred = leaves.filter((l) => cfg.preferTypes.includes(l.type))
    const fallback = leaves.filter((l) => !cfg.banTypes.includes(l.type) && !cfg.preferTypes.includes(l.type))
    const pools = [preferred, fallback].filter((p) => p.length > 0)
    for (const pool of pools) {
      const best = await bestInPool(pool)
      if (best) return best
    }
    return ''
  }

  // Apply a node to the groups that contain it (GLOBAL is skipped by its
  // special type, not by name). Prefer groups whose current selection is
  // dead or special, so we don't fight a working manual pick. Returns the
  // number of groups updated.
  async function applyNodeToGroups(nodeName) {
    const r = await api('GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) return 0
    const proxies = r.data.proxies
    let selected = 0
    for (const [name, p] of Object.entries(proxies)) {
      if (!p || !GROUP_TYPES.has(p.type)) continue
      if (p.type === 'Selector' && name === 'GLOBAL') continue // the catch-all selector
      if (!Array.isArray(p.all) || !p.all.includes(nodeName)) continue
      const now = String(p.now || '')
      const nowLeaf = now ? proxies[now] : null
      const nowHealthy = now && nowLeaf && !SPECIAL_TYPES.has(nowLeaf.type) ? await nodeDelay(now) : null
      if (nowHealthy !== null) continue // this group already works — leave it
      const put = await api('PUT', `/proxies/${encodeURIComponent(name)}`, { name: nodeName }, 4000)
      if (put.ok) selected += 1
      if (selected >= 3) break
    }
    return selected
  }

  // ── AI-driven smart node switching ─────────────────────────────────────────
  //
  // selectNode({ node?, country?, group?, preferTypes? }) — pick a node from a
  // target pool and apply it. Matching is by TEXT:
  //   - node: exact or substring node name match;
  //   - country: Chinese / English / short-code text (e.g. "美国" / "US" /
  //     "United States"), resolved through COUNTRY_ALIASES;
  //   - group: target pool name (default: the largest leaf pool).
  // The chosen node is delay-tested among the matching candidates and the
  // LOWEST-latency healthy one wins. Returns a report.

  function defaultGroupName(proxies) {
    let best = ''
    let bestCount = -1
    for (const [name, p] of Object.entries(proxies)) {
      if (!p || !GROUP_TYPES.has(p.type)) continue
      if (p.type === 'Selector' && name === 'GLOBAL') continue
      const count = (Array.isArray(p.all) ? p.all : []).length
      if (count > bestCount) {
        bestCount = count
        best = name
      }
    }
    return best
  }

  async function selectNode({ node = '', country = '', group = '' } = {}) {
    const r = await api('GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) {
      return { ok: false, error: r.error || 'cannot read proxies', node: '', group: '' }
    }
    const proxies = r.data.proxies
    const targetGroup = group || defaultGroupName(proxies)
    const grp = proxies[targetGroup]
    if (!grp || !GROUP_TYPES.has(grp.type)) {
      return { ok: false, error: `group "${targetGroup}" not found`, node: '', group: targetGroup }
    }
    const members = Array.isArray(grp.all) ? grp.all : []

    // Candidate leaves in the target pool (state matching by type only).
    const candidates = []
    for (const name of members) {
      const p = proxies[name]
      if (!p || !isLeafProxy(p)) continue
      candidates.push({ name, type: p.type })
    }

    // Filter by node name / country / protocol preference.
    let filtered = candidates
    if (node) {
      const q = String(node).toLowerCase()
      const exact = candidates.filter((c) => c.name === node)
      filtered = exact.length > 0
        ? exact
        : candidates.filter((c) => c.name.toLowerCase().includes(q))
      if (filtered.length === 0) {
        return { ok: false, error: `node "${node}" not found in group "${targetGroup}"`, node: '', group: targetGroup }
      }
    } else if (country) {
      const code = resolveCountryCode(country)
      if (!code) {
        return { ok: false, error: `unknown country "${country}" (try 美国/US/Japan/香港...)`, node: '', group: targetGroup }
      }
      filtered = candidates.filter((c) => nodeMatchesCountry(c.name, code))
      if (filtered.length === 0) {
        return { ok: false, error: `no node for country "${country}" (${code}) in group "${targetGroup}"`, node: '', group: targetGroup }
      }
    }
    // Prefer the configured protocols (Vless first), fall back to others
    // (still never banned types).
    const preferred = filtered.filter((c) => cfg.preferTypes.includes(c.type))
    const fallback = filtered.filter((c) => !cfg.banTypes.includes(c.type) && !cfg.preferTypes.includes(c.type))
    const pools = [preferred, fallback].filter((p) => p.length > 0)
    let picked = ''
    let pickedDelay = null
    for (const pool of pools) {
      const delays = await Promise.all(pool.slice(0, Math.min(cfg.maxNodeTries, pool.length)).map(async (c) => ({ name: c.name, delay: await nodeDelay(c.name) })))
      const healthy = delays.filter((d) => d.delay !== null)
      if (healthy.length === 0) continue
      healthy.sort((a, b) => a.delay - b.delay)
      picked = healthy[0].name
      pickedDelay = healthy[0].delay
      break
    }
    if (!picked) {
      return { ok: false, error: `no healthy node matching the request in group "${targetGroup}"`, node: '', group: targetGroup }
    }
    const put = await api('PUT', `/proxies/${encodeURIComponent(targetGroup)}`, { name: picked }, 4000)
    if (!put.ok) {
      return { ok: false, error: `failed to select node: ${put.error || put.status}`, node: picked, group: targetGroup, delayMs: pickedDelay }
    }
    state.node = picked
    state.group = targetGroup
    return { ok: true, node: picked, group: targetGroup, delayMs: pickedDelay, type: proxies[picked]?.type || '' }
  }

  // List all pools and their nodes with detected country + type, for AI
  // decision making.
  async function listNodes() {
    const r = await api('GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) return { ok: false, error: r.error || 'cannot read proxies', groups: [] }
    const proxies = r.data.proxies
    const groups = []
    for (const [name, p] of Object.entries(proxies)) {
      if (!p || !GROUP_TYPES.has(p.type)) continue
      const nodes = []
      for (const member of Array.isArray(p.all) ? p.all : []) {
        const lp = proxies[member]
        if (!lp || !isLeafProxy(lp)) continue
        let country = ''
        for (const code of Object.keys(COUNTRY_ALIASES)) {
          if (nodeMatchesCountry(member, code)) { country = code; break }
        }
        nodes.push({ name: member, type: lp.type, country })
      }
      groups.push({
        name,
        type: p.type,
        now: String(p.now || ''),
        nodeCount: nodes.length,
        nodes,
      })
    }
    return { ok: true, groups }
  }

  async function runProbeOnPort(port) {
    if (!(await tcpAlive(port, '127.0.0.1', 600))) return { listening: false, proxyOk: false, results: [] }
    const results = []
    for (const target of cfg.probeTargets) {
      results.push({ label: target.label, ok: await tlsProbeViaProxy(port, target.host, target.port, 7000) })
    }
    return { listening: true, proxyOk: results.some((res) => res.ok), results }
  }

  async function status() {
    const up = await coreAlive()
    const cfgRes = up ? await readConfigs() : { mode: '', port: 0 }
    const port = cfgRes.port || cfg.port
    const alive = port ? await tcpAlive(port, '127.0.0.1', 600) : false
    const sel = up ? await currentSelection() : { node: '', group: '' }
    state.port = port
    state.mode = up && alive ? 'running' : (up ? 'degraded' : 'stopped')
    return {
      available: appExists(),
      appPath: cfg.appPath,
      controller: IS_WIN ? `${cfg.controllerHost}:${cfg.controllerPort}` : cfg.socketPath,
      coreUp: up,
      mode: cfgRes.mode,
      source: 'app',
      port,
      proxyUrl: port ? `http://127.0.0.1:${port}` : null,
      socksUrl: port ? `socks5h://127.0.0.1:${port}` : null,
      proxyActive: up && alive,
      node: sel.node,
      group: sel.group,
      lastError: state.lastError,
      startedAt: state.startedAt,
      delayTestUrl: cfg.delayTestUrl,
    }
  }

  async function ensure() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      const quick = await status()
      if (quick.proxyActive && quick.port) {
        state.lastError = null
        state.startedAt = state.startedAt ?? Date.now()
        return status()
      }

      // Core down → optionally launch the app and wait for the controller.
      if (!quick.coreUp) {
        if (cfg.startApp && appExists()) {
          try {
            if (IS_WIN) {
              spawn(cfg.appPath, [], { stdio: 'ignore', detached: true, windowsHide: true }).unref()
            } else {
              spawn('open', ['-a', cfg.appPath], { stdio: 'ignore', detached: true }).unref()
            }
          } catch (err) {
            state.lastError = `failed to launch Clash Verge: ${err.message}`
            return status()
          }
          const deadline = Date.now() + cfg.startTimeoutMs
          let up = false
          while (Date.now() < deadline) {
            if (await coreAlive()) { up = true; break }
            await SLEEP(800)
          }
          if (!up) {
            state.lastError = `Clash Verge launched but its core never came up within ${Math.round(cfg.startTimeoutMs / 1000)}s — is the app logged in / configured?`
            return status()
          }
        } else {
          state.lastError = `Clash Verge core not reachable (${IS_WIN ? `${cfg.controllerHost}:${cfg.controllerPort}` : cfg.socketPath})${appExists() ? '' : ' and app not found'}; install Clash Verge or check the service`
          return status()
        }
      }

      // Port + tunnel verification.
      const cfgRes = await readConfigs()
      const port = cfgRes.port || cfg.port
      if (!port) {
        state.lastError = 'Clash core is up but no mixed-port is configured (check Clash Verge proxy settings)'
        return status()
      }
      state.port = port
      let probe = await runProbeOnPort(port)
      if (!probe.proxyOk && cfg.autoSelectNode) {
        const picked = await pickBestNode()
        if (picked) {
          state.node = picked
          await applyNodeToGroups(picked)
          probe = await runProbeOnPort(port)
          if (probe.proxyOk) state.lastError = null
          else state.lastError = `selected node "${picked}" but the tunnel still fails`
        } else {
          state.lastError = 'tunnel probe failed and no healthy node found among candidates'
        }
      } else if (!probe.proxyOk) {
        state.lastError = 'tunnel probe failed (google/github unreachable through Clash Verge)'
      } else {
        state.lastError = null
      }
      state.mode = probe.proxyOk ? 'running' : 'degraded'
      if (probe.proxyOk) state.startedAt = state.startedAt ?? Date.now()
      return status()
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  // stop() only clears our adoption state — the app keeps running untouched.
  async function stop() {
    state.mode = 'stopped'
    state.lastError = null
    return status()
  }

  async function netcheck(url) {
    let host = 'www.google.com'
    let targetPort = 443
    try {
      const parsed = new URL(url)
      host = parsed.hostname
      targetPort = parsed.port ? Number(parsed.port) : (parsed.protocol === 'http:' ? 80 : 443)
    } catch {
      return { url, host, port: 0, direct: false, viaProxy: false, error: `invalid url: ${url}` }
    }
    const up = await coreAlive()
    const port = (up ? (await readConfigs()).port : 0) || cfg.port
    const viaProxy = port ? await tlsProbeViaProxy(port, host, targetPort, 9000) : false
    return { url, host, port, direct: false, viaProxy }
  }

  function dispose() {
    state.busy = null
  }

  return {
    status,
    ensure,
    stop,
    netcheck,
    selectNode,
    listNodes,
    dispose,
    resolveInstall() {
      return appExists() ? { appPath: cfg.appPath } : null
    },
    // Standalone test hooks (not used by the orchestrator).
    _test: {
      pickBestNode,
      applyNodeToGroups,
      currentSelection,
      resolveCountryCode,
      nodeMatchesCountry,
      preferTypes: cfg.preferTypes,
      banTypes: cfg.banTypes,
      delayTestUrl: cfg.delayTestUrl,
    },
  }
}

export {
  createClashManager,
  tlsProbeViaProxy,
  streamRequest,
  defaultSocketPath,
  resolveCountryCode,
  nodeMatchesCountry,
  COUNTRY_ALIASES,
}

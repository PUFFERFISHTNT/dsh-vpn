// clash.js — Clash Verge (Rev) provider for macOS (adopt-style).
//
// The user runs Clash Verge / Clash Verge Rev with its verge-mihomo core as a
// root system service. The core exposes:
//   - an external controller over a UNIX socket (no secret needed on the
//     local socket):
//       /var/run/clash-verge-service/users/<uid>/verge-mihomo.sock
//   - an HTTP/SOCKS mixed proxy on 127.0.0.1:7897 (read from GET /configs).
//
// This provider ADOPTS that tunnel — it never spawns its own core and never
// kills the app (same "external GUI" contract as v2rayN):
//   - detect: the controller socket answers /version;
//   - port: mixed-port from GET /configs (fallback clashPort config);
//   - verify: TLS probe of google/github through the proxy port;
//   - node health (clashAutoSelectNode, default on): when the tunnel probe
//     fails, query GET /proxies, delay-test the group members
//     (GET /proxies/<name>/delay), and select the first healthy node
//     (PUT /proxies/<group>) — so the plugin uses Clash Verge's own nodes;
//   - launch (clashStartApp, default on): if the core is down, `open` the app
//     and wait for the socket/port to come up.
//
// Config (all optional):
//   - clashAppPath: the .app bundle (default /Applications/Clash Verge.app)
//   - clashSocketPath: controller socket (default auto-derived from uid)
//   - clashPort: explicit mixed port (0 = read from /configs)
//   - clashStartApp: launch the app when the core is down (default true)
//   - clashAutoSelectNode: pick a healthy node when the tunnel probe fails
//   - clashDelayTestUrl / clashDelayTimeoutMs: node latency test params
//   - clashMaxNodeTries: how many candidate nodes to test before giving up
//   - clashStartTimeoutMs: how long to wait for the core after launching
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

const PROBE_TARGETS = [
  { host: 'www.google.com', port: 443, label: 'google' },
  { host: 'github.com', port: 443, label: 'github' },
]
const SLEEP = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

function defaultSocketPath() {
  try {
    const uid = typeof process.getuid === 'function' ? process.getuid() : 501
    return `/var/run/clash-verge-service/users/${uid}/verge-mihomo.sock`
  } catch {
    return '/var/run/clash-verge-service/users/501/verge-mihomo.sock'
  }
}

function defaultAppPath() {
  if (fs.existsSync('/Applications/Clash Verge.app')) return '/Applications/Clash Verge.app'
  if (fs.existsSync('/Applications/Clash Verge Rev.app')) return '/Applications/Clash Verge Rev.app'
  return '/Applications/Clash Verge.app'
}

// ── tiny HTTP/1.1 client over a UNIX socket (mihomo external controller) ────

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

function socketRequest(socketPath, method, requestPath, body, timeoutMs = 5000) {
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
      sock = net.connect(socketPath)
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
        'Host: localhost',
        'Connection: close',
        'User-Agent: dsh-vpn-mac',
      ]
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
    let done = false
    const finish = (ok) => {
      if (done) return
      done = true
      try { req.destroy() } catch { /* noop */ }
      try { tunnel.destroy() } catch { /* noop */ }
      resolve(ok)
    }
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${host}:${port}`,
      timeout: timeoutMs,
    })
    let tunnel = null
    req.once('connect', (res, socket) => {
      if (!res || res.statusCode !== 200) {
        try { socket.destroy() } catch { /* noop */ }
        finish(false)
        return
      }
      tunnel = tls.connect({ socket, servername: host, timeout: timeoutMs }, () => finish(true))
      tunnel.once('timeout', () => finish(false))
      tunnel.once('error', () => finish(false))
    })
    req.once('timeout', () => finish(false))
    req.once('error', () => finish(false))
    req.end()
  })
}

// ── manager ──────────────────────────────────────────────────────────────────

function createClashManager(config = {}) {
  const cfg = {
    appPath: String(config.clashAppPath || defaultAppPath()),
    socketPath: String(config.clashSocketPath || defaultSocketPath()),
    port: Number(config.clashPort) > 0 ? Number(config.clashPort) : 0,
    startApp: config.clashStartApp !== false,
    autoSelectNode: config.clashAutoSelectNode !== false,
    delayTestUrl: String(config.clashDelayTestUrl || 'https://www.gstatic.com/generate_204'),
    delayTimeoutMs: Math.max(1000, Number(config.clashDelayTimeoutMs) || 3000),
    maxNodeTries: Math.max(1, Number(config.clashMaxNodeTries) || 6),
    startTimeoutMs: Math.max(5000, Number(config.clashStartTimeoutMs) || 30000),
    probeTargets: PROBE_TARGETS,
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

  function appExists() {
    return cfg.appPath && fs.existsSync(cfg.appPath)
  }

  async function coreAlive() {
    if (!fs.existsSync(cfg.socketPath)) return false
    const r = await socketRequest(cfg.socketPath, 'GET', '/version', null, 2000)
    return r.ok && r.data && r.data.version
  }

  async function readConfigs() {
    const r = await socketRequest(cfg.socketPath, 'GET', '/configs', null, 4000)
    if (!r.ok || !r.data) return { mode: '', port: 0 }
    let port = cfg.port
    if (!port && Number(r.data['mixed-port']) > 0) port = Number(r.data['mixed-port'])
    if (!port && Number(r.data.port) > 0) port = Number(r.data.port)
    return { mode: String(r.data.mode || ''), port }
  }

  // Resolve the currently selected real node: walk the groups (Selector /
  // URLTest / Fallback), return the first `now` that is an actual node.
  async function currentSelection() {
    const r = await socketRequest(cfg.socketPath, 'GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) return { node: '', group: '' }
    const skip = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'COMPATIBLE', 'PASS'])
    for (const [name, p] of Object.entries(r.data.proxies)) {
      if (!p || !p.now) continue
      if (p.type !== 'Selector' && p.type !== 'URLTest' && p.type !== 'Fallback') continue
      if (name.startsWith('[') || name === 'GLOBAL') continue
      const now = String(p.now)
      if (skip.has(now)) continue
      return { node: now, group: name }
    }
    return { node: '', group: '' }
  }

  async function nodeDelay(nodeName) {
    const url = encodeURIComponent(cfg.delayTestUrl)
    const name = encodeURIComponent(nodeName)
    const r = await socketRequest(cfg.socketPath, 'GET', `/proxies/${name}/delay?url=${url}&timeout=${cfg.delayTimeoutMs}`, null, cfg.delayTimeoutMs + 2000)
    if (!r.ok || !r.data) return null
    const delay = Number(r.data.delay)
    return Number.isFinite(delay) && delay >= 0 ? delay : null
  }

  // Delay-test candidate nodes from the proxy groups and select the first
  // healthy one. Only called when the tunnel probe failed, so a working
  // user selection is never touched. Returns the selected node name or ''.
  async function fixNodeSelection() {
    const r = await socketRequest(cfg.socketPath, 'GET', '/proxies', null, 4000)
    if (!r.ok || !r.data || !r.data.proxies) return ''
    const proxies = r.data.proxies
    const groups = []
    const candidates = []
    const seen = new Set()
    for (const [name, p] of Object.entries(proxies)) {
      if (!p) continue
      if (p.type === 'Selector' || p.type === 'URLTest' || p.type === 'Fallback') {
        groups.push({ name, now: p.now, all: Array.isArray(p.all) ? p.all : [] })
        for (const member of groups[groups.length - 1].all) {
          if (typeof member !== 'string') continue
          if (member === 'DIRECT' || member === 'REJECT' || member === 'REJECT-DROP' || member === 'COMPATIBLE' || member === 'PASS') continue
          if (member.startsWith('[') || proxies[member] === undefined || !proxies[member]) continue
          if (seen.has(member)) continue
          seen.add(member)
          candidates.push(member)
        }
      }
    }
    if (candidates.length === 0) return ''
    // Test candidates in order; pick the first healthy one.
    let healthy = ''
    const tries = Math.min(cfg.maxNodeTries, candidates.length)
    for (let i = 0; i < tries; i += 1) {
      const delay = await nodeDelay(candidates[i])
      if (delay !== null) { healthy = candidates[i]; break }
    }
    if (!healthy) return ''
    // Select it in the groups that contain it (skip GLOBAL in rule mode; the
    // named groups are what rules route through). Prefer groups whose current
    // selection is DIRECT or dead, so we don't fight a working manual pick.
    let selected = 0
    for (const g of groups) {
      if (g.name === 'GLOBAL') continue
      if (!g.all.includes(healthy)) continue
      const currentHealthy = g.now && g.now !== 'DIRECT' && g.now !== 'REJECT' && g.now !== 'COMPATIBLE' && g.now !== 'PASS' ? await nodeDelay(g.now) : null
      if (currentHealthy !== null) continue // this group already works — leave it
      const put = await socketRequest(cfg.socketPath, 'PUT', `/proxies/${encodeURIComponent(g.name)}`, { name: healthy }, 4000)
      if (put.ok) selected += 1
      if (selected >= 3) break
    }
    return selected > 0 ? healthy : ''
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
      socketPath: cfg.socketPath,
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
            spawn('open', ['-a', cfg.appPath], { stdio: 'ignore', detached: true }).unref()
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
          state.lastError = `Clash Verge core not reachable (${cfg.socketPath})${appExists() ? '' : ' and app not found'}; install Clash Verge or check the service`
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
        const picked = await fixNodeSelection()
        if (picked) {
          state.node = picked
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
    dispose,
    resolveInstall() {
      return appExists() ? { appPath: cfg.appPath } : null
    },
  }
}

export { createClashManager, socketRequest, defaultSocketPath }

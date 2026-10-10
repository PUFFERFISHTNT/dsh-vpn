// dsh-vpn · veee provider — Veee VPN (Electron app) integration for macOS
// (Windows kept for reference). Zero third-party deps: node builtins only.
//
// Two operation modes:
//  - "auto" (full control): reads the logged-in session token from Veee's
//    LevelDB localStorage (the user must have logged in at least once), fetches
//    the line list from the Veee API, asks the server for the BEST line
//    ("最佳线路", linkBegin with the pseudo best line first, then the server's
//    top lines), drives the proxy core binary over its encrypted JSON-lines
//    stdin protocol on plugin-chosen ports, speed-tests each candidate and
//    keeps the first one that passes the speed gate. The GUI app is left
//    untouched. NOTE: the Windows helper core (resources\libs\win\Veee.exe)
//    does not exist on macOS — the Mac bundle ships libs/ios/Veee with a
//    different protocol, so on macOS auto mode is unavailable and we go
//    straight to gui mode (see below).
//  - "gui" (adopt): drive the Veee GUI itself over CDP (start it with
//    --remote-debugging-port, log in if a token is missing, click connect via
//    the Vue component) and reuse its live tunnel on 127.0.0.1:15236 (http) /
//    15235 (socks5). This is the primary mode on macOS.
//
// Upgrade safety (same rules as index.js): only node builtins, no top-level
// side effects, every entry point try/catch'd by the caller.

import path from 'node:path'
import fs from 'node:fs'
import net from 'node:net'
import http from 'node:http'
import https from 'node:https'
import tls from 'node:tls'
import crypto from 'node:crypto'
import os from 'node:os'
import { spawn, execFileSync } from 'node:child_process'
import { ensureGuiConnected, readGuiSession, getPageTarget, cdpEvaluate } from './veee-gui.js'

const DSH_HOME = process.env.DSH_HOME
  ?? (process.platform === 'darwin'
    ? path.join(process.env.HOME || '', 'Library', 'Application Support', 'dsh-desktop', 'harness')
    : process.env.USERPROFILE
      ? path.join(process.env.USERPROFILE, 'AppData', 'Roaming', 'dsh-desktop', 'harness')
      : process.cwd())
const RUN_DIR = path.join(DSH_HOME, 'vpn')
const DEFAULT_SESSION_FILE = path.join(RUN_DIR, 'veee-session.json')

// macOS layout (verified): the Electron GUI binary is the Squirrel-style
// launcher at /Applications/Veee.app/Contents/MacOS/Veee (spawning it with
// --remote-debugging-port works when ELECTRON_RUN_AS_NODE is removed from the
// env); the userData dir is ~/Library/Application Support/veee-desktop (not
// "Veee"); there is NO libs/win helper — the proxy core is
// Contents/Resources/libs/ios/Veee, driven internally by the GUI.
const MAC_GUI_PATH = '/Applications/Veee.app/Contents/MacOS/Veee'
const MAC_GUI_DIR = '/Applications/Veee.app/Contents/Resources'
const MAC_APP_ROOT = '/Applications/Veee.app'
const MAC_USER_DATA = path.join(process.env.HOME || '', 'Library', 'Application Support', 'veee-desktop')
const MAC_CORE_PATH = path.join(MAC_APP_ROOT, 'Contents', 'Resources', 'libs', 'ios', 'Veee')

const SECRET = Buffer.from('I9hAXhFLpuKfWcUTnSy3GNOCW1LQM5okvIbcLs8dXc5v', 'base64')
const CIPHER_KEY = crypto.createHash('sha256').update(SECRET).digest()
const CIPHER_IV = crypto.createHash('md5').update(SECRET).digest()
const DEFAULT_DNS = '180.76.76.76,223.5.5.5,119.29.29.29,144.114.114.114'
const PROBE_TARGETS = [
  { host: 'www.google.com', port: 443, label: 'google' },
  { host: 'github.com', port: 443, label: 'github' },
]
const SLEEP = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// ── crypto (matches Veee main.js: aes-256-cfb, key=sha256(secret), iv=md5(secret)) ──

function encrypt(obj) {
  const c = crypto.createCipheriv('aes-256-cfb', CIPHER_KEY, CIPHER_IV)
  return Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]).toString('base64')
}

function decrypt(b64) {
  const d = crypto.createDecipheriv('aes-256-cfb', CIPHER_KEY, CIPHER_IV)
  return Buffer.concat([d.update(Buffer.from(b64, 'base64')), d.final()]).toString('utf8')
}

// ── network primitives ───────────────────────────────────────────────────────

// ── socket safety rule (see the crash note above speedTest) ──────────────────
// EVERY socket this module creates gets a PERMANENT 'error' listener the moment
// it exists, and the listener is attached before anything can fail on it.
// A socket that emits 'error' with no listener is an unhandled 'error' event —
// an uncaught exception in the DSH host, which exits 1 and takes the desktop
// app down with it. Never `once('error')` on a socket we destroy ourselves:
// destroy() can emit one more error after the first was consumed.

function tcpAlive(port, host = '127.0.0.1', timeoutMs = 600) {
  return new Promise((resolve) => {
    let sock = null
    let done = false
    const finish = (ok) => {
      if (done) return
      done = true
      try { if (sock) sock.destroy() } catch { /* noop */ }
      resolve(ok)
    }
    try {
      sock = net.connect({ host, port })
    } catch {
      resolve(false)
      return
    }
    sock.setTimeout(timeoutMs, () => finish(false))
    sock.once('connect', () => finish(true))
    sock.on('error', () => finish(false))
  })
}

function tlsProbeDirect(host, port, timeoutMs = 6000) {
  return new Promise((resolve) => {
    let sock = null
    let done = false
    const finish = (ok) => {
      if (done) return
      done = true
      try { if (sock) sock.destroy() } catch { /* noop */ }
      resolve(ok)
    }
    try {
      sock = tls.connect({ host, port, servername: host, timeout: timeoutMs }, () => finish(true))
    } catch {
      resolve(false)
      return
    }
    sock.on('timeout', () => finish(false))
    sock.on('error', () => finish(false))
  })
}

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
      // The tunnel socket outlives the CONNECT request that carried it: nothing
      // else listens on it, so guard it BEFORE tls.connect wraps it (crash
      // 2026-10-04: ECONNRESET here was an uncaught exception).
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

async function runProbe(port, timeouts = {}) {
  const listening = await tcpAlive(port, '127.0.0.1', timeouts.tcp || 600)
  if (!listening) return { listening: false, proxyOk: false, results: [] }
  const results = []
  for (const target of PROBE_TARGETS) {
    results.push({ label: target.label, ok: await tlsProbeViaProxy(port, target.host, target.port, timeouts.tls || 7000) })
  }
  return { listening: true, proxyOk: results.some((r) => r.ok), results }
}

// Download N bytes through the HTTP proxy (CONNECT + TLS + GET) and report the
// effective throughput. Returns { ok, bytes, ms, kbps }.
//
// THIS IS THE FUNCTION THE DUAL-CHANNEL SPEED RACE CALLS (ensureCore races
// clash vs veee through it), and it is where the host used to die:
//
//   2026-10-06 16:47:53 and 2026-10-10 19:45:07, host log both times:
//     [dsh-vpn] speed race: veee=30152kbps vs clash=5481kbps -> veee
//     dsh: fatal uncaught exception: Error: Client network socket disconnected
//     before secure TLS connection was established     code: 'ECONNRESET'
//   -> host exits 1, the whole desktop app disappears.
//
// Why: the TLS tunnel only got an 'error' listener INSIDE the secureConnect
// callback, so an error raised while the handshake was still running (exactly
// what a provider switch does to in-flight connections) had no listener at all
// — an unhandled 'error' event is an uncaught exception. The CONNECT socket was
// unguarded too. Both are now attached synchronously, permanently, before
// anything can fail or be destroyed. Keep it that way.
function speedTest(proxyPort, url, { bytes = 2000000, timeoutMs = 12000 } = {}) {
  return new Promise((resolve) => {
    let u
    try {
      u = new URL(url)
    } catch {
      resolve({ ok: false, bytes: 0, ms: 0, kbps: 0, error: `invalid speed test url: ${url}` })
      return
    }
    if (u.protocol !== 'https:') {
      resolve({ ok: false, bytes: 0, ms: 0, kbps: 0, error: `speed test url must be https: ${url}` })
      return
    }
    const host = u.hostname
    const port = u.port ? Number(u.port) : 443
    let tunnel = null
    let connectReq = null
    let done = false
    let received = 0
    let startedAt = 0
    let hardTimer = null
    const elapsed = () => (startedAt ? Date.now() - startedAt : 0)
    const kbpsNow = () => {
      const ms = elapsed()
      return ms > 0 ? Math.round((received * 8) / ms) : 0
    }
    const finish = (result) => {
      if (done) return
      done = true
      if (hardTimer) { clearTimeout(hardTimer); hardTimer = null }
      // Both sockets keep a permanent error listener, so destroying them here
      // (even mid-handshake) can never raise an unhandled error.
      try { if (connectReq) connectReq.destroy() } catch { /* noop */ }
      try { if (tunnel) tunnel.destroy() } catch { /* noop */ }
      resolve(result)
    }
    connectReq = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${host}:${port}`,
      timeout: Math.min(8000, timeoutMs),
    })
    connectReq.once('connect', (res, socket) => {
      if (!res || res.statusCode !== 200) {
        try { socket.destroy() } catch { /* noop */ }
        finish({ ok: false, bytes: 0, ms: 0, kbps: 0, error: `CONNECT ${res ? res.statusCode : 'no response'}` })
        return
      }
      // Guard the handed-over CONNECT socket first: the request that carried it
      // is done, so nothing else is listening on it any more.
      socket.on('error', () => { /* the tunnel below reports the failure */ })
      tunnel = tls.connect({ socket, servername: host, timeout: timeoutMs }, () => {
        startedAt = Date.now()
        const pathPart = `${u.pathname}${u.search}`
        tunnel.write(`GET ${pathPart} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: dsh-vpn-speedtest/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n`)
        tunnel.on('data', (chunk) => { received += chunk.length })
        tunnel.on('end', () => {
          const ms = elapsed()
          finish({ ok: received > 0, bytes: received, ms, kbps: ms > 0 ? Math.round((received * 8) / ms) : 0 })
        })
      })
      // Attached synchronously, BEFORE the handshake can fail — a reset here is
      // the crash this function used to cause.
      tunnel.on('error', (err) => finish({ ok: received > 50000, bytes: received, ms: elapsed(), kbps: kbpsNow(), error: err.code || err.message }))
      tunnel.on('timeout', () => finish({ ok: received > 0, bytes: received, ms: elapsed(), kbps: kbpsNow(), error: 'tunnel timeout', partial: true }))
    })
    connectReq.once('timeout', () => { connectReq.destroy(); finish({ ok: false, bytes: 0, ms: 0, kbps: 0, error: 'connect timeout' }) })
    connectReq.on('error', (err) => finish({ ok: false, bytes: 0, ms: 0, kbps: 0, error: err.code || err.message }))
    connectReq.end()
    // hard cap so a hung tunnel can never block ensure() forever
    hardTimer = setTimeout(() => {
      const ms = elapsed()
      finish({ ok: received > 0, bytes: received, ms, kbps: ms > 0 ? Math.round((received * 8) / ms) : 0, error: 'hard timeout', partial: true })
    }, timeoutMs + 8000)
    if (hardTimer.unref) hardTimer.unref()
  })
}

function pickFreePort() {
  return new Promise((resolve) => {
    const srv = net.createServer()
    srv.once('error', () => resolve(0))
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port
      srv.close(() => resolve(port))
    })
  })
}

// ── install / process detection ──────────────────────────────────────────────

function isProcessRunning(name) {
  try {
    if (process.platform === 'darwin') {
      // name here is a process-name fragment like 'Veee' (from status());
      // match the Electron main binary path to avoid helper-process confusion.
      const out = execFileSync('pgrep', ['-fl', name], { encoding: 'utf8', timeout: 8000 })
      return /Veee\.app\/Contents\/MacOS\/Veee/.test(out)
    }
    const out = execFileSync('tasklist', ['/FI', `IMAGENAME eq ${name}`, '/NH'], { encoding: 'utf8', windowsHide: true, timeout: 8000 })
    return out.toLowerCase().includes(name.toLowerCase())
  } catch {
    return false
  }
}

// ── Veee session from LevelDB localStorage ───────────────────────────────────
// Chrome stores localStorage values in LevelDB files; tokens and the device id
// survive there as plain strings (verified against the live install).

function readVeeeSession(userDataDir) {
  if (!userDataDir) return null
  const dbDir = path.join(userDataDir, 'Local Storage', 'leveldb')
  let text = ''
  try {
    for (const file of fs.readdirSync(dbDir)) {
      if (!/\.(ldb|log)$/.test(file)) continue
      try {
        text += fs.readFileSync(path.join(dbDir, file), 'utf8')
      } catch { /* locked/rotating file — skip */ }
    }
  } catch {
    return null
  }
  const tokens = []
  const jwtRe = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g
  let m
  while ((m = jwtRe.exec(text))) tokens.push(m[0])
  let token = null
  let bestExp = 0
  for (const t of tokens) {
    try {
      const claims = JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString('utf8'))
      const exp = Number(claims && claims.exp) || 0
      if (exp > bestExp) {
        bestExp = exp
        token = t
      }
    } catch { /* malformed */ }
  }
  const macMatch = text.match(/w[0-9a-f]{32}/)
  return { token, macId: macMatch ? macMatch[0] : '', tokenExpMs: bestExp ? bestExp * 1000 : 0 }
}

// ── Veee API (mirrors the desktop app's axios calls) ─────────────────────────

function apiPost(base, pathname, body, { token, macId, timeoutMs = 15000 } = {}) {
  return new Promise((resolve) => {
    let url
    try {
      url = new URL(pathname, base)
    } catch {
      resolve({ code: -1, error: `invalid api base: ${base}` })
      return
    }
    const payload = JSON.stringify(body || {})
    const headers = {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payload),
      os: 'win',
      clientVersion: '3.0.2',
      appId: 'com.veee',
      channelId: 'win-official',
      deviceId: macId || '',
      osV: (os.release && os.release()) || '10.0.26100',
    }
    if (token) headers.Authorization = token
    const req = https.request(url, { method: 'POST', headers, timeout: timeoutMs }, (res) => {
      let buf = ''
      res.on('data', (chunk) => { buf += chunk })
      res.on('end', () => {
        try {
          resolve(JSON.parse(buf))
        } catch {
          resolve({ code: -1, error: `bad api response from ${pathname}` })
        }
      })
      // The response stream owns its socket: a reset that lands while the body
      // is still streaming (a provider switch does exactly that) emits 'error'
      // HERE, never on the request below.
      res.on('error', (err) => resolve({ code: -1, error: `api response ${pathname}: ${err.code || err.message}` }))
    })
    req.on('timeout', () => { req.destroy(); resolve({ code: -1, error: `api timeout: ${pathname}` }) })
    req.on('error', (err) => resolve({ code: -1, error: `api error ${pathname}: ${err.code || err.message}` }))
    req.end(payload)
  })
}

// the app base64-encodes msg strings (cn/en); decode for readable errors
function decodeMsg(msg) {
  try {
    if (!msg) return ''
    const raw = typeof msg === 'string' ? msg : (msg.cn || msg.en || '')
    return Buffer.from(raw, 'base64').toString('utf8') || raw
  } catch {
    return ''
  }
}

function lineName(line) {
  try {
    if (!line || !line.name) return line && line.country ? line.country : '?'
    const cn = line.name.cn || line.name.en || ''
    return cn || line.country || '?'
  } catch {
    return '?'
  }
}

// ── helper client (encrypted JSON-lines protocol over stdin/stdout) ──────────

function createHelperClient(exe, cwd) {
  let child = null
  let rid = 0
  let buf = ''
  let closed = false
  const pending = new Map()

  function ensureSpawn() {
    if (child && !child.killed && !closed) return child
    closed = false
    buf = ''
    child = spawn(exe, [], { cwd, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      buf += chunk
      let idx
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim()
        buf = buf.slice(idx + 1)
        if (!line || line === 'started') continue
        let msg = null
        try {
          msg = JSON.parse(decrypt(line))
        } catch {
          continue
        }
        const cb = pending.get(msg && msg.rid)
        if (cb) {
          pending.delete(msg.rid)
          cb(msg)
        }
      }
    })
    child.stderr.on('data', (chunk) => {
      try { console.error(`[dsh-vpn] helper stderr:`, String(chunk).slice(0, 300)) } catch { /* noop */ }
    })
    // The pipes are sockets too: a helper that dies mid-command closes them
    // under us, and an unhandled 'error' on the stream is the same uncaught
    // exception that used to take the host down. Swallow: exit/spawn handlers
    // below already fail the pending commands properly.
    child.stdout.on('error', () => { /* handled by exit/error below */ })
    child.stderr.on('error', () => { /* handled by exit/error below */ })
    child.stdin.on('error', () => { /* a write to a dead helper reports via the catch below */ })
    child.on('exit', () => {
      closed = true
      const entries = [...pending.entries()]
      pending.clear()
      for (const [, cb] of entries) cb({ status: -1, error: 'helper exited' })
    })
    child.on('error', () => {
      closed = true
      const entries = [...pending.entries()]
      pending.clear()
      for (const [, cb] of entries) cb({ status: -1, error: 'helper spawn failed' })
    })
    return child
  }

  function cmd(name, body, timeoutMs = 10000) {
    return new Promise((resolve) => {
      let c
      try {
        c = ensureSpawn()
      } catch (err) {
        resolve({ status: -1, error: `helper spawn failed: ${err.message}` })
        return
      }
      const id = ++rid
      const timer = setTimeout(() => {
        pending.delete(id)
        resolve({ status: -1, error: `helper command "${name}" timed out` })
      }, timeoutMs)
      pending.set(id, (msg) => {
        clearTimeout(timer)
        resolve(msg)
      })
      const req = { rid: id, t: Math.floor(Date.now() / 1000), cmd: name, body: body === null || body === undefined ? 'null' : JSON.stringify(body) }
      try {
        c.stdin.write(encrypt(req) + '\n')
      } catch (err) {
        clearTimeout(timer)
        pending.delete(id)
        resolve({ status: -1, error: `helper write failed: ${err.message}` })
      }
    })
  }

  function kill() {
    closed = true
    if (child) {
      try { child.kill() } catch { /* noop */ }
      child = null
    }
    const entries = [...pending.entries()]
    pending.clear()
    for (const [, cb] of entries) cb({ status: -1, error: 'helper stopped' })
  }

  return {
    cmd,
    kill,
    get alive() {
      return !!child && !child.killed && !closed
    },
  }
}

// ── manager ──────────────────────────────────────────────────────────────────

function createVeeeManager(config = {}) {
  const cfg = {
    guiPath: String(config.veeeGuiPath || ''),
    helperExe: String(config.veeePath || ''),
    apiBase: String(config.veeeApiBase || 'https://cdn.kisslucky.com:9527'),
    userDataDir: String(config.veeeUserDataDir || (process.platform === 'darwin' ? MAC_USER_DATA : process.env.APPDATA ? path.join(process.env.APPDATA, 'Veee') : '')),
    guiPort: Number(config.veeeGuiPort) > 0 ? Number(config.veeeGuiPort) : 15236,
    socksPort: Number(config.veeeSocksPort) > 0 ? Number(config.veeeSocksPort) : 0,
    httpPort: Number(config.veeeHttpPort) > 0 ? Number(config.veeeHttpPort) : 0,
    minSpeedKbps: Number(config.veeeMinSpeedKbps) >= 0 ? Number(config.veeeMinSpeedKbps) : 2048,
    maxLines: Math.max(1, Number(config.veeeMaxLines) || 3),
    speedTestUrl: String(config.veeeSpeedTestUrl || 'https://speed.cloudflare.com/__down?bytes=2000000'),
    speedTestBytes: Number(config.veeeSpeedTestBytes) > 0 ? Number(config.veeeSpeedTestBytes) : 2000000,
    speedTestTimeoutMs: Math.max(5000, Number(config.veeeSpeedTestTimeoutMs) || 12000),
    startGui: config.veeeStartGui !== false,
    // GUI auto-login (CDP): account/password let the plugin log into the Veee
    // app itself and click connect, so `vpn ensure` fully self-serves.
    account: String(config.veeeAccount || ''),
    password: String(config.veeePassword || ''),
    cdpPort: Number(config.veeeCdpPort) > 0 ? Number(config.veeeCdpPort) : 9222,
    sessionFile: String(config.veeeSessionFile || DEFAULT_SESSION_FILE),
    // explicit token override (optional; highest priority)
    tokenOverride: String(config.veeeToken || ''),
    macIdOverride: String(config.veeeMacId || ''),
  }

  function jwtExpMs(token) {
    try {
      const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
      return Number(claims && claims.exp) ? Number(claims.exp) * 1000 : 0
    } catch {
      return 0
    }
  }

  function isTokenFresh(token) {
    const expMs = jwtExpMs(token)
    return expMs > 0 && expMs > Date.now() + 60000
  }

  function saveSessionFile(token, macId) {
    if (!token || !macId || !cfg.sessionFile) return
    try {
      fs.mkdirSync(path.dirname(cfg.sessionFile), { recursive: true })
      fs.writeFileSync(cfg.sessionFile, JSON.stringify({ token, macId, savedAt: Date.now() }, null, 2))
    } catch { /* noop */ }
  }

  function loadSessionFile() {
    if (!cfg.sessionFile) return null
    try {
      const parsed = JSON.parse(fs.readFileSync(cfg.sessionFile, 'utf8'))
      if (parsed && parsed.token && parsed.macId) return parsed
    } catch { /* noop */ }
    return null
  }

  // Session resolution order: explicit override → live CDP (GUI in-memory
  // localStorage — freshest, survives GUI-restarted tokens) → session file →
  // LevelDB on disk. Returns { token, macId, tokenExpMs } or null.
  async function getSession() {
    if (cfg.tokenOverride && cfg.macIdOverride) {
      return { token: cfg.tokenOverride, macId: cfg.macIdOverride, tokenExpMs: jwtExpMs(cfg.tokenOverride) }
    }
    try {
      if (!(await tcpAlive(cfg.cdpPort, '127.0.0.1', 400))) throw new Error('cdp not up')
      const cdpUp = await new Promise((resolve) => {
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), 1500)
        fetch(`http://127.0.0.1:${cfg.cdpPort}/json/version`, { signal: controller.signal })
          .then((res) => resolve(res.ok))
          .catch(() => resolve(false))
          .finally(() => clearTimeout(timer))
      })
      if (cdpUp) {
        const target = await getPageTarget(cfg.cdpPort)
        if (target) {
          const ws = new WebSocket(target.webSocketDebuggerUrl)
          await new Promise((resolve, reject) => {
            ws.addEventListener('open', resolve)
            ws.addEventListener('error', () => reject(new Error('cdp ws error')))
          })
          try {
            const s = await readGuiSession(ws)
            if (s && s.vToken && s.macId) {
              saveSessionFile(s.vToken, s.macId)
              return { token: s.vToken, macId: s.macId, tokenExpMs: jwtExpMs(s.vToken) }
            }
          } finally {
            try { ws.close() } catch { /* noop */ }
          }
        }
      }
    } catch { /* CDP unavailable — fall through */ }
    const fromFile = loadSessionFile()
    if (fromFile && isTokenFresh(fromFile.token)) {
      return { token: fromFile.token, macId: fromFile.macId, tokenExpMs: jwtExpMs(fromFile.token) }
    }
    const fromDb = readVeeeSession(cfg.userDataDir)
    if (fromDb && fromDb.token && fromDb.macId) {
      return { token: fromDb.token, macId: fromDb.macId, tokenExpMs: fromDb.tokenExpMs }
    }
    return null
  }

  function resolveInstall() {
    if (process.platform === 'darwin') {
      // macOS layout (verified against Veee 3.0.2 at /Applications/Veee.app):
      // the GUI launcher is Contents/MacOS/Veee; the proxy core
      // (libs/ios/Veee) is driven internally by the GUI — auto mode has no
      // standalone driver on macOS, so helperExe is intentionally null and the
      // manager uses gui/CDP mode. Explicit config paths still win.
      const guiPath = cfg.guiPath || (fs.existsSync(MAC_GUI_PATH) ? MAC_GUI_PATH : '')
      if (!guiPath || !fs.existsSync(guiPath)) {
        if (!cfg.guiPath && !fs.existsSync(MAC_GUI_PATH)) return null
        if (cfg.guiPath && !fs.existsSync(cfg.guiPath)) return null
      }
      return {
        helperExe: '', // macOS: no standalone Windows-style helper core
        helperDir: '',
        guiPath,
        guiDir: MAC_GUI_DIR,
      }
    }
    const exeCandidates = []
    if (cfg.helperExe) exeCandidates.push(cfg.helperExe)
    const roots = ['D:\\Veee']
    if (process.env.LOCALAPPDATA) roots.push(path.join(process.env.LOCALAPPDATA, 'Veee'))
    if (process.env.ProgramFiles) roots.push(path.join(process.env.ProgramFiles, 'Veee'))
    if (process.env['ProgramFiles(x86)']) roots.push(path.join(process.env['ProgramFiles(x86)'], 'Veee'))
    for (const root of roots) {
      exeCandidates.push(path.join(root, 'resources', 'libs', 'win', 'Veee.exe'))
      exeCandidates.push(path.join(root, 'resources', 'libs', 'win', 'ProxyHelper.exe'))
    }
    for (const exe of exeCandidates) {
      if (fs.existsSync(exe)) {
        const helperDir = path.dirname(exe)
        const root = path.resolve(helperDir, '..', '..', '..') // win -> libs -> resources -> <install root>
        return {
          helperExe: exe,
          helperDir,
          guiPath: cfg.guiPath || path.join(root, 'Veee.exe'),
          guiDir: root,
        }
      }
    }
    return null
  }

  const state = {
    mode: 'off', // off | running
    source: null, // null | auto | gui
    client: null,
    httpPort: 0,
    socksPort: 0,
    line: '',
    speedKbps: 0,
    linkKey: '',
    macId: '',
    token: '',
    tokenOk: false,
    lastError: null,
    busy: null,
  }

  async function pickPorts() {
    let socks = cfg.socksPort
    let httpPort = cfg.httpPort
    if (!socks) socks = await pickFreePort()
    if (!httpPort) {
      httpPort = socks + 1
      if (await tcpAlive(httpPort, '127.0.0.1', 300)) httpPort = await pickFreePort()
    }
    if (!socks || !httpPort || socks === httpPort) {
      const free = await pickFreePort()
      socks = free
      httpPort = free + 1
    }
    return { socks, httpPort }
  }

  async function autonomous() {
    const install = resolveInstall()
    if (!install) return { ok: false, error: 'Veee not installed' }
    // macOS: no standalone Windows-style helper core (libs/ios/Veee is
    // GUI-internal with a different protocol) → auto mode is unavailable.
    // ensure() falls through to gui/CDP mode.
    if (process.platform === 'darwin' || !install.helperExe) {
      return { ok: false, error: 'Veee auto mode unavailable on macOS — using GUI/CDP mode instead' }
    }
    const session = await getSession()
    if (!session || !session.token || !session.macId) {
      return { ok: false, error: 'Veee 未登录：请在 Veee 中登录一次（插件读取其会话令牌）' }
    }
    if (session.tokenExpMs && session.tokenExpMs < Date.now()) {
      return { ok: false, error: 'Veee 会话已过期：请打开 Veee 重新登录（或先在 Veee 中连接一次）' }
    }
    // probe the session with the real line list call
    const listResp = await apiPost(cfg.apiBase, '/Desktop/linkList', { timeZone: new Date().toString() }, { token: session.token, macId: session.macId })
    if (listResp.code !== 200 || !listResp.bean || !Array.isArray(listResp.bean.list)) {
      const msg = decodeMsg(listResp.msg)
      return { ok: false, error: `Veee 接口不可用（code ${listResp.code}${msg ? ' ' + msg : ''}）：请打开 Veee 重新登录` }
    }
    const lines = listResp.bean.list || []
    // candidates: pseudo "最佳线路" first (server picks), then server-ordered lines
    const candidates = []
    const seen = new Set()
    candidates.push({ id: '', name: '最佳线路(Best Line)' })
    for (const line of lines) {
      if (!line || !line.id) continue
      if (seen.has(String(line.id))) continue
      seen.add(String(line.id))
      candidates.push({ id: String(line.id), name: lineName(line) })
      if (candidates.length >= cfg.maxLines) break
    }
    if (candidates.length <= 1) return { ok: false, error: 'Veee 接口未返回任何线路' }

    const ports = await pickPorts()
    const client = createHelperClient(install.helperExe, install.helperDir)
    // warm-up: the helper must finish booting (loads geosite/geoip) before it
    // can handle commands — the Veee main process waits for its "started"
    // line; we emulate that with a status round-trip.
    try {
      await client.cmd('status', null, 8000)
    } catch { /* helper may still answer the first real command */ }
    const apiHost = (() => {
      try { return new URL(cfg.apiBase).hostname } catch { return '' }
    })()

    for (const cand of candidates) {
      const begin = await apiPost(
        cfg.apiBase,
        '/Desktop/linkBegin',
        {
          lineId: cand.id,
          model: 'win',
          platform: 'DESKTOP',
          os: 'Windows',
          deviceId: session.macId,
          osVersion: (os.release && os.release()) || '10.0.26100',
          pv: 1,
        },
        { token: session.token, macId: session.macId, timeoutMs: 12000 },
      )
      if (begin.code !== 200 || !begin.bean) continue
      const node = begin.bean
      if (node.relayIp && node.relayIp.length && node.relayPort) {
        node.ip = node.relayIp
        node.port = node.relayPort
      }
      const joinArr = (v) => (Array.isArray(v) ? v.join(',') : '')
      const body = {
        type: node.type ?? 0,
        address: node.ip || node.address || node.domain || '',
        domain: node.domain || '',
        port: node.port,
        userId: node.password || '',
        security: node.method || '',
        global: false,
        alterId: node.alterId || 4,
        path: node.path || '/download',
        insecure: !!node.insecure,
        dnsServers: joinArr(node.dnsServers) || DEFAULT_DNS,
        directDomains: joinArr(node.directDomains) || (apiHost ? apiHost : ''),
        directIPs: joinArr(node.directIPs),
        proxyDomains: joinArr(node.proxyDomains),
        proxyIPs: joinArr(node.proxyIPs),
        localSocksPort: ports.socks,
        localHttpPort: ports.httpPort,
        reverse: !!node.reverse,
        DirectKeywords: joinArr(node.directKeywords),
        ProxyKeywords: joinArr(node.proxyKeywords),
      }
      const conn = await client.cmd('connect', body, 12000)
      if (conn.status !== 0) {
        try { console.error(`[dsh-vpn] autonomous: line "${cand.name}" connect failed:`, JSON.stringify(conn).slice(0, 200)) } catch { /* noop */ }
        continue
      }
      let up = false
      const deadline = Date.now() + 12000
      while (Date.now() < deadline) {
        if (await tcpAlive(ports.httpPort, '127.0.0.1', 600)) { up = true; break }
        await SLEEP(400)
      }
      if (!up) {
        try { console.error(`[dsh-vpn] autonomous: line "${cand.name}" port ${ports.httpPort} never opened`) } catch { /* noop */ }
        await client.cmd('disconnect', null, 5000)
        continue
      }
      const probe = await runProbe(ports.httpPort, { tcp: 600, tls: 7000 })
      if (!probe.proxyOk) {
        try { console.error(`[dsh-vpn] autonomous: line "${cand.name}" tunnel probe failed`, JSON.stringify(probe.results)) } catch { /* noop */ }
        await client.cmd('disconnect', null, 5000)
        continue
      }
      const sp = await speedTest(ports.httpPort, cfg.speedTestUrl, { bytes: cfg.speedTestBytes, timeoutMs: cfg.speedTestTimeoutMs })
      if (!sp.ok || (cfg.minSpeedKbps > 0 && sp.kbps < cfg.minSpeedKbps)) {
        try { console.error(`[dsh-vpn] autonomous: line "${cand.name}" speed ${sp.ok ? sp.kbps + ' kbps' : sp.error || 'failed'} (gate ${cfg.minSpeedKbps})`) } catch { /* noop */ }
        await client.cmd('disconnect', null, 5000)
        continue
      }
      state.mode = 'running'
      state.source = 'auto'
      state.client = client
      state.httpPort = ports.httpPort
      state.socksPort = ports.socks
      state.line = cand.name
      state.speedKbps = sp.kbps
      state.linkKey = node.linkKey || ''
      state.macId = session.macId
      state.token = session.token
      state.tokenOk = true
      state.lastError = null
      return { ok: true, port: ports.httpPort, source: 'auto', line: cand.name, speedKbps: sp.kbps }
    }
    client.kill()
    state.lastError = '没有 Veee 线路通过网速门槛'
    return { ok: false, error: '没有 Veee 线路通过网速门槛' }
  }

  function spawnGui(install) {
    try {
      const child = spawn(install.guiPath, [], { cwd: install.guiDir, detached: true, stdio: 'ignore', windowsHide: false })
      child.unref()
      return true
    } catch {
      return false
    }
  }

  async function adopt() {
    const install = resolveInstall()
    if (!install) return { ok: false, error: 'Veee not installed' }
    const probe = await runProbe(cfg.guiPort, { tcp: 600, tls: 7000 })
    if (!probe.proxyOk) return { ok: false, error: 'Veee 隧道不可用（GUI 端口探测失败）' }
    const sp = await speedTest(cfg.guiPort, cfg.speedTestUrl, { bytes: cfg.speedTestBytes, timeoutMs: cfg.speedTestTimeoutMs })
    if (!sp.ok) return { ok: false, error: `Veee 网速测试失败（${sp.error || 'no data'}）` }
    if (cfg.minSpeedKbps > 0 && sp.kbps < cfg.minSpeedKbps) {
      return { ok: false, error: `Veee 网速不达标（${sp.kbps} kbps < ${cfg.minSpeedKbps} kbps）` }
    }
    state.mode = 'running'
    state.source = 'gui'
    state.client = null
    state.httpPort = cfg.guiPort
    state.socksPort = cfg.guiPort - 1
    state.line = '(Veee GUI 当前线路)'
    state.speedKbps = sp.kbps
    state.linkKey = ''
    state.tokenOk = false
    state.lastError = null
    return { ok: true, port: cfg.guiPort, source: 'gui', line: state.line, speedKbps: sp.kbps }
  }

  // Drive the GUI itself: (re)start with CDP, log in with the configured
  // account if needed, disconnect/reconnect until the tunnel really works.
  async function driveGuiToConnect(install) {
    const verifyTunnel = async () => {
      const probe = await runProbe(cfg.guiPort, { tcp: 600, tls: 6000 })
      return probe.proxyOk
    }
    const guiRes = await ensureGuiConnected({
      guiPath: install.guiPath,
      guiDir: install.guiDir,
      cdpPort: cfg.cdpPort,
      email: cfg.account,
      password: cfg.password,
      httpPort: cfg.guiPort,
      waitMs: 30000,
      verifyTunnel,
    })
    if (guiRes.session && guiRes.session.token && guiRes.session.macId) {
      saveSessionFile(guiRes.session.token, guiRes.session.macId)
    }
    return guiRes
  }

  async function teardown(notifyApi = true) {
    const client = state.client
    if (client) {
      if (notifyApi && state.linkKey && state.macId && state.token) {
        try {
          await apiPost(cfg.apiBase, '/Desktop/linkEnd', { deviceId: state.macId, linkKey: state.linkKey }, { token: state.token, macId: state.macId, timeoutMs: 6000 })
        } catch { /* noop */ }
      }
      try { await client.cmd('disconnect', null, 4000) } catch { /* noop */ }
      client.kill()
    }
    state.client = null
    state.mode = 'off'
    state.source = null
    state.httpPort = 0
    state.socksPort = 0
    state.line = ''
    state.speedKbps = 0
    state.linkKey = ''
  }

  async function ensure() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      // fast path: our own tunnel is up and healthy (gate already passed)
      if (state.mode === 'running' && state.httpPort && state.source === 'auto') {
        const probe = await runProbe(state.httpPort, { tcp: 600, tls: 6000 })
        if (probe.proxyOk) {
          return { proxyActive: true, port: state.httpPort, source: 'auto', line: state.line, speedKbps: state.speedKbps }
        }
        await teardown(false)
      }
      const install = resolveInstall()
      if (!install) return { proxyActive: false, port: 0, source: null, error: 'Veee not installed' }
      // 1) Autonomous helper with the BEST line (server picks). Fast, reliable,
      //    independent of the GUI — verified ~30 Mbps. No GUI interference.
      //    (macOS: short-circuits — no Windows-style helper core.)
      const auto = await autonomous()
      if (auto.ok) return { proxyActive: true, port: auto.port, source: auto.source, line: auto.line, speedKbps: auto.speedKbps }
      state.lastError = auto.error || state.lastError
      // 2) Adopt the GUI tunnel when healthy (single connection, no conflicts).
      const guiProbe = await runProbe(cfg.guiPort, { tcp: 600, tls: 6000 })
      if (guiProbe.proxyOk) {
        const gui = await adopt()
        if (gui.ok) return { proxyActive: true, port: gui.port, source: gui.source, line: gui.line, speedKbps: gui.speedKbps }
      } else if (cfg.account || process.platform === 'darwin') {
        // 3) Drive the GUI (login + connect via CDP). On macOS the GUI keeps
        //    its login in localStorage, so this works with no account
        //    configured; on Windows it needs cfg.account to log in.
        const guiRes = await driveGuiToConnect(install)
        if (guiRes.ok) {
          const gui = await adopt()
          if (gui.ok) return { proxyActive: true, port: gui.port, source: gui.source, line: gui.line, speedKbps: gui.speedKbps }
        } else {
          state.lastError = guiRes.error || state.lastError
        }
      }
      state.mode = 'off'
      state.lastError = state.lastError || 'Veee unavailable'
      return { proxyActive: false, port: 0, source: null, error: state.lastError }
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  async function stop() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      await teardown(true)
      return status()
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  async function status() {
    const install = resolveInstall()
    const session = await getSession()
    const guiTunnelUp = await tcpAlive(cfg.guiPort, '127.0.0.1', 500)
    let activePort = 0
    let tunnelOk = false
    if (state.mode === 'running' && state.httpPort) {
      activePort = state.httpPort
      tunnelOk = await tcpAlive(activePort, '127.0.0.1', 500)
      if (!tunnelOk && state.source === 'auto') {
        // our helper died — reset so the next ensure re-establishes
        state.mode = 'off'
        state.client = null
        activePort = 0
      }
    }
    if (!tunnelOk && guiTunnelUp) {
      // the GUI's tunnel is live and usable (adoptable)
      activePort = cfg.guiPort
      tunnelOk = true
    }
    return {
      available: !!install,
      guiExe: install ? install.guiPath : null,
      helperExe: install ? install.helperExe : null,
      guiRunning: install ? isProcessRunning(process.platform === 'darwin' ? 'Veee' : 'Veee.exe') : false,
      guiTunnelUp,
      sessionToken: !!(session && session.token),
      sessionExpired: !!(session && session.tokenExpMs && session.tokenExpMs < Date.now()),
      mode: state.mode,
      source: state.source,
      port: activePort,
      proxyUrl: activePort ? `http://127.0.0.1:${activePort}` : null,
      socksUrl: activePort ? `socks5h://127.0.0.1:${activePort}` : null,
      line: state.line,
      speedKbps: state.speedKbps,
      lastError: state.lastError,
      proxyActive: tunnelOk,
      minSpeedKbps: cfg.minSpeedKbps,
      speedTestUrl: cfg.speedTestUrl,
    }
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
    const direct = targetPort === 80
      ? await tcpAlive(targetPort, host, 6000)
      : await tlsProbeDirect(host, targetPort, 6000)
    // effective port: our own tunnel, else the adoptable GUI tunnel
    let port = state.mode === 'running' && state.httpPort ? state.httpPort : 0
    if (!port && (await tcpAlive(cfg.guiPort, '127.0.0.1', 500))) port = cfg.guiPort
    const viaProxy = port ? await tlsProbeViaProxy(port, host, targetPort, 9000) : false
    return { url, host, port, direct, viaProxy }
  }

  async function speedTestActive() {
    const port = state.mode === 'running' && state.httpPort ? state.httpPort : 0
    if (!port) return { ok: false, error: '没有活动的 Veee 隧道', kbps: 0 }
    return speedTest(port, cfg.speedTestUrl, { bytes: cfg.speedTestBytes, timeoutMs: cfg.speedTestTimeoutMs })
  }

  function dispose() {
    void teardown(false)
    state.busy = null
  }

  return {
    status,
    ensure,
    stop,
    netcheck,
    speedTest: speedTestActive,
    dispose,
    resolveInstall,
  }
}

export { createVeeeManager, createHelperClient, encrypt, decrypt, speedTest, readVeeeSession, isProcessRunning, tcpAlive, runProbe, tlsProbeViaProxy, tlsProbeDirect }

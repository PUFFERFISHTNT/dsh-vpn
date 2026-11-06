// dsh-vpn — host-plane VPN/proxy manager for EVERY agent mode.
//
// Registers into the global layers of the host composition:
//  - the `vpn` tool (status / ensure / start / stop / netcheck / speedtest),
//    visible to every preset, so any agent can bring the proxy up when a
//    foreign-network operation fails instead of getting stuck;
//  - automatic proxy environment for all shell children: while the proxy is
//    active, HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / NO_PROXY are set on
//    process.env, so git / curl / pip / npm / wget / gradle / go ... inherit
//    them with no extra flags;
//  - DSH_PROXY_URL / DSH_PROXY_SOCKS / DSH_PROXY_ACTIVE / DSH_PROXY_PROVIDER
//    shell facts (per-execution snapshot of the proxy state);
//  - a global prompt section telling agents to call `vpn` on network failures.
//
// Providers (priority order):
//  1. "clash" — Clash Verge (Rev), cross-platform (macOS + Windows).
//     Adopt-style: drives the verge-mihomo core over its external controller
//     (macOS: UNIX socket /var/run/clash-verge-service/users/<uid>/...sock;
//     Windows: TCP 127.0.0.1:9097 + secret auto-read from verge.yaml), reads
//     the mixed port from GET /configs, probes the tunnel, auto-launches the
//     app when its core is down, and when the selected node is dead it
//     delay-tests the app's own nodes and selects the best healthy one
//     (Vless preferred, Shadowsocks never). AI can switch nodes on demand:
//     select by country (Chinese/English/short-code text) or exact name.
//     The app is launched if it is not running; it is never killed.
//  2. "veee" — the Veee VPN app. Two modes:
//     - auto: full control — reads the logged-in Veee session, picks the BEST
//       line through the Veee API, drives the proxy core over its encrypted
//       protocol, speed-tests and keeps the tunnel only when it passes the
//       speed gate (veeeMinSpeedKbps, default 2048 kbps);
//     - gui: adopt the Veee GUI's live tunnel on 127.0.0.1:15236 when no valid
//       session is available (the GUI must be connected).
//
// Config (all optional):
//  - clashEnabled: use the Clash Verge provider (default true)
//  - clashAppPath / clashSocketPath / clashControllerHost /
//    clashControllerPort / clashControllerSecret: Clash Verge detection
//    (Windows controller defaults auto-read from verge.yaml)
//  - clashPort: explicit mixed port (0 = read from /configs)
//  - clashStartApp: launch Clash Verge when its core is down (default true)
//  - clashAutoSelectNode: pick a healthy node via the controller when the
//    tunnel probe fails (default true)
//  - clashPreferTypes / clashBanTypes: protocol filter for auto-selection
//    (default prefer Vless, ban Shadowsocks)
//  - clashDelayTestUrl / clashDelayTimeoutMs / clashMaxNodeTries /
//    clashStartTimeoutMs: node-selection tuning
//  - veeePath / veeeGuiPath: explicit Veee helper / GUI exe paths
//  - veeeUserDataDir: Veee Electron userData dir (default %APPDATA%\Veee)
//  - veeeGuiPort: the GUI helper's HTTP proxy port (default 15236)
//  - veeeMinSpeedKbps: speed gate for choosing Veee (default 2048; 0 = off)
//  - veeeMaxLines: how many lines to try before giving up on Veee (default 3)
//  - veeeSpeedTestUrl / veeeSpeedTestBytes / veeeSpeedTestTimeoutMs: speed test
//  - veeeSocksPort / veeeHttpPort: ports for the plugin-driven helper
//    (0 = auto-pick)
//  - veeeStartGui: spawn the Veee GUI when auto-starting Veee (default true)
//  - veeeApiBase: Veee API base (default https://cdn.kisslucky.com:9527)
//  - idleTimeoutMs: OPTIONAL usage-based auto-restore — default 0 (disabled):
//    the AI decides VPN state and calls `vpn stop` explicitly. Set > 0 to
//    re-enable auto-stop after that many ms without proxy traffic.
//
// Upgrade safety: this module deliberately imports ONLY Node builtins (plus the
// sibling ./veee.js and ./clash.js provider modules, also builtin-only), so a
// DSH upgrade that changes plugin-package APIs cannot break it. The tool
// definition is written in the registry's plain ToolDefinition shape and
// registered through `ctx.tools.register`.
import path from 'node:path'
import fs from 'node:fs'
import net from 'node:net'
import http from 'node:http'
import tls from 'node:tls'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { createVeeeManager, speedTest as veeeSpeedTest, tcpAlive, runProbe } from './veee.js'
import { createClashManager } from './clash.js'

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url))
const DSH_HOME = process.env.DSH_HOME
  ?? (process.platform === 'darwin'
    ? path.join(process.env.HOME || '', 'Library', 'Application Support', 'dsh-desktop', 'harness')
    : process.env.USERPROFILE
      ? path.join(process.env.USERPROFILE, 'AppData', 'Roaming', 'dsh-desktop', 'harness')
      : process.cwd())
const RUN_DIR = path.join(DSH_HOME, 'vpn')

const PROXY_KEYS = ['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'all_proxy', 'no_proxy']
const DEFAULT_NO_PROXY = [
  'localhost', '127.0.0.1', '::1',
  '.cn', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16',
  '.aliyuncs.com', '.myqcloud.com', '.aliyundrive.com', '.npmmirror.com',
  '.amazonaws.com.cn', '.baidu.com', '.bilibili.com', '.bytedance.com',
  '.douyin.com', '.qq.com', '.taobao.com', '.tmall.com', '.weibo.com',
  '.zhihu.com', '.jd.com', '.huawei.com', '.cloud.tencent.com', '.tencentcs.com',
].join(',')
const PROBE_TARGETS = [
  { host: 'www.google.com', port: 443, label: 'google' },
  { host: 'github.com', port: 443, label: 'github' },
]
const SLEEP = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// ── network primitives ───────────────────────────────────────────────────────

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
      // The CONNECT socket has no error listener of its own: a TLS handshake
      // failure can emit 'error' before tls.connect attaches its handlers,
      // which would throw an uncaught exception and kill the host process
      // (crash 2026-10-04: ECONNRESET on TLSSocket.onConnectEnd). Swallow it.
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

// Count ESTABLISHED TCP connections on the local proxy port — the "is the
// proxy actually being used right now" signal for usage-based auto-restore.
// Returns a number, or null when the check itself failed (unknown state).
function countProxyConnections(port) {
  return new Promise((resolve) => {
    let child
    try {
      if (process.platform === 'darwin') {
        child = spawn('lsof', ['-nP', '-iTCP', `:${port}`, '-sTCP:ESTABLISHED'], { stdio: ['ignore', 'pipe', 'pipe'] })
      } else {
        child = spawn('netstat', ['-ano', '-p', 'tcp'], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
      }
    } catch {
      resolve(null)
      return
    }
    let out = ''
    let settled = false
    const finish = (value) => {
      if (settled) return
      settled = true
      try { child.kill() } catch { /* noop */ }
      resolve(value)
    }
    child.stdout?.on('data', (chunk) => { out += String(chunk) })
    child.stderr?.on('data', () => { /* ignore */ })
    // A helper we kill mid-read closes these pipes: an unhandled 'error' on the
    // stream would be the same class of uncaught exception as an unguarded socket.
    child.stdout?.on('error', () => { /* the close handler below settles */ })
    child.stderr?.on('error', () => { /* ignore */ })
    child.stdin?.on('error', () => { /* netstat/lsof take no input */ })
    child.on('error', () => finish(null))
    child.on('close', () => {
      if (settled) return
      settled = true
      let count = 0
      if (process.platform === 'darwin') {
        // lsof -nP -iTCP:PORT -sTCP:ESTABLISHED prints one line per conn, e.g.
        // "curl  12345 yukuan   12u  IPv4 0x...  0t0  TCP 127.0.0.1:15236->1.2.3.4:5678 (ESTABLISHED)"
        // Header line contains "COMMAND" — skip it.
        for (const line of out.split(/\r?\n/)) {
          if (!line.includes('(ESTABLISHED)')) continue
          const m = line.match(/127\.0\.0\.1:(\d+)/)
          if (m && Number(m[1]) === port) count += 1
        }
      } else {
        for (const line of out.split(/\r?\n/)) {
          if (!line.includes('ESTABLISHED')) continue
          const m = line.match(/^\s*TCP\s+(\S+)\s+(\S+)\s+/i)
          if (m && (m[1].endsWith(`:${port}`) || m[2].endsWith(`:${port}`))) count += 1
        }
      }
      resolve(count)
    })
  })
}

// ── proxy environment ────────────────────────────────────────────────────────

function applyProxyEnv(port, noProxy) {
  const httpUrl = `http://127.0.0.1:${port}`
  const socksUrl = `socks5h://127.0.0.1:${port}`
  const prior = {}
  for (const key of PROXY_KEYS) prior[key] = process.env[key]
  process.env.HTTPS_PROXY = httpUrl
  process.env.HTTP_PROXY = httpUrl
  process.env.ALL_PROXY = socksUrl
  process.env.NO_PROXY = noProxy
  process.env.https_proxy = httpUrl
  process.env.http_proxy = httpUrl
  process.env.all_proxy = socksUrl
  process.env.no_proxy = noProxy
  return prior
}

function clearProxyEnv(prior) {
  for (const key of PROXY_KEYS) {
    if (prior && Object.prototype.hasOwnProperty.call(prior, key)) {
      if (prior[key] === undefined) delete process.env[key]
      else process.env[key] = prior[key]
    } else {
      delete process.env[key]
    }
  }
}

// ── provider-switch network guard ────────────────────────────────────────────
//
// Re-pointing the injected proxy env (activate/deactivate) can reset sockets
// that are already in flight INSIDE THE HOST PROCESS — an API request, an
// in-game download, a page load. The host installs a fail-loud
// `uncaughtException` handler ("dsh: fatal uncaught exception" -> exit 1), so a
// single transient ECONNRESET raised while a provider switch is in progress
// used to take the whole desktop app down with it (observed 2026-10-06,
// 16:47:53: `speed race: veee=48813 vs clash=45876 -> veee` followed by
// `dsh: fatal uncaught exception: Client network socket disconnected before
// secure TLS connection was established`).
//
// The guard therefore takes over the two process-level handlers ONLY for the
// seconds a switch is risky, absorbs TRANSIENT network errors (logged as
// warnings, nothing hidden) and replays every other error into the ORIGINAL
// handlers, so real failures still fail loud and nothing else changes.

const TRANSIENT_NET_CODES = new Set([
  'ECONNRESET', 'ECONNREFUSED', 'ECONNABORTED', 'EPIPE', 'ETIMEDOUT',
  'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN', 'EAI_AGAIN',
  'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT', 'ERR_SOCKET_CONNECTION_TIMEOUT',
])
const TRANSIENT_NET_MESSAGES = [
  'socket disconnected before secure TLS connection',
  'network socket disconnected',
  'socket hang up',
  'premature close',
  'other side closed',
  'read ECONNRESET',
  'write EPIPE',
]

function isTransientNetworkError(err) {
  if (!err) return false
  const codes = [err.code, err.errno, err.cause && err.cause.code]
  for (const code of codes) {
    if (code && TRANSIENT_NET_CODES.has(String(code))) return true
  }
  const msg = String(err.message || err)
  for (const needle of TRANSIENT_NET_MESSAGES) {
    if (msg.includes(needle)) return true
  }
  return false
}

function createSwitchGuard(log = (line) => console.error(line)) {
  let armed = false
  let held = false
  let lastMs = 90000
  let timer = null
  let savedExceptions = []
  let savedRejections = []
  let captureOwned = false

  const onException = (err) => {
    if (isTransientNetworkError(err)) {
      try { log(`[dsh-vpn] absorbed a transient network error during the provider switch: ${err.code || err.message}`) } catch { /* noop */ }
      return
    }
    replay(savedExceptions, 'uncaughtException', err)
  }
  const onRejection = (reason) => {
    if (isTransientNetworkError(reason)) {
      try { log(`[dsh-vpn] absorbed a transient network rejection during the provider switch: ${reason.code || reason.message}`) } catch { /* noop */ }
      return
    }
    replay(savedRejections, 'unhandledRejection', reason)
  }

  // The capture callback, when it is free, outranks EVERY 'uncaughtException'
  // listener — including one installed AFTER arm(), which a listener-slot
  // takeover alone cannot outrank (the loader installs its fail-loud handler
  // per assembly, other plugins install their own). While a capture callback is
  // set, Node skips emitting the 'uncaughtException' event altogether, so the
  // slot stays ours for the whole risky window. Verified on Node 24: only
  // uncaughtExceptionMonitor + the capture callback fire.
  function takeCapture() {
    if (captureOwned) return
    try {
      if (typeof process.setUncaughtExceptionCaptureCallback !== 'function') return
      if (typeof process.hasUncaughtExceptionCaptureCallback === 'function' && process.hasUncaughtExceptionCaptureCallback()) return // someone else owns it — leave it
      process.setUncaughtExceptionCaptureCallback(onException)
      captureOwned = true
    } catch {
      captureOwned = false
    }
  }

  function releaseCapture() {
    if (!captureOwned) return
    captureOwned = false
    try { process.setUncaughtExceptionCaptureCallback(null) } catch { /* noop */ }
  }

  // Restore the original handlers, then hand the payload to them: a non-network
  // error must keep the host's fail-loud behaviour (log + exit 1). Handlers
  // registered while the guard held the slot are replayed too, so nothing that
  // was installed during the window is silently dropped.
  function replay(handlers, kind, payload) {
    releaseCapture()
    disarm()
    const registered = process.listeners(kind).filter((h) => h !== onException && h !== onRejection)
    const all = []
    for (const handler of [...handlers, ...registered]) {
      if (handler && !all.includes(handler)) all.push(handler)
    }
    if (!all.length) {
      setTimeout(() => { throw payload }, 0)
      return
    }
    for (const handler of all) {
      try { handler(payload) } catch { /* a handler's own failure is not ours */ }
    }
  }

  function arm(ms = 90000) {
    lastMs = Math.max(1000, Number(ms) || lastMs)
    if (!armed) {
      armed = true
      savedExceptions = process.listeners('uncaughtException')
      savedRejections = process.listeners('unhandledRejection')
      process.removeAllListeners('uncaughtException')
      process.removeAllListeners('unhandledRejection')
      process.on('uncaughtException', onException)
      process.on('unhandledRejection', onRejection)
      takeCapture()
    }
    if (timer) clearTimeout(timer)
    timer = setTimeout(() => { if (!held) disarm() }, lastMs)
    if (timer.unref) timer.unref()
  }

  // Keep the guard engaged for as long as this plugin is mutating the host's
  // network path (the proxy env is injected): connections that were established
  // through the previous tunnel can be reset long after any fixed window would
  // have closed — a core teardown, a node change or an idle timeout all land
  // minutes later, and a window that has already expired cannot absorb them.
  // This is why the 2026-10-06 window guard did not stop the 2026-10-10 crash.
  function hold() {
    held = true
    if (!armed) arm(lastMs)
  }

  // The env is gone: the risk is now only the tail (in-flight connections
  // failing over), so restart the configured window and let it close on its own.
  function release() {
    held = false
    if (armed) arm(lastMs)
  }

  function disarm() {
    if (timer) { clearTimeout(timer); timer = null }
    releaseCapture()
    held = false
    if (!armed) return
    armed = false
    // Take the slot back wholesale, then re-register in one defined order:
    // handlers registered WHILE the guard held it stay (appended), and nothing
    // is duplicated — removing only our own handler would leave the late ones
    // in place and register them a second time.
    const lateExceptions = process.listeners('uncaughtException').filter((h) => h !== onException)
    const lateRejections = process.listeners('unhandledRejection').filter((h) => h !== onRejection)
    process.removeAllListeners('uncaughtException')
    process.removeAllListeners('unhandledRejection')
    for (const handler of savedExceptions.concat(lateExceptions)) process.on('uncaughtException', handler)
    for (const handler of savedRejections.concat(lateRejections)) process.on('unhandledRejection', handler)
    savedExceptions = []
    savedRejections = []
  }

  return { arm, disarm, hold, release, isArmed: () => armed, isHeld: () => held, ownsCapture: () => captureOwned }
}

// Which tunnel keeps the slot. `healthy` is the raced candidate list SORTED
// FASTEST-FIRST. The fastest wins, unless the provider already carrying traffic
// is within `hysteresisPct` of it — switching re-points the whole host's proxy
// env and resets in-flight connections, so a near-tie is not worth it.
function pickProvider(healthy, currentProvider, hysteresisPct) {
  const best = healthy[0]
  const current = currentProvider ? healthy.find((h) => h.provider === currentProvider) : null
  const pct = Number(hysteresisPct) || 0
  if (!current || best.provider === current.provider || pct <= 0) {
    return { picked: best, kept: false, gapPct: 0 }
  }
  const gapPct = ((best.kbps / current.kbps) - 1) * 100
  if (best.kbps <= current.kbps * (1 + pct / 100)) return { picked: current, kept: true, gapPct }
  return { picked: best, kept: false, gapPct }
}

// ── orchestrator: clash first, veee second ───────────────────────────────────

function createManager(config = {}, deps = {}) {
  const cfg = {
    noProxy: String(config.noProxy || DEFAULT_NO_PROXY),
    // idle auto-restore is DISABLED by default since v0.2.0: the AI decides
    // VPN state. Set a value > 0 to re-enable usage-based auto-stop.
    idleTimeoutMs: Math.max(0, Number(config.idleTimeoutMs) || 0),
    monitorIntervalMs: Math.max(5000, Number(config.monitorIntervalMs) || 15000),
    veeeEnabled: config.veeeEnabled !== false,
    // Which tunnel leads. Owner's standing rule (2026-11-06 23:47): Veee first,
    // pick its fastest line; only fall back to Clash when Veee cannot carry
    // traffic. 'clash' flips the old order, 'fastest' restores the dual-channel
    // speed race (bring both up, keep whichever measures faster).
    providerPreference: ['veee', 'clash', 'fastest'].includes(config.providerPreference) ? config.providerPreference : 'veee',
    veeeMinSpeedKbps: Number(config.veeeMinSpeedKbps) >= 0 ? Number(config.veeeMinSpeedKbps) : 2048,
    veeeSpeedTestUrl: String(config.veeeSpeedTestUrl || 'https://speed.cloudflare.com/__down?bytes=2000000'),
    veeeSpeedTestBytes: Number(config.veeeSpeedTestBytes) > 0 ? Number(config.veeeSpeedTestBytes) : 2000000,
    veeeSpeedTestTimeoutMs: Math.max(5000, Number(config.veeeSpeedTestTimeoutMs) || 20000),
    // How long after an env re-point the switch guard keeps absorbing transient
    // socket errors (default 90 s: the race, the re-point and the first requests
    // through the new tunnel all fit inside it).
    switchGuardMs: Math.max(1000, Number(config.switchGuardMs) || 90000),
    // While this plugin keeps the host's proxy env injected, a connection can be
    // reset at ANY moment (the old tunnel's core is torn down, a node changes,
    // an idle connection dies) — not just inside the fixed window above. With
    // this on (default) the guard stays engaged until the env is dropped, which
    // is what makes "a provider switch cannot kill the host" hold in practice.
    // Set false for the old window-only behaviour.
    switchGuardWhileActive: config.switchGuardWhileActive !== false,
    // Keep the provider that is already carrying traffic unless the other
    // tunnel is at least this much faster (%; 0 disables the hysteresis and
    // always switches to the winner). Every switch re-points the proxy env and
    // resets in-flight connections, so a near-tie is not worth the risk: at the
    // default 10% the 2026-10-06 incident (veee 48813 vs clash 45876 = 6.4%)
    // would not have switched at all.
    switchHysteresisPct: Number(config.switchHysteresisPct) >= 0 ? Number(config.switchHysteresisPct) : 10,
  }
  const countConnections = deps.countConnections || countProxyConnections
  // Absorbs transient socket errors raised while the proxy env is re-pointed
  // (a provider switch), so a race-triggered switch cannot kill the host.
  const switchGuard = deps.switchGuard || createSwitchGuard()
  const clashManager = createClashManager(config)
  const veeeManager = createVeeeManager(config)
  const state = {
    provider: null, // null | clash | veee
    activePort: 0,
    portAlive: false,
    envPrior: null,
    lastError: null,
    startedAt: null,
    idleSince: null,
    manualStop: false,
    busy: null,
    veeeGatePassed: false, // whether the active veee tunnel passed the speed gate
  }

  function activate(provider, port, gatePassed = false) {
    // Re-pointing the env is the risky instant: connections already in flight
    // go through the old tunnel and can be reset under us.
    switchGuard.arm(cfg.switchGuardMs)
    if (cfg.switchGuardWhileActive) switchGuard.hold()
    if (state.envPrior === null) state.envPrior = applyProxyEnv(port, cfg.noProxy)
    else applyProxyEnv(port, cfg.noProxy) // re-point the same env to the new port
    state.provider = provider
    state.activePort = port
    state.portAlive = true
    state.startedAt = state.startedAt ?? Date.now()
    state.idleSince = null
    state.lastError = null
    state.veeeGatePassed = provider === 'veee' ? !!gatePassed : true
  }

  function deactivate() {
    // Dropping the env is a re-point too (back to direct): same risk window.
    switchGuard.arm(cfg.switchGuardMs)
    switchGuard.release()
    clearProxyEnv(state.envPrior)
    state.envPrior = null
    state.provider = null
    state.activePort = 0
    state.portAlive = false
    state.idleSince = null
    state.veeeGatePassed = false
  }

  async function ensureCore() {
    // Dual-channel race: bring up Clash and Veee together, measure both
    // through the same speed-test URL, and keep the faster tunnel.
    //
    // The guard goes up HERE, before any provider work: bringing up / restarting
    // a core and switching nodes resets connections that are already in flight,
    // and that happens before activate() ever re-points the env. (The crash of
    // 2026-10-10 landed in exactly this phase.)
    switchGuard.arm(cfg.switchGuardMs)

    // Preferred provider first (owner's standing rule: Veee → Clash fallback).
    // No race here: bring the preferred tunnel up, verify it carries traffic,
    // and only then try the other one.
    if (cfg.providerPreference !== 'fastest') {
      const order = cfg.providerPreference === 'clash' ? ['clash', 'veee'] : ['veee', 'clash']
      for (const name of order) {
        if (name === 'veee' && !cfg.veeeEnabled) continue
        let res
        try {
          res = name === 'clash' ? await clashManager.ensure() : await veeeManager.ensure()
        } catch (err) {
          res = { proxyActive: false, lastError: err.message }
        }
        if (!res || !res.proxyActive || !res.port) {
          if (res && res.lastError) state.lastError = res.lastError
          continue
        }
        const ok = await tlsProbeViaProxy(res.port, 'www.gstatic.com', 443, 6000)
        if (!ok) {
          state.lastError = `${name} tunnel did not carry traffic`
          continue
        }
        try {
          console.error(`[dsh-vpn] preferred provider ${name} up on ${res.port} (preference=${cfg.providerPreference})`)
        } catch { /* noop */ }
        activate(name, res.port, true)
        return statusCore()
      }
      return statusCore()
    }

    const [c, v] = await Promise.all([
      clashManager.ensure().catch((err) => ({ proxyActive: false, lastError: err.message })),
      cfg.veeeEnabled
        ? veeeManager.ensure().catch((err) => ({ proxyActive: false, lastError: err.message }))
        : Promise.resolve({ proxyActive: false }),
    ])
    const candidates = []
    if (c.proxyActive && c.port) candidates.push({ provider: 'clash', port: c.port })
    let veeePort = v.proxyActive && v.port ? v.port : 0
    if (!veeePort) {
      // A gate-rejected Veee tunnel is still a candidate: the user wants the
      // faster of the two, not the first one that passes a fixed floor.
      try {
        const vst = await veeeManager.status()
        if (vst.port && vst.proxyActive) veeePort = vst.port
        else if (vst.port && (await tlsProbeViaProxy(vst.port, 'www.gstatic.com', 443, 5000))) veeePort = vst.port
      } catch (err) {
        try { console.error(`[dsh-vpn] veee fallback probe failed: ${err.message}`) } catch { /* noop */ }
      }
    }
    if (veeePort) candidates.push({ provider: 'veee', port: veeePort })

    if (candidates.length === 1) {
      const only = candidates[0]
      activate(only.provider, only.port, true)
      return statusCore()
    }

    if (candidates.length >= 2) {
      const url = cfg.veeeSpeedTestUrl
      const opts = { bytes: cfg.veeeSpeedTestBytes, timeoutMs: cfg.veeeSpeedTestTimeoutMs }
      const raced = await Promise.all(candidates.map(async (cand) => {
        const sp = await veeeSpeedTest(cand.port, url, opts)
        return { ...cand, kbps: sp.kbps, speedOk: sp.ok, speedError: sp.error }
      }))
      const healthy = raced.filter((r) => r.speedOk && r.kbps > 0)
      if (healthy.length) {
        healthy.sort((a, b) => b.kbps - a.kbps)
        // Hysteresis: re-pointing the proxy env resets connections that are in
        // flight (an API request, a download, a game session). A near-tie is
        // not worth that, so the tunnel already carrying traffic keeps the slot
        // unless the other one is clearly faster (switchHysteresisPct).
        const { picked, kept, gapPct } = pickProvider(healthy, state.provider, cfg.switchHysteresisPct)
        try {
          console.error(`[dsh-vpn] speed race: ${healthy.map((h) => `${h.provider}=${h.kbps}kbps`).join(' vs ')} -> ${picked.provider}${kept ? ` (kept: the other tunnel is only ${gapPct.toFixed(1)}% faster, under the ${cfg.switchHysteresisPct}% switch threshold)` : ''}`)
        } catch { /* noop */ }
        activate(picked.provider, picked.port, true)
        return statusCore()
      }
      // Both measured stalls, but the tunnels are up: prefer the gate-validated
      // Veee tunnel, else Clash.
      const fallback = candidates.find((cand) => cand.provider === 'veee') || candidates[0]
      activate(fallback.provider, fallback.port, true)
      return statusCore()
    }

    return statusCore()
  }

  async function statusCore() {
    const c = await clashManager.status()
    const v = await veeeManager.status()
    let alive = false
    if (state.activePort) {
      alive = await tcpAlive(state.activePort, '127.0.0.1', 600)
      state.portAlive = alive
    }
    // Self-healing adoption: a healthy provider tunnel gets picked up and its
    // env injected, so `vpn status` / `ensure` never leave a working proxy
    // uninjected. An explicit `stop` suppresses this until the next ensure.
    if (!state.provider && !state.manualStop) {
      const preferVeee = cfg.providerPreference === 'veee'
      if (preferVeee && cfg.veeeEnabled && v.proxyActive && v.port) {
        activate('veee', v.port, false) // adopted (veee verifies its own tunnel)
      } else if (c.proxyActive && c.port) {
        activate('clash', c.port, true) // adopted; clash verified the tunnel itself
      } else if (cfg.veeeEnabled && v.proxyActive && v.port) {
        activate('veee', v.port, false) // adopted without a speed-gate check
      }
      if (state.activePort) {
        alive = await tcpAlive(state.activePort, '127.0.0.1', 600)
        state.portAlive = alive
      }
    } else if (state.provider && !alive && state.envPrior !== null) {
      state.lastError = 'proxy went down'
      deactivate()
    } else if (state.provider && alive && state.envPrior === null && !state.manualStop) {
      state.envPrior = applyProxyEnv(state.activePort, cfg.noProxy)
    }
    const probe = state.activePort
      ? await runProbe(state.activePort, { tcp: 600, tls: 5000 })
      : { listening: false, proxyOk: false, results: [] }
    return {
      state: state.provider ? (alive ? 'running' : 'degraded') : 'stopped',
      provider: state.provider,
      source: state.provider === 'clash' ? c.source : (state.provider === 'veee' ? v.source : null),
      pid: null,
      port: state.activePort || c.port || v.port,
      proxyUrl: state.activePort
        ? `http://127.0.0.1:${state.activePort}`
        : (c.proxyUrl || v.proxyUrl || null),
      socksUrl: state.activePort ? `socks5h://127.0.0.1:${state.activePort}` : null,
      proxyActive: alive,
      envActive: state.envPrior !== null,
      gatePassed: state.provider === 'veee' ? state.veeeGatePassed : true,
      lastError: state.lastError || c.lastError || v.lastError,
      startedAt: state.startedAt,
      idleSince: state.idleSince,
      probe,
      speedKbps: state.provider === 'veee' ? v.speedKbps : 0,
      line: state.provider === 'clash' ? c.node : (state.provider === 'veee' ? v.line : ''),
      config: {
        autoStart: config.autoStart === true,
        providerPreference: cfg.providerPreference,
        idleTimeoutMs: cfg.idleTimeoutMs,
        veeeMinSpeedKbps: cfg.veeeMinSpeedKbps,
        veeeSpeedTestUrl: cfg.veeeSpeedTestUrl,
        clashAppPath: c.appPath ?? null,
        clashController: c.controller ?? null,
        clashAutoSelectNode: config.clashAutoSelectNode !== false,
      },
      clash: c,
      veee: v,
    }
  }

  async function status() {
    return statusCore()
  }

  async function ensure() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      // Up before anything touches the network: statusCore probes, the provider
      // bring-up and the speed race all create/destroy connections.
      switchGuard.arm(cfg.switchGuardMs)
      const current = await statusCore()
      // Only a verified clash tunnel or a gate-validated veee tunnel
      // short-circuits — the AI decides VPN state; nothing auto-stops.
      if (current.proxyActive && current.envActive && (current.provider === 'clash' || (current.provider === 'veee' && current.gatePassed))) return current
      state.manualStop = false
      return ensureCore()
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  async function start() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      state.manualStop = false
      // Stopping the current providers resets every connection riding on them.
      switchGuard.arm(cfg.switchGuardMs)
      await clashManager.stop()
      await veeeManager.stop()
      deactivate()
      return ensureCore()
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  async function stop() {
    // wait for an in-flight ensure/start to settle, then stop for real
    while (state.busy) await SLEEP(300)
    state.busy = (async () => {
      state.manualStop = true
      switchGuard.arm(cfg.switchGuardMs)
      if (state.provider === 'clash') await clashManager.stop()
      else if (state.provider === 'veee') await veeeManager.stop()
      deactivate()
      return statusCore()
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  async function netcheck(url) {
    const c = await clashManager.netcheck(url)
    const v = await veeeManager.netcheck(url)
    const direct = v.direct
    const viaProxy = c.viaProxy || v.viaProxy
    const port = c.port || v.port
    return {
      url: v.url || c.url,
      host: v.host || c.host,
      port,
      direct,
      viaProxy,
      results: [
        { label: 'clash', port: c.port, viaProxy: c.viaProxy },
        { label: 'veee', port: v.port, viaProxy: v.viaProxy },
      ],
    }
  }

  async function speedtest() {
    const port = state.activePort
    if (port) {
      const r = await veeeSpeedTest(port, cfg.veeeSpeedTestUrl, { bytes: cfg.veeeSpeedTestBytes, timeoutMs: cfg.veeeSpeedTestTimeoutMs })
      return {
        port,
        provider: state.provider,
        url: cfg.veeeSpeedTestUrl,
        ...r,
        pass: r.ok && (cfg.veeeMinSpeedKbps <= 0 || r.kbps >= cfg.veeeMinSpeedKbps),
        minKbps: cfg.veeeMinSpeedKbps,
      }
    }
    const c = await clashManager.status()
    if (c.proxyActive && c.port) {
      const r = await veeeSpeedTest(c.port, cfg.veeeSpeedTestUrl, { bytes: cfg.veeeSpeedTestBytes, timeoutMs: cfg.veeeSpeedTestTimeoutMs })
      return { port: c.port, provider: 'clash', url: cfg.veeeSpeedTestUrl, ...r, pass: r.ok, minKbps: cfg.veeeMinSpeedKbps }
    }
    const v = await veeeManager.status()
    if (v.proxyActive && v.port) {
      const r = await veeeSpeedTest(v.port, cfg.veeeSpeedTestUrl, { bytes: cfg.veeeSpeedTestBytes, timeoutMs: cfg.veeeSpeedTestTimeoutMs })
      return { port: v.port, provider: 'veee', url: cfg.veeeSpeedTestUrl, ...r, pass: r.ok && (cfg.veeeMinSpeedKbps <= 0 || r.kbps >= cfg.veeeMinSpeedKbps), minKbps: cfg.veeeMinSpeedKbps }
    }
    return { ok: false, error: 'no active proxy to test', port: 0, kbps: 0 }
  }

  // Usage-based auto-restore is DISABLED by default (idleTimeoutMs = 0): the
  // AI decides VPN state. When enabled (> 0), stop the active provider and
  // clear the injected env after the port carried no client connections for
  // idleTimeoutMs. External GUIs (Clash Verge / Veee) keep running.
  async function autoRestore() {
    if (state.provider === 'clash') await clashManager.stop()
    else if (state.provider === 'veee') await veeeManager.stop()
    deactivate()
    state.manualStop = true
    const idleMin = Math.max(1, Math.round(cfg.idleTimeoutMs / 60000))
    state.lastError = `proxy auto-stopped after ${idleMin} min without traffic; call \`vpn\` action \`ensure\` again when foreign access is needed`
  }

  // Health monitor: keeps DSH_PROXY_ACTIVE fresh and clears env when the
  // active proxy disappears. Usage-based auto-restore only when enabled.
  function tick() {
    const own = (async () => {
      if (state.busy) return
      // Keep the guard aligned with reality: held for as long as the injected
      // env is ours, released (with the tail window) once it is gone.
      if (state.envPrior !== null) {
        if (cfg.switchGuardWhileActive) switchGuard.hold()
      } else if (switchGuard.isHeld()) {
        switchGuard.release()
      }
      const port = state.activePort
      if (!port) return
      const alive = await tcpAlive(port, '127.0.0.1', 800)
      state.portAlive = alive
      if (!alive) {
        state.idleSince = null
        if (state.envPrior !== null) {
          state.lastError = 'proxy went down'
          deactivate()
        }
        return
      }
      if (cfg.idleTimeoutMs <= 0) {
        state.idleSince = null
        return
      }
      const conns = await countConnections(port)
      if (conns === null) return // unknown (netstat failed): keep current state
      if (conns > 0) {
        state.idleSince = null
        return
      }
      if (state.idleSince === null) {
        state.idleSince = Date.now()
        return
      }
      if (Date.now() - state.idleSince >= cfg.idleTimeoutMs) {
        await autoRestore()
      }
    })()
    return own.then(() => undefined)
  }

  function dispose() {
    clashManager.dispose()
    veeeManager.dispose()
    deactivate()
    // Plugin unloading: hand the host back its own fail-loud handlers.
    switchGuard.disarm()
    state.busy = null
  }

  return {
    status,
    start,
    stop,
    ensure,
    netcheck,
    speedtest,
    selectNode: (opts) => clashManager.selectNode(opts),
    listNodes: () => clashManager.listNodes(),
    tick,
    dispose,
    monitorIntervalMs: cfg.monitorIntervalMs,
    autoStart: config.autoStart === true,
    shellFacts() {
      const port = state.activePort
      const alive = state.portAlive && !!port
      return {
        DSH_PROXY_URL: alive ? `http://127.0.0.1:${port}` : '',
        DSH_PROXY_SOCKS: alive ? `socks5h://127.0.0.1:${port}` : '',
        DSH_PROXY_ACTIVE: alive ? '1' : '0',
        DSH_PROXY_PROVIDER: alive ? (state.provider || '') : '',
      }
    },
  }
}

// ── presentation ─────────────────────────────────────────────────────────────

function formatStatus(s) {
  const lines = []
  if (s.state === 'running') {
    const providerTxt = s.provider === 'clash'
      ? `Clash Verge (app tunnel${s.line ? `, node "${s.line}"` : ''})`
      : s.provider === 'veee'
        ? `Veee${s.source === 'auto' ? ` (自动最佳线路${s.line ? ` "${s.line}"` : ''}${s.speedKbps ? `, ${s.speedKbps} kbps` : ''})` : ' (GUI 隧道)'}`
        : 'unknown'
    lines.push(`VPN: running — provider ${providerTxt}`)
  } else if (s.state === 'starting') {
    lines.push('VPN: starting…')
  } else if (s.state === 'degraded') {
    lines.push('VPN: degraded — proxy not working')
  } else {
    lines.push('VPN: stopped')
  }
  if (s.proxyUrl) lines.push(`proxy: ${s.proxyUrl}${s.socksUrl ? ` | ${s.socksUrl}` : ''}`)
  lines.push(`shell proxy env injected: ${s.envActive ? 'yes' : 'no'}`)
  if (s.probe && s.probe.results && s.probe.results.length > 0) {
    lines.push(`reachability through proxy: ${s.probe.results.map((r) => `${r.label} ${r.ok ? 'ok' : 'fail'}`).join(', ')}`)
  }
  if (s.clash) {
    const c = s.clash
    lines.push(`provider clash: installed=${c.available ? 'yes' : 'no'}, core=${c.coreUp ? 'up' : 'down'}, mode=${c.mode || 'rule'}${c.port ? `, port ${c.port}` : ''}${c.node ? `, node "${c.node}"` : ''}${c.group ? ` (via ${c.group})` : ''}${c.delayTestUrl ? `, delayTest ${c.delayTestUrl}` : ''}`)
    if (c.lastError && !(s.provider === 'clash' && s.lastError === c.lastError)) lines.push(`  clash: ${c.lastError}`)
  }
  if (s.veee) {
    const v = s.veee
    lines.push(`provider veee: installed=${v.available ? 'yes' : 'no'}, guiTunnel=${v.guiTunnelUp ? 'up' : 'down'}, session=${v.sessionToken ? (v.sessionExpired ? 'expired' : 'ok') : 'none'}, mode=${v.mode || 'off'}${v.source ? ` (${v.source})` : ''}${v.port ? `, port ${v.port}` : ''}${v.speedKbps ? `, ${v.speedKbps} kbps` : ''}${v.line ? `, line "${v.line}"` : ''}`)
    if (v.lastError && !(s.provider === 'veee' && s.lastError === v.lastError)) lines.push(`  veee: ${v.lastError}`)
  }
  if (s.lastError) lines.push(`last error: ${s.lastError}`)
  if (s.config) {
    if (s.config.clashAppPath) lines.push(`clash app: ${s.config.clashAppPath}`)
    if (s.config.clashController) lines.push(`clash controller: ${s.config.clashController}`)
    if (s.config.veeeMinSpeedKbps > 0 && s.provider === 'veee') {
      lines.push(`veee speed gate: ${s.config.veeeMinSpeedKbps} kbps`)
    }
    if (s.config.idleTimeoutMs > 0) {
      const idleMin = Math.max(1, Math.round(s.config.idleTimeoutMs / 60000))
      if (s.state === 'running') {
        const idleInfo = s.idleSince
          ? ` (idle since ${new Date(s.idleSince).toLocaleTimeString()})`
          : ' (active traffic)'
        lines.push(`auto-restore: stops and reverts env after ${idleMin} min without proxy traffic${idleInfo}`)
      } else if (s.state === 'stopped' && s.lastError?.includes('auto-stopped')) {
        lines.push(`auto-restore: previously auto-stopped (${idleMin} min idle); call vpn ensure when foreign access is needed again`)
      }
    } else {
      lines.push('auto-restore: disabled — the AI decides when the proxy stops (call vpn stop explicitly)')
    }
  }
  if (!s.proxyActive && s.state !== 'starting') {
    lines.push('hint: call vpn with action "start" to bring the proxy up (Clash Verge first, Veee second), then retry the failed network operation.')
  } else if (s.proxyActive) {
    lines.push('hint: proxy is active — plain retries of git/curl/pip/npm now go through it automatically (env injected).')
  }
  return lines.join('\n')
}

function formatNetcheck(n) {
  const lines = [`netcheck ${n.url}`]
  if (n.error) {
    lines.push(`  error: ${n.error}`)
    return lines.join('\n')
  }
  lines.push(`  direct: ${n.direct ? 'ok' : 'fail'}`)
  for (const r of n.results || []) {
    lines.push(`  via ${r.label} (port ${r.port || '—'}): ${r.viaProxy ? 'ok' : 'fail'}`)
  }
  if (!n.direct && n.viaProxy) lines.push('hint: direct is blocked; use the proxy for this host (call vpn ensure).')
  else if (n.direct && !n.viaProxy) lines.push('hint: direct works — no proxy needed for this host.')
  else if (!n.direct && !n.viaProxy) lines.push('hint: both routes fail — the VPN node itself may be unreachable; check the clash/veee state.')
  return lines.join('\n')
}

function formatSpeedtest(t) {
  const lines = [`speedtest ${t.url || ''}`]
  if (t.error && !t.partial && !t.ok) {
    lines.push(`  error: ${t.error}`)
    return lines.join('\n')
  }
  lines.push(`  via ${t.provider || 'proxy'} (port ${t.port}): ${t.ok ? `${t.kbps} kbps (${(t.bytes / 1024 / 1024).toFixed(2)} MB in ${(t.ms / 1000).toFixed(1)}s)` : 'failed'}${t.partial ? ' [partial — node may be slow]' : ''}${t.error ? ` (${t.error})` : ''}`)
  if (t.pass !== undefined) lines.push(`  speed gate: ${t.pass ? 'pass' : `fail (min ${t.minKbps} kbps)`}`)
  return lines.join('\n')
}

// ── plugin ───────────────────────────────────────────────────────────────────
//
// CRITICAL: apply() must never throw. dsh boots fail-loud — a loader entry
// that fails to apply aborts the whole plugin tree and the harness will not
// start. Every registration below is therefore isolated in its own try/catch:
// if anything fails (a future dsh API change, a bad schema, a missing
// service), the plugin logs the error and loads empty — the harness starts
// normally with or without this plugin.

const name = 'dsh-vpn'
const inject = ['tools', 'shellEnv', 'systemPrompt']

// The tool definition, built as a plain registry ToolDefinition (JSON Schema
// for parameters and output, with `required` at object level only — property
// level `required: true` is NOT valid JSON Schema and the registry rejects
// it). Exported so standalone tests can run the registry's own validators
// against it.
function makeVpnTool(manager) {
  return {
    name: 'vpn',
    description: 'Manage the local VPN/proxy (Clash Verge first, Veee VPN second) used for foreign-internet access, and diagnose network connectivity. Use it whenever a network operation fails, times out, or hangs — github, google, huggingface, npm/pip registries, raw.githubusercontent.com, gist, etc. — instead of getting stuck or retrying blindly: call vpn with action "ensure" (or "start"), wait until it reports "proxy active", then retry the operation. Provider priority: "ensure" adopts the running Clash Verge app (macOS: /Applications/Clash Verge.app via external-controller UNIX socket; Windows: Clash Verge.exe via TCP controller 127.0.0.1:9097 + secret) — it reads the mixed port from the core config, verifies the tunnel, auto-launches the app if its core is down, and when the selected node is dead it delay-tests the app\'s own nodes and selects a healthy one (Vless preferred, Shadowsocks never); if Clash Verge is unavailable it falls back to Veee VPN (best line through the Veee API with a speed gate, default 2048 kbps). AI-driven node switching: "select" picks a node from a pool by country (text matching — Chinese "美国"/"日本", English "United States"/"Japan", or short code "US"/"JP"/"HK") or by exact node name, delay-tests the candidates and selects the lowest-latency healthy one; "nodes" lists all pools and their nodes. Actions: "status" — current state, provider, proxy address, node and reachability of google/github; "ensure" — bring the proxy up if it is not already working (Clash Verge → Veee); "start" — force (re)start, same priority; "stop" — stop the active provider and remove the injected proxy env (external GUI processes such as Clash Verge/Veee are left running; only the env injection stops); "netcheck" — compare direct vs proxied reachability of a url (default https://www.google.com/generate_204; pass url to test another host, e.g. https://github.com); "speedtest" — measure download throughput through the active proxy (used by ensure for the Veee speed gate); "select" — switch node (params: country / node / group); "nodes" — list proxy pools. The proxy is enabled on demand and STAYS ON until the AI decides to stop it (no idle auto-stop by default; call "stop" explicitly). While the proxy is active, every shell command automatically receives HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY (and $env:DSH_PROXY_URL / $env:DSH_PROXY_ACTIVE / $env:DSH_PROXY_PROVIDER), so git/curl/pip/npm reach foreign sites with no extra flags.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['action'],
      properties: {
        action: {
          type: 'string',
          enum: ['status', 'ensure', 'start', 'stop', 'netcheck', 'speedtest', 'select', 'nodes'],
          description: 'What to do: status | ensure | start | stop | netcheck | speedtest | select | nodes.',
        },
        url: {
          type: 'string',
          description: 'URL to test with action "netcheck" (default https://www.google.com/generate_204).',
        },
        country: {
          type: 'string',
          description: 'Country to switch to with action "select" — text matching: Chinese ("美国"/"日本"), English ("United States"/"Japan") or short code ("US"/"JP"/"HK").',
        },
        node: {
          type: 'string',
          description: 'Exact or substring node name to switch to with action "select" (overrides country).',
        },
        group: {
          type: 'string',
          description: 'Target pool/group name for action "select" (default: the largest pool, e.g. 奶云 MilkCloud).',
        },
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: true,
        required: ['text', 'ok'],
        properties: {
          text: { type: 'string', description: 'Human-readable report.' },
          ok: { type: 'boolean', description: 'Whether the proxy is active (netcheck: whether any route works).' },
        },
      },
      render: (_args, value) => [{ type: 'text', text: value.text }],
    },
    async execute(args) {
      const action = args.action
      try {
        if (action === 'status') {
          const s = await manager.status()
          return { text: formatStatus(s), ok: s.proxyActive }
        }
        if (action === 'ensure') {
          const s = await manager.ensure()
          return { text: formatStatus(s), ok: s.proxyActive }
        }
        if (action === 'start') {
          const s = await manager.start()
          return { text: formatStatus(s), ok: s.proxyActive }
        }
        if (action === 'stop') {
          const s = await manager.stop()
          return { text: formatStatus(s), ok: false }
        }
        if (action === 'netcheck') {
          const url = args.url || 'https://www.google.com/generate_204'
          const n = await manager.netcheck(url)
          return { text: formatNetcheck(n), ok: n.direct || n.viaProxy }
        }
        if (action === 'speedtest') {
          const t = await manager.speedtest()
          return { text: formatSpeedtest(t), ok: !!t.ok }
        }
        if (action === 'nodes') {
          const n = await manager.listNodes()
          return { text: formatNodes(n), ok: n.ok }
        }
        if (action === 'select') {
          const r = await manager.selectNode({ node: args.node || '', country: args.country || '', group: args.group || '' })
          return { text: formatSelect(r), ok: r.ok }
        }
        return { text: `unknown vpn action: ${action}`, ok: false }
      } catch (err) {
        return { text: `vpn ${action} failed: ${err && err.message ? err.message : String(err)}`, ok: false }
      }
    },
    presentCall: (args) => (args && args.action
      ? { card: 'generic', title: `VPN ${args.action}`, kind: 'other', rawInput: args }
      : undefined),
  }
}

function formatSelect(r) {
  if (!r.ok) return `select failed: ${r.error || 'unknown error'}`
  const lines = [`selected ${r.node} (${r.group})`]
  if (r.delayMs !== null && r.delayMs !== undefined) lines.push(`  latency: ${r.delayMs} ms`)
  if (r.type) lines.push(`  type: ${r.type}`)
  return lines.join('\n')
}

function formatNodes(n) {
  if (!n.ok || !n.groups) return `nodes failed: ${n.error || 'unknown error'}`
  const lines = [`proxy pools (${n.groups.length}):`]
  for (const g of n.groups) {
    const nowMark = g.now ? `, now=${g.now}` : ''
    lines.push(`[${g.name}] (${g.type}, ${g.nodeCount} nodes${nowMark})`)
    for (const nd of g.nodes) {
      const country = nd.country ? ` ${nd.country}` : ''
      lines.push(`  - ${nd.name} [${nd.type}${country}]`)
    }
  }
  return lines.join('\n')
}

function apply(ctx, config = {}) {
  const log = (label, err) => {
    try {
      console.error(`[dsh-vpn] ${label}:`, err && err.message ? err.message : String(err))
    } catch { /* never throw from the logger */ }
  }

  let manager
  try {
    manager = createManager(config)
  } catch (err) {
    log('manager init failed — plugin loaded empty', err)
    return
  }

  // Registers run inside ctx.effect() (like the verified dsh-undo-savepoint
  // host plugin) so they execute when the host services are ready; every one
  // is isolated so a failure only logs and never blocks harness boot.
  ctx.effect(() => {
    try {
      ctx.provide('vpn', manager)
    } catch (err) {
      log('provide vpn service failed', err)
    }

    try {
      ctx.tools.register(makeVpnTool(manager))
    } catch (err) {
      log('register vpn tool failed', err)
    }

    try {
      ctx.shellEnv?.register?.({
        name: 'dsh-vpn',
        variables: {
          DSH_PROXY_URL: { description: 'Active HTTP proxy URL (http://127.0.0.1:<port>) while the VPN proxy is up; empty otherwise.' },
          DSH_PROXY_SOCKS: { description: 'Active SOCKS5 proxy URL (socks5h://127.0.0.1:<port>) while the VPN proxy is up; empty otherwise.' },
          DSH_PROXY_ACTIVE: { description: '1 while the VPN proxy answers on the local port, 0 otherwise.' },
          DSH_PROXY_PROVIDER: { description: 'Active proxy provider ("clash" or "veee") while the proxy is up; empty otherwise.' },
        },
        resolve: () => manager.shellFacts(),
      })
    } catch (err) {
      log('shellEnv register failed', err)
    }

    try {
      ctx.systemPrompt?.section?.({
        name: 'vpn-networking',
        order: 25,
        text: `Foreign-network access and the VPN proxy (AI-controlled, on demand only):
- The proxy is DISABLED by default. If an operation that needs the foreign internet fails or times out (github, google, huggingface, npm/pip registries, raw.githubusercontent.com, gist, etc.), do NOT retry blindly and do NOT get stuck: call the \`vpn\` tool with action \`ensure\`, wait until it reports the proxy active, then retry the operation.
- \`vpn ensure\` prefers Clash Verge (macOS: external-controller UNIX socket; Windows: TCP controller 127.0.0.1:9097 + secret auto-read from verge.yaml): it adopts the running app's tunnel, verifies it, auto-launches the app when its core is down, and when the selected node is dead it delay-tests the app's own nodes and selects the best healthy one (Vless preferred, Shadowsocks never). If Clash Verge is unavailable, it falls back to Veee VPN (auto-starts the Veee GUI over CDP if needed, speed gate default 2048 kbps).
- SMART NODE SWITCHING (AI decides): before accessing a service that needs a specific country, switch the node with \`vpn\` action \`select\` — e.g. ChatGPT/Gemini/Claude need a US node: \`select\` with country="US" (or "美国"); Japan: "JP"/"日本"; Hong Kong: "HK"/"香港". \`select\` delay-tests matching nodes (vless only, never ss) and picks the lowest-latency healthy one. Use action \`nodes\` to list all pools and their nodes first if unsure.
- The proxy STAYS ON until you decide to stop it — there is NO idle auto-stop. Call \`vpn\` action \`stop\` when foreign access is no longer needed (external GUI processes keep running; only the env injection stops). For domestic/Chinese sites (baidu, taobao, aliyun, npmmirror, etc.) do NOT call \`ensure\` — they work directly; if the proxy is active they are excluded via NO_PROXY anyway.
- While the proxy is active, every shell command automatically receives HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY (plus $env:DSH_PROXY_URL / $env:DSH_PROXY_ACTIVE / $env:DSH_PROXY_PROVIDER facts), so git/curl/pip/npm reach foreign sites with no extra flags — after \`ensure\`, plain retries usually just work.
- Use \`vpn\` action \`netcheck\` to diagnose a specific host (direct vs proxied); \`status\` to inspect the proxy and both providers; \`speedtest\` to re-measure throughput through the active proxy; \`stop\` to turn the active proxy off immediately (external GUI processes keep running; only the env injection stops).`,
      })
    } catch (err) {
      log('prompt section failed', err)
    }

    try {
      const timer = ctx.get('timer')
      let timerDisposer = null
      if (timer) timerDisposer = timer.interval(() => manager.tick(), manager.monitorIntervalMs)
      if (manager.autoStart) void manager.ensure().catch((err) => log('autoStart ensure failed', err))
      return () => {
        if (timerDisposer) {
          try { timerDisposer() } catch { /* noop */ }
        }
        try { manager.dispose() } catch { /* noop */ }
      }
    } catch (err) {
      log('timer/monitor setup failed', err)
      try { manager.dispose() } catch { /* noop */ }
      return undefined
    }
  })
}

// createManager/makeVpnTool/countProxyConnections are exported for standalone
// testing; the loader only reads name/inject/apply and ignores extra exports.
export { name, inject, apply, createManager, makeVpnTool, countProxyConnections, createSwitchGuard, isTransientNetworkError, pickProvider, tlsProbeViaProxy }

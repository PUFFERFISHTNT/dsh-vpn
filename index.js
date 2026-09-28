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
//  1. "clash" — Clash Verge (Rev) on macOS (default /Applications/Clash
//     Verge.app). Adopt-style: the verge-mihomo core runs as a root service
//     and is driven over its external-controller UNIX socket
//     (/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock); the
//     plugin reads the mixed port from GET /configs, probes the tunnel, and
//     when the selected node is dead it delay-tests the app's own nodes and
//     selects a healthy one through the controller API. The app is launched
//     if it is not running; it is never killed.
//  2. "veee" — the Veee VPN app. Two modes:
//     - auto: full control — reads the logged-in Veee session, picks the BEST
//       line through the Veee API, drives the proxy core over its encrypted
//       protocol, speed-tests and keeps the tunnel only when it passes the
//       speed gate (veeeMinSpeedKbps, default 2048 kbps);
//     - gui: adopt the Veee GUI's live tunnel on 127.0.0.1:15236 when no valid
//       session is available (the GUI must be connected).
//     Falls back to xray when Veee is unavailable, unlogged, or too slow.
//  3. "xray" — the previous behavior: "external" (v2rayN GUI already listening
//     on the proxy port, adopted as-is, never killed) or "managed" (the plugin
//     spawns xray.exe with the resolved config).
//
// Config (all optional):
//  - xrayPath: explicit xray.exe path (auto-detects v2rayN installs + PATH)
//  - configFile: explicit xray config JSON (default: v2rayN live config, else
//    the bundled xray-config.json)
//  - proxyPort: local proxy port (0 = read from the config JSON, default 10808)
//  - autoStart: start the proxy when the plugin activates (default false)
//  - autoRestart: restart a managed xray if its port dies (default true)
//  - monitorIntervalMs: health check cadence (default 15000)
//  - idleTimeoutMs: auto-restore (stop + clear env) after this many ms with NO
//    active proxy traffic (default 600000 = 10 min; 0 disables). This keeps the
//    proxy on only while foreign access is actually in use, so domestic sites
//    are never routed through the VPN for long.
//  - noProxy: NO_PROXY value while active
//  - clashEnabled: use the Clash Verge provider (default true)
//  - clashAppPath / clashSocketPath / clashPort: Clash Verge detection
//  - clashStartApp: launch Clash Verge when its core is down (default true)
//  - clashAutoSelectNode: pick a healthy node via the controller when the
//    tunnel probe fails (default true)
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
const BUNDLED_CONFIG = path.join(PLUGIN_DIR, 'xray-config.json')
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

function tlsProbeDirect(host, port, timeoutMs = 6000) {
  return new Promise((resolve) => {
    let done = false
    const finish = (ok) => {
      if (done) return
      done = true
      try { sock.destroy() } catch { /* noop */ }
      resolve(ok)
    }
    const sock = tls.connect({ host, port, servername: host, timeout: timeoutMs }, () => finish(true))
    sock.once('timeout', () => finish(false))
    sock.once('error', () => finish(false))
  })
}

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

// ── xray manager (external adopt / managed spawn; env owned by orchestrator) ─

function createXrayManager(config = {}, deps = {}) {
  const cfg = {
    xrayPath: String(config.xrayPath || ''),
    configFile: String(config.configFile || ''),
    proxyPort: Number(config.proxyPort) > 0 ? Number(config.proxyPort) : 0,
    autoStart: !!config.autoStart,
    autoRestart: config.autoRestart !== false,
    monitorIntervalMs: Math.max(5000, Number(config.monitorIntervalMs) || 15000),
  }
  const countConnections = deps.countConnections || countProxyConnections
  const state = {
    mode: 'stopped', // stopped | starting | running | degraded
    source: null, // null | managed | external
    pid: null,
    child: null,
    portAlive: false,
    lastError: null,
    startedAt: null,
    lastRestartAt: 0,
    manualStop: false, // user explicitly stopped; status() must not re-adopt
    busy: null,
  }

  function resolveXray() {
    const candidates = []
    if (cfg.xrayPath) candidates.push(cfg.xrayPath)
    if (process.platform === 'darwin') {
      const home = process.env.HOME || ''
      candidates.push(
        '/opt/homebrew/bin/xray', // Apple Silicon brew
        '/usr/local/bin/xray', // Intel brew
        '/opt/homebrew/opt/xray/bin/xray',
        '/usr/local/opt/xray/bin/xray',
        path.join(home, 'Applications', 'xray'),
        path.join(home, 'bin', 'xray'),
      )
    } else {
      const localAppData = process.env.LOCALAPPDATA || ''
      const programFiles = process.env.ProgramFiles || ''
      const programFilesX86 = process.env['ProgramFiles(x86)'] || ''
      const userProfile = process.env.USERPROFILE || ''
      candidates.push(
        'D:\\v2rayN-windows-64\\bin\\xray\\xray.exe',
        path.join(localAppData, 'v2rayN', 'bin', 'xray', 'xray.exe'),
        path.join(programFiles, 'v2rayN', 'bin', 'xray', 'xray.exe'),
        path.join(programFilesX86, 'v2rayN', 'bin', 'xray', 'xray.exe'),
        path.join(userProfile, 'v2rayN', 'bin', 'xray', 'xray.exe'),
        path.join(userProfile, 'Downloads', 'v2rayN', 'bin', 'xray', 'xray.exe'),
      )
    }
    for (const candidate of candidates) {
      if (candidate && fs.existsSync(candidate)) return { exe: candidate, cwd: pickCwd(candidate) }
    }
    for (const dir of String(process.env.PATH || '').split(process.platform === 'darwin' ? ':' : ';')) {
      if (!dir) continue
      const probe = path.join(dir, process.platform === 'darwin' ? 'xray' : 'xray.exe')
      if (fs.existsSync(probe)) return { exe: probe, cwd: pickCwd(probe) }
    }
    return null
  }

  // xray resolves geosite.dat/geoip.dat from its exe dir first (v2rayN keeps
  // them there); some installs keep them one level up.
  function pickCwd(exe) {
    const exeDir = path.dirname(exe)
    const parent = path.dirname(exeDir)
    for (const dir of [exeDir, parent]) {
      if (fs.existsSync(path.join(dir, 'geosite.dat')) || fs.existsSync(path.join(dir, 'geoip.dat'))) return dir
    }
    return exeDir
  }

  function resolveConfigFile() {
    if (cfg.configFile && fs.existsSync(cfg.configFile)) return cfg.configFile
    const xray = resolveXray()
    if (xray) {
      const v2rayNRoot = path.dirname(path.dirname(path.dirname(xray.exe)))
      const live = path.join(v2rayNRoot, 'binConfigs', 'config.json')
      if (fs.existsSync(live)) return live
    }
    return fs.existsSync(BUNDLED_CONFIG) ? BUNDLED_CONFIG : null
  }

  function resolvePort() {
    if (cfg.proxyPort > 0) return cfg.proxyPort
    const configFile = resolveConfigFile()
    if (configFile) {
      try {
        const parsed = JSON.parse(fs.readFileSync(configFile, 'utf8'))
        for (const inbound of parsed.inbounds || []) {
          if (inbound && Number(inbound.port) > 0) return Number(inbound.port)
        }
      } catch { /* fall through */ }
    }
    return 10808
  }

  async function runProbeOnPort(port, timeouts) {
    const listening = await tcpAlive(port, '127.0.0.1', timeouts.tcp)
    if (!listening) return { listening: false, proxyOk: false, results: [] }
    const results = []
    for (const target of PROBE_TARGETS) {
      results.push({ label: target.label, ok: await tlsProbeViaProxy(port, target.host, target.port, timeouts.tls) })
    }
    return { listening: true, proxyOk: results.some((r) => r.ok), results }
  }

  async function status() {
    const port = resolvePort()
    const probe = await runProbeOnPort(port, { tcp: 600, tls: 5000 })
    state.portAlive = probe.listening && probe.proxyOk
    const proxyActive = state.portAlive
    if (proxyActive) {
      // Self-healing: a healthy proxy on the port (e.g. the v2rayN GUI) is
      // adopted, so `vpn status` / `ensure` never leave a working proxy
      // unused. An explicit `stop` suppresses this until the next start/ensure.
      if ((state.mode === 'stopped' || state.mode === 'degraded') && !state.manualStop) {
        state.mode = 'running'
        if (state.source !== 'managed') state.source = 'external'
        state.lastError = null
        state.startedAt = state.startedAt ?? Date.now()
      }
    } else if (state.mode === 'running' || state.mode === 'starting' || state.mode === 'degraded') {
      if (state.source === 'external') {
        state.mode = 'stopped'
        state.source = null
        state.lastError = 'the previously adopted external proxy is no longer reachable'
      } else if (state.mode === 'running') {
        state.mode = 'degraded'
        state.lastError = 'proxy port is not answering'
      }
    }
    return {
      state: state.mode,
      source: state.source,
      pid: state.pid,
      port,
      proxyUrl: `http://127.0.0.1:${port}`,
      socksUrl: `socks5h://127.0.0.1:${port}`,
      proxyActive,
      envActive: false, // env is owned by the orchestrator
      lastError: state.lastError,
      startedAt: state.startedAt,
      probe,
      config: {
        xrayPath: resolveXray()?.exe ?? null,
        configFile: resolveConfigFile() ?? null,
        autoStart: cfg.autoStart,
        autoRestart: cfg.autoRestart,
      },
    }
  }

  async function start() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      state.manualStop = false
      const port = resolvePort()

      // 1. Adopt an already-running healthy proxy (e.g. the v2rayN GUI).
      const listening = await tcpAlive(port, '127.0.0.1', 800)
      if (listening) {
        const probe = await runProbeOnPort(port, { tcp: 600, tls: 7000 })
        if (probe.proxyOk) {
          state.mode = 'running'
          if (state.source !== 'managed') state.source = 'external'
          state.lastError = null
          state.startedAt = state.startedAt ?? Date.now()
          state.portAlive = true
          return status()
        }
        state.mode = 'degraded'
        state.lastError = `port ${port} is occupied but the proxy probe failed — another process holds the port without a working tunnel`
        state.portAlive = false
        return status()
      }

      // 2. Spawn a managed xray.
      if (state.child) {
        try { state.child.kill() } catch { /* noop */ }
        state.child = null
        state.pid = null
      }
      const xray = resolveXray()
      if (!xray) {
        state.mode = 'stopped'
        state.source = null
        state.lastError = process.platform === 'darwin'
          ? 'xray not found — set config.xrayPath or install via brew install xray (probed: /opt/homebrew/bin/xray, /usr/local/bin/xray, PATH)'
          : 'xray.exe not found — set config.xrayPath or install v2rayN (auto-detected: D:\\v2rayN-windows-64, %LOCALAPPDATA%\\v2rayN, Program Files, PATH)'
        return status()
      }
      const configFile = resolveConfigFile()
      if (!configFile) {
        state.mode = 'stopped'
        state.source = null
        state.lastError = `no xray config found — set config.configFile or provide ${BUNDLED_CONFIG}`
        return status()
      }

      fs.mkdirSync(RUN_DIR, { recursive: true })
      const logFd = fs.openSync(path.join(RUN_DIR, 'xray.log'), 'a')
      let child
      try {
        child = spawn(xray.exe, ['run', '-c', configFile], {
          cwd: xray.cwd,
          stdio: ['ignore', logFd, logFd],
          windowsHide: true,
        })
      } catch (err) {
        try { fs.closeSync(logFd) } catch { /* noop */ }
        state.mode = 'stopped'
        state.source = null
        state.lastError = `xray spawn failed: ${err.message}`
        return status()
      }
      state.child = child
      state.pid = child.pid ?? null
      state.mode = 'starting'
      state.source = 'managed'
      state.startedAt = Date.now()
      state.lastError = null
      state.portAlive = false
      try { fs.writeFileSync(path.join(RUN_DIR, 'xray.pid'), String(child.pid ?? '')) } catch { /* noop */ }

      child.once('error', (err) => {
        state.lastError = `xray spawn failed: ${err.message}`
        if (state.child === child) state.mode = 'degraded'
      })
      child.once('exit', () => {
        try { fs.closeSync(logFd) } catch { /* noop */ }
        if (state.child === child) {
          state.child = null
          state.pid = null
          state.portAlive = false
          state.mode = 'stopped'
        }
      })

      const deadline = Date.now() + 15000
      let up = false
      while (Date.now() < deadline) {
        if (await tcpAlive(port, '127.0.0.1', 600)) { up = true; break }
        await SLEEP(400)
      }
      if (!up) {
        state.mode = 'degraded'
        state.lastError = `xray started (pid ${state.pid}) but port ${port} never opened — see ${path.join(RUN_DIR, 'xray.log')}`
        return status()
      }
      const probe = await runProbeOnPort(port, { tcp: 600, tls: 9000 })
      if (!probe.proxyOk) {
        state.mode = 'degraded'
        state.lastError = 'port is open but the tunnel probe failed — the VPN node may be unreachable; check the xray log or your subscription'
        return status()
      }
      state.mode = 'running'
      state.lastError = null
      state.portAlive = true
      return status()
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
      state.manualStop = true
      const port = resolvePort()
      const child = state.child
      if (child) {
        try { child.kill() } catch { /* noop */ }
        const deadline = Date.now() + 3000
        while (Date.now() < deadline && state.child) await SLEEP(200)
        if (state.child && state.pid) {
          if (process.platform === 'darwin') {
            try { process.kill(state.pid, 'SIGTERM') } catch { /* noop */ }
            await SLEEP(800)
            try { process.kill(state.pid, 'SIGKILL') } catch { /* noop */ }
          } else {
            try {
              spawn('taskkill', ['/PID', String(state.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true })
            } catch { /* noop */ }
          }
          await SLEEP(600)
        }
        state.child = null
        state.pid = null
      }
      state.mode = 'stopped'
      state.source = null
      state.portAlive = await tcpAlive(port, '127.0.0.1', 400)
      state.lastError = null
      return status()
    })()
    try {
      return await state.busy
    } finally {
      state.busy = null
    }
  }

  async function ensure() {
    const current = await status()
    if (current.proxyActive) return current
    state.manualStop = false
    return start()
  }

  async function netcheck(url) {
    const port = resolvePort()
    let host = 'www.google.com'
    let targetPort = 443
    let protocol = 'https:'
    try {
      const parsed = new URL(url)
      host = parsed.hostname
      protocol = parsed.protocol
      targetPort = parsed.port ? Number(parsed.port) : (parsed.protocol === 'http:' ? 80 : 443)
    } catch {
      return { url, host, port, direct: false, viaProxy: false, error: `invalid url: ${url}` }
    }
    const direct = targetPort === 80
      ? await tcpAlive(targetPort, host, 6000)
      : await tlsProbeDirect(host, targetPort, 6000)
    const viaProxy = await tlsProbeViaProxy(port, host, targetPort, 9000)
    state.portAlive = await tcpAlive(port, '127.0.0.1', 400)
    return { url, host, port, protocol, direct, viaProxy }
  }

  // Health monitor for managed xray (auto-restart with backoff).
  function tick() {
    return (async () => {
      if (state.busy) return
      const port = resolvePort()
      const alive = await tcpAlive(port, '127.0.0.1', 800)
      state.portAlive = alive
      if (!alive) {
        if (state.mode === 'running' || state.mode === 'degraded' || state.mode === 'starting') {
          const canRestart = state.source === 'managed'
            && cfg.autoRestart
            && Date.now() - state.lastRestartAt > 60000
          if (canRestart) {
            state.lastRestartAt = Date.now()
            void start()
          } else {
            state.mode = 'stopped'
            state.source = null
            state.portAlive = false
            state.lastError = 'proxy went down'
          }
        }
      }
    })()
  }

  function dispose() {
    const child = state.child
    if (child) {
      try { child.kill() } catch { /* noop */ }
      state.child = null
      state.pid = null
    }
    state.mode = 'stopped'
    state.portAlive = false
  }

  return {
    status,
    start,
    stop,
    ensure,
    netcheck,
    tick,
    dispose,
    port: resolvePort,
    monitorIntervalMs: cfg.monitorIntervalMs,
    autoStart: cfg.autoStart,
  }
}

// ── orchestrator: veee first, xray fallback ──────────────────────────────────

function createManager(config = {}, deps = {}) {
  const cfg = {
    noProxy: String(config.noProxy || DEFAULT_NO_PROXY),
    idleTimeoutMs: Math.max(0, Number(config.idleTimeoutMs) || 600000),
    monitorIntervalMs: Math.max(5000, Number(config.monitorIntervalMs) || 15000),
    veeeEnabled: config.veeeEnabled !== false,
    veeeMinSpeedKbps: Number(config.veeeMinSpeedKbps) >= 0 ? Number(config.veeeMinSpeedKbps) : 2048,
    veeeSpeedTestUrl: String(config.veeeSpeedTestUrl || 'https://speed.cloudflare.com/__down?bytes=2000000'),
    veeeSpeedTestBytes: Number(config.veeeSpeedTestBytes) > 0 ? Number(config.veeeSpeedTestBytes) : 2000000,
    veeeSpeedTestTimeoutMs: Math.max(5000, Number(config.veeeSpeedTestTimeoutMs) || 12000),
  }
  const countConnections = deps.countConnections || countProxyConnections
  const clashManager = createClashManager(config)
  const veeeManager = createVeeeManager(config)
  const xrayManager = createXrayManager(config)
  const state = {
    provider: null, // null | clash | veee | xray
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
    clearProxyEnv(state.envPrior)
    state.envPrior = null
    state.provider = null
    state.activePort = 0
    state.portAlive = false
    state.idleSince = null
    state.veeeGatePassed = false
  }

  async function ensureCore() {
    // 1. Clash Verge first (adopt the app's own tunnel + nodes).
    const c = await clashManager.ensure()
    if (c.proxyActive && c.port) {
      activate('clash', c.port, true) // clashManager.ensure() verified the tunnel
      return statusCore()
    }
    // 2. Veee second (best line + speed gate inside the provider).
    if (cfg.veeeEnabled) {
      const v = await veeeManager.ensure()
      if (v.proxyActive && v.port) {
        activate('veee', v.port, true) // veeeManager.ensure() already ran the speed gate
        return statusCore()
      }
    }
    // 3. xray fallback.
    const x = await xrayManager.ensure()
    if (x.proxyActive && x.port) {
      activate('xray', x.port)
      return statusCore()
    }
    return statusCore()
  }

  async function statusCore() {
    const c = await clashManager.status()
    const v = await veeeManager.status()
    const x = await xrayManager.status()
    let alive = false
    if (state.activePort) {
      alive = await tcpAlive(state.activePort, '127.0.0.1', 600)
      state.portAlive = alive
    }
    // Self-healing adoption: a healthy provider tunnel gets picked up and its
    // env injected, so `vpn status` / `ensure` never leave a working proxy
    // uninjected. An explicit `stop` suppresses this until the next ensure.
    if (!state.provider && !state.manualStop) {
      if (c.proxyActive && c.port) activate('clash', c.port, true) // adopted; clash verified the tunnel itself
      else if (cfg.veeeEnabled && v.proxyActive && v.port) activate('veee', v.port, false) // adopted without a speed-gate check
      else if (x.proxyActive && x.port) activate('xray', x.port)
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
      source: state.provider === 'clash' ? c.source : (state.provider === 'veee' ? v.source : (state.provider === 'xray' ? x.source : null)),
      pid: state.provider === 'xray' ? x.pid : null,
      port: state.activePort || c.port || v.port || x.port,
      proxyUrl: state.activePort
        ? `http://127.0.0.1:${state.activePort}`
        : (c.proxyUrl || v.proxyUrl || x.proxyUrl || null),
      socksUrl: state.activePort ? `socks5h://127.0.0.1:${state.activePort}` : null,
      proxyActive: alive,
      envActive: state.envPrior !== null,
      gatePassed: state.provider === 'veee' ? state.veeeGatePassed : true,
      lastError: state.lastError || c.lastError || v.lastError || x.lastError,
      startedAt: state.startedAt,
      idleSince: state.idleSince,
      probe,
      speedKbps: state.provider === 'veee' ? v.speedKbps : 0,
      line: state.provider === 'clash' ? c.node : (state.provider === 'veee' ? v.line : ''),
      config: {
        xrayPath: x.config?.xrayPath ?? null,
        configFile: x.config?.configFile ?? null,
        autoStart: x.config?.autoStart ?? false,
        autoRestart: x.config?.autoRestart ?? true,
        idleTimeoutMs: cfg.idleTimeoutMs,
        veeeMinSpeedKbps: cfg.veeeMinSpeedKbps,
        veeeSpeedTestUrl: cfg.veeeSpeedTestUrl,
        clashAppPath: c.appPath ?? null,
        clashSocketPath: c.socketPath ?? null,
        clashAutoSelectNode: config.clashAutoSelectNode !== false,
      },
      clash: c,
      veee: v,
      xray: x,
    }
  }

  async function status() {
    return statusCore()
  }

  async function ensure() {
    if (state.busy) return state.busy
    state.busy = (async () => {
      const current = await statusCore()
      // Only a verified clash tunnel or a gate-validated veee tunnel
      // short-circuits. An xray tunnel that was merely self-healed into place
      // (e.g. an orphaned xray still on the port) must NOT block the
      // clash-first priority — ensureCore will try clash, then veee, and fall
      // back to xray (which is already running, so it is cheap).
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
      await clashManager.stop()
      await veeeManager.stop()
      await xrayManager.stop()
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
      if (state.provider === 'clash') await clashManager.stop()
      else if (state.provider === 'veee') await veeeManager.stop()
      else if (state.provider === 'xray') await xrayManager.stop()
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
    const x = await xrayManager.netcheck(url)
    const direct = v.direct || x.direct
    const viaProxy = c.viaProxy || v.viaProxy || x.viaProxy
    const port = c.port || v.port || x.port
    return {
      url: v.url || x.url,
      host: v.host || x.host,
      port,
      direct,
      viaProxy,
      results: [
        { label: 'clash', port: c.port, viaProxy: c.viaProxy },
        { label: 'veee', port: v.port, viaProxy: v.viaProxy },
        { label: 'xray', port: x.port, viaProxy: x.viaProxy },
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
    const x = await xrayManager.status()
    if (x.proxyActive && x.port) {
      const r = await veeeSpeedTest(x.port, cfg.veeeSpeedTestUrl, { bytes: cfg.veeeSpeedTestBytes, timeoutMs: cfg.veeeSpeedTestTimeoutMs })
      return { port: x.port, provider: 'xray', url: cfg.veeeSpeedTestUrl, ...r, pass: r.ok, minKbps: cfg.veeeMinSpeedKbps }
    }
    return { ok: false, error: 'no active proxy to test', port: 0, kbps: 0 }
  }

  // Usage-based auto-restore: stop the active provider and clear the injected
  // env after the port has carried no client connections for idleTimeoutMs.
  // An external GUI (v2rayN / Veee / Clash Verge) keeps running; only our
  // child + env stop.
  async function autoRestore() {
    if (state.provider === 'clash') await clashManager.stop()
    else if (state.provider === 'veee') await veeeManager.stop()
    else if (state.provider === 'xray') await xrayManager.stop()
    deactivate()
    state.manualStop = true
    const idleMin = Math.max(1, Math.round(cfg.idleTimeoutMs / 60000))
    state.lastError = `proxy auto-stopped after ${idleMin} min without traffic; call \`vpn\` action \`ensure\` again when foreign access is needed`
  }

  // Health monitor: keeps DSH_PROXY_ACTIVE fresh, clears env when the active
  // proxy disappears, restarts a managed xray that died, and applies
  // usage-based auto-restore when the proxy sits idle for idleTimeoutMs.
  function tick() {
    const xrayTick = xrayManager.tick() // managed xray auto-restart with backoff
    const own = (async () => {
      if (state.busy) return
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
    return Promise.allSettled([xrayTick, own]).then(() => undefined)
  }

  function dispose() {
    clashManager.dispose()
    veeeManager.dispose()
    xrayManager.dispose()
    deactivate()
    state.busy = null
  }

  return {
    status,
    start,
    stop,
    ensure,
    netcheck,
    speedtest,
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
        : `xray${s.source === 'managed' ? ' (plugin-managed)' : ' (adopted external, e.g. v2rayN)'}${s.pid ? `, pid ${s.pid}` : ''}`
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
  if (s.xray) {
    const x = s.xray
    lines.push(`provider xray: state=${x.state}, source=${x.source || 'none'}${x.pid ? `, pid ${x.pid}` : ''}, port ${x.port}`)
    if (x.lastError && !(s.provider === 'xray' && s.lastError === x.lastError)) lines.push(`  xray: ${x.lastError}`)
  }
  if (s.lastError) lines.push(`last error: ${s.lastError}`)
  if (s.config) {
    if (s.config.xrayPath) lines.push(`xray binary: ${s.config.xrayPath}`)
    if (s.config.configFile) lines.push(`config file: ${s.config.configFile}`)
    if (s.config.clashAppPath) lines.push(`clash app: ${s.config.clashAppPath}`)
    if (s.config.clashSocketPath) lines.push(`clash controller: ${s.config.clashSocketPath}`)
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
    }
  }
  if (!s.proxyActive && s.state !== 'starting') {
    lines.push('hint: call vpn with action "start" to bring the proxy up (Clash Verge first, Veee second, xray fallback), then retry the failed network operation.')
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
  else if (!n.direct && !n.viaProxy) lines.push('hint: both routes fail — the VPN node itself may be unreachable; check the clash/veee/xray state.')
  return lines.join('\n')
}

function formatSpeedtest(t) {
  const lines = [`speedtest ${t.url || ''}`]
  if (t.error) {
    lines.push(`  error: ${t.error}`)
    return lines.join('\n')
  }
  lines.push(`  via ${t.provider || 'proxy'} (port ${t.port}): ${t.ok ? `${t.kbps} kbps (${(t.bytes / 1024 / 1024).toFixed(2)} MB in ${(t.ms / 1000).toFixed(1)}s)` : 'failed'}`)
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

const name = 'dsh-vpn-mac'
const inject = ['tools', 'shellEnv', 'systemPrompt']

// The tool definition, built as a plain registry ToolDefinition (JSON Schema
// for parameters and output, with `required` at object level only — property
// level `required: true` is NOT valid JSON Schema and the registry rejects
// it). Exported so standalone tests can run the registry's own validators
// against it.
function makeVpnTool(manager) {
  return {
    name: 'vpn',
    description: 'Manage the local VPN/proxy (Clash Verge first, Veee VPN second, xray/v2rayN fallback) used for foreign-internet access, and diagnose network connectivity. Use it whenever a network operation fails, times out, or hangs — github, google, huggingface, npm/pip registries, raw.githubusercontent.com, gist, etc. — instead of getting stuck or retrying blindly: call vpn with action "ensure" (or "start"), wait until it reports "proxy active", then retry the operation. Provider priority: "ensure" adopts the running Clash Verge app (macOS: /Applications/Clash Verge.app, verge-mihomo core driven over its external-controller UNIX socket) — it reads the mixed port from the core config, verifies the tunnel, and when the selected node is dead it delay-tests the app\'s own nodes and selects a healthy one; if Clash Verge is unavailable it falls back to Veee VPN (best line through the Veee API with a speed gate, default 2048 kbps), then to xray (adopts an already-running v2rayN/xray on the local port, or spawns a managed xray with the v2rayN config). Actions: "status" — current state, provider, proxy address, and reachability of google/github; "ensure" — bring the proxy up if it is not already working (Clash Verge → Veee → xray); "start" — force (re)start, same priority; "stop" — stop the active provider and remove the injected proxy env (external GUI processes such as Clash Verge/v2rayN/Veee are left running; only the env injection stops); "netcheck" — compare direct vs proxied reachability of a url (default https://www.google.com/generate_204; pass url to test another host, e.g. https://github.com); "speedtest" — measure download throughput through the active proxy (used by ensure for the Veee speed gate). The proxy is usage-based: it is enabled on demand, and once enabled it auto-stops and reverts the shell env after a period with no proxy traffic (default 10 min), so domestic sites are not routed through the VPN. While the proxy is active, every shell command automatically receives HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY (and $env:DSH_PROXY_URL / $env:DSH_PROXY_ACTIVE / $env:DSH_PROXY_PROVIDER), so git/curl/pip/npm reach foreign sites with no extra flags.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['action'],
      properties: {
        action: {
          type: 'string',
          enum: ['status', 'ensure', 'start', 'stop', 'netcheck', 'speedtest'],
          description: 'What to do: status | ensure | start | stop | netcheck | speedtest.',
        },
        url: {
          type: 'string',
          description: 'URL to test with action "netcheck" (default https://www.google.com/generate_204).',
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

function apply(ctx, config = {}) {
  const log = (label, err) => {
    try {
      console.error(`[dsh-vpn-mac] ${label}:`, err && err.message ? err.message : String(err))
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
        name: 'dsh-vpn-mac',
        variables: {
          DSH_PROXY_URL: { description: 'Active HTTP proxy URL (http://127.0.0.1:<port>) while the VPN proxy is up; empty otherwise.' },
          DSH_PROXY_SOCKS: { description: 'Active SOCKS5 proxy URL (socks5h://127.0.0.1:<port>) while the VPN proxy is up; empty otherwise.' },
          DSH_PROXY_ACTIVE: { description: '1 while the VPN proxy answers on the local port, 0 otherwise.' },
          DSH_PROXY_PROVIDER: { description: 'Active proxy provider ("clash", "veee" or "xray") while the proxy is up; empty otherwise.' },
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
        text: `Foreign-network access and the VPN proxy (usage-based, on demand only):
- The proxy is DISABLED by default. If an operation that needs the foreign internet fails or times out (github, google, huggingface, npm/pip registries, raw.githubusercontent.com, gist, etc.), do NOT retry blindly and do NOT get stuck: call the \`vpn\` tool with action \`ensure\`, wait until it reports the proxy active, then retry the operation.
- \`vpn ensure\` prefers Clash Verge (macOS): it adopts the running Clash Verge app's tunnel (verge-mihomo core driven over its external-controller UNIX socket), verifies the tunnel, and when the selected node is dead it delay-tests the app's own nodes and selects a healthy one automatically. If Clash Verge is unavailable, it falls back to Veee VPN (auto-starts the Veee GUI over CDP if needed, speed gate default 2048 kbps), then to xray.
- While the proxy is active, every shell command automatically receives HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY (plus $env:DSH_PROXY_URL / $env:DSH_PROXY_ACTIVE / $env:DSH_PROXY_PROVIDER facts), so git/curl/pip/npm reach foreign sites with no extra flags — after \`ensure\`, plain retries usually just work.
- The proxy auto-stops and reverts the shell env after ~10 minutes with no proxy traffic, so domestic sites are NOT routed through the VPN: do not call \`ensure\` for domestic/Chinese sites (baidu, taobao, aliyun, npmmirror, etc.) — those work directly; call it only when a foreign-host operation actually fails. If a later foreign operation fails again after an auto-stop, just call \`ensure\` again.
- Use \`vpn\` action \`netcheck\` to diagnose a specific host (direct vs proxied); \`status\` to inspect the proxy and all three providers; \`speedtest\` to re-measure throughput through the active proxy; \`stop\` to turn the active proxy off immediately (external GUI processes keep running; only the env injection stops).`,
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
export { name, inject, apply, createManager, createXrayManager, makeVpnTool, countProxyConnections }

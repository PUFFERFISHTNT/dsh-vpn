// Child process for the no-crash regression suite — spawned by test/no-crash.mjs,
// never meant to be run by hand (some scenarios are SUPPOSED to die here).
//
// It reproduces the host environment that makes the bug fatal:
//   * DSH installs a fail-loud handler (installFailLoud): one diagnostic line on
//     stderr, then process.exit(1). Any unhandled 'error' event on any socket or
//     stream therefore takes the whole desktop app down.
//   * A provider switch (vpn ensure: core bring-up, node change, dual-channel
//     speed race, proxy env re-point) resets connections that are in flight.
//
// Scenario names come from argv[2]; the parent asserts on exit code + output.
import net from 'node:net'
import tls from 'node:tls'

const mode = process.argv[2] || 'race'
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const log = (...a) => process.stdout.write(`${a.join(' ')}\n`)
const note = (...a) => process.stderr.write(`${a.join(' ')}\n`)

// ── the host's fail-loud contract, reproduced verbatim ───────────────────────
process.on('uncaughtException', (err) => {
  note(`dsh: fatal uncaught exception: ${(err && err.message) || err} code=${(err && err.code) || ''}`)
  process.exit(1)
})
process.on('unhandledRejection', (err) => {
  note(`dsh: fatal load failure: ${(err && err.message) || err}`)
  process.exit(1)
})

const { speedTest, runProbe, tlsProbeDirect, tlsProbeViaProxy: veeeProbe } = await import('../veee.js')
const { tlsProbeViaProxy: clashProbe } = await import('../clash.js')
const { tlsProbeViaProxy: indexProbe, createSwitchGuard } = await import('../index.js')

// ── fakes ────────────────────────────────────────────────────────────────────
// An HTTP proxy that answers CONNECT 200 and then breaks the tunnel while the
// client's TLS handshake is still running — exactly what a switch does to the
// connections the speed race has in flight.
function fakeProxy(breakMode = 'destroy', delayMs = 8) {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => {
      sock.on('error', () => { /* the fake is allowed to lose sockets */ })
      let answered = false
      sock.on('data', () => {
        if (answered) return
        answered = true
        sock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        setTimeout(() => {
          try {
            if (breakMode === 'reset') sock.resetAndDestroy()
            else sock.destroy()
          } catch { /* already gone */ }
        }, delayMs)
      })
    })
    srv.on('error', () => {})
    srv.listen(0, '127.0.0.1', () => resolve({ srv, port: srv.address().port }))
  })
}

// A bare TCP endpoint that accepts and then drops the socket: a TLS client
// handshaking against it fails with the crash message.
function fakeTlsEndpoint(breakMode = 'destroy', delayMs = 8) {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => {
      sock.on('error', () => {})
      setTimeout(() => {
        try {
          if (breakMode === 'reset') sock.resetAndDestroy()
          else sock.destroy()
        } catch { /* already gone */ }
      }, delayMs)
    })
    srv.on('error', () => {})
    srv.listen(0, '127.0.0.1', () => resolve({ srv, port: srv.address().port }))
  })
}

// A socket the plugin does NOT own (another plugin / the host's own API client):
// unguarded on purpose, so a reset lands as an uncaught exception unless the
// switch guard is holding the process-level slot.
async function foreignReset(breakMode = 'destroy') {
  const { port } = await fakeTlsEndpoint(breakMode, 8)
  tls.connect({ host: '127.0.0.1', port, servername: 'foreign.example.com' })
  await sleep(600)
}

const SCENARIOS = {
  // (1) the exact crash: the dual-channel race's worker, tunnel broken mid-handshake
  async speedtest() {
    for (const breakMode of ['destroy', 'reset']) {
      const { port } = await fakeProxy(breakMode)
      const r = await speedTest(port, 'https://speed.example.com/__down?bytes=1000', { bytes: 1000, timeoutMs: 3000 })
      log(`speedTest[${breakMode}] ->`, JSON.stringify({ ok: r.ok, bytes: r.bytes, error: r.error }))
    }
  },

  // (2) ensureCore's real shape: two channels raced in parallel while both cores
  // are being brought up/reset, twice (two ensures), guard armed as in production
  async race() {
    const guard = createSwitchGuard((line) => log(line))
    const ports = []
    for (const breakMode of ['destroy', 'reset']) ports.push((await fakeProxy(breakMode, 5)).port)
    for (let round = 0; round < 2; round++) {
      guard.arm(90000)
      guard.hold()
      const raced = await Promise.all(ports.map((port) => speedTest(port, 'https://speed.example.com/__down?bytes=2000000', { bytes: 2000000, timeoutMs: 3000 })))
      log(`race ${round + 1}: ${raced.map((r) => `${r.kbps}kbps${r.error ? ` (${r.error})` : ''}`).join(' vs ')}`)
      guard.release()
    }
  },

  // (3) every probe helper the plugin uses, against breaking tunnels
  async probes() {
    for (const breakMode of ['destroy', 'reset']) {
      const proxy = await fakeProxy(breakMode)
      const tlsBroken = await fakeTlsEndpoint(breakMode)
      log(`probes[${breakMode}]`,
        'runProbe=', JSON.stringify(await runProbe(proxy.port, { tcp: 600, tls: 2500 })),
        'veee=', await veeeProbe(proxy.port, 'www.google.com', 443, 2500),
        'clash=', await clashProbe(proxy.port, 'www.google.com', 443, 2500),
        'index=', await indexProbe(proxy.port, 'www.google.com', 443, 2500),
        'direct=', await tlsProbeDirect('127.0.0.1', tlsBroken.port, 2500))
    }
  },

  // (4) a reset that lands on a socket the plugin does not own, guard armed
  async foreignSocket() {
    const guard = createSwitchGuard((line) => log(line))
    guard.arm(90000)
    guard.hold()
    await foreignReset()
    log('guard capture owned:', guard.ownsCapture())
  },

  // (5) same, but a handler is installed AFTER arm() — the loader/other plugins
  // do this, and it is why a listener-slot takeover alone cannot protect the host
  async lateHandler() {
    const guard = createSwitchGuard((line) => log(line))
    guard.arm(90000)
    guard.hold()
    process.on('uncaughtException', (err) => {
      note(`dsh: fatal uncaught exception (late handler): ${(err && err.message) || err}`)
      process.exit(1)
    })
    await foreignReset()
  },

  // (6) NEGATIVE CONTROL: without the guard the very same reset must kill the
  // process — proof that the survival scenarios above are meaningful
  async unguarded() {
    await foreignReset('destroy')
  },

  // (7) NEGATIVE CONTROL: a real bug must still fail loud (the guard only
  // absorbs transient network errors, it does not neuter the host)
  async realBug() {
    const guard = createSwitchGuard((line) => log(line))
    guard.arm(90000)
    guard.hold()
    setTimeout(() => { throw new TypeError('real bug') }, 0)
    await sleep(500)
  },
}

const run = SCENARIOS[mode]
if (!run) {
  note(`unknown scenario: ${mode}`)
  process.exit(2)
}
try {
  await run()
} catch (err) {
  // The plugin's own promises must resolve, never reject — report if one did.
  note(`scenario ${mode} rejected: ${err && err.message}`)
}
await sleep(300)
log('SURVIVED')
process.exit(0)

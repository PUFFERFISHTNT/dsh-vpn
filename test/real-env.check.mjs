// MANUAL check — run it against the REAL environment (real Clash Verge / Veee).
// Not part of `npm test`: it needs a live VPN and it talks to the actual proxy
// ports. It is read-only by design (status / probe / speed test / netcheck):
// it never stops a provider, never switches a node and never re-points the
// parent's env — it only exercises the plugin's own socket code, which is what
// used to kill the host, with the host's fail-loud contract installed so an
// escaped socket error is visible instead of silent.
//
// Run:  node test/real-env.check.mjs
import { createManager } from '../index.js'

process.on('uncaughtException', (err) => {
  process.stderr.write(`dsh: fatal uncaught exception: ${(err && err.message) || err} code=${(err && err.code) || ''}\n`)
  process.exit(1)
})
process.on('unhandledRejection', (err) => {
  process.stderr.write(`dsh: fatal load failure: ${(err && err.message) || err}\n`)
  process.exit(1)
})

const mgr = createManager({})
const s = await mgr.status()
console.log(`state=${s.state} provider=${s.provider} port=${s.port} envActive=${s.envActive}`)
console.log(`probe: ${(s.probe.results || []).map((r) => `${r.label}=${r.ok ? 'ok' : 'fail'}`).join(' ') || '(none)'}`)
if (!s.proxyActive) {
  console.log('no live proxy tunnel found — this check needs an active VPN (skipped)')
  mgr.dispose()
  process.exit(0)
}

const sp = await mgr.speedtest()
console.log(`speedtest through ${sp.provider} (port ${sp.port}): ${sp.ok ? `${sp.kbps} kbps` : `failed (${sp.error})`}`)

const nc = await mgr.netcheck('https://github.com')
console.log(`netcheck github: direct=${nc.direct} viaProxy=${nc.viaProxy}`)

mgr.dispose()
console.log('SURVIVED (no unhandled socket error against the real environment)')
process.exit(0)

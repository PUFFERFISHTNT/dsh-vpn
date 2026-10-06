// Regression tests for the provider-switch guard and the switch hysteresis.
//
// The crash they cover (real host log, 2026-10-06 16:47:53):
//   [dsh-vpn] speed race: veee=48813kbps vs clash=45876kbps -> veee
//   dsh: fatal uncaught exception: Error: Client network socket disconnected
//   before secure TLS connection was established     code: 'ECONNRESET'
//   -> the host process exits 1 and the desktop app disappears.
//
// Run:  npm test        (or: node test/switch-guard.mjs)
import { createSwitchGuard, isTransientNetworkError, pickProvider } from '../index.js'

let failures = 0
const ok = (cond, label) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`)
  if (!cond) failures++
}

// A stand-in for the host's installFailLoud handler: the real one writes to
// stderr and calls process.exit(1); here it only records the call.
const failLoudCalls = []
const failLoud = (err) => { failLoudCalls.push(err && err.message) }
process.on('uncaughtException', failLoud)
process.on('unhandledRejection', failLoud)

const logs = []
const guard = createSwitchGuard((line) => logs.push(line))

// ── classification ───────────────────────────────────────────────────────────
ok(isTransientNetworkError({ code: 'ECONNRESET' }), 'ECONNRESET is transient')
ok(isTransientNetworkError({ cause: { code: 'UND_ERR_SOCKET' } }), 'wrapped undici socket error is transient')
ok(isTransientNetworkError(new Error('Client network socket disconnected before secure TLS connection was established')),
  'the exact crash message is transient')
ok(!isTransientNetworkError(new TypeError('boom')), 'a real bug is NOT transient')
ok(!isTransientNetworkError(undefined), 'undefined is NOT transient')

// ── the crash case: absorbed, process survives ───────────────────────────────
guard.arm(60000)
ok(guard.isArmed(), 'guard armed for the switch window')
process.emit('uncaughtException', Object.assign(
  new Error('Client network socket disconnected before secure TLS connection was established'),
  { code: 'ECONNRESET' },
))
ok(failLoudCalls.length === 0, 'fail-loud handler NOT called for the transient switch error (app survives)')
ok(logs.some((l) => l.includes('absorbed a transient network error')), 'the absorbed error is logged, not hidden')

// ── real errors still fail loud ──────────────────────────────────────────────
process.emit('uncaughtException', new TypeError('real bug'))
ok(failLoudCalls.length === 1 && failLoudCalls[0] === 'real bug',
  'a non-network error is replayed into the original handler (fail-loud preserved)')
ok(guard.isArmed() === false, 'guard disarms itself once it has replayed a fatal error')

// ── after the window the original behaviour is back ──────────────────────────
process.emit('uncaughtException', Object.assign(new Error('late reset'), { code: 'ECONNRESET' }))
ok(failLoudCalls.length === 2 && failLoudCalls[1] === 'late reset',
  'outside the switch window a reset behaves exactly as before')

// ── handler save/restore fidelity ────────────────────────────────────────────
const before = process.listeners('uncaughtException').length
guard.arm(60000)
const during = process.listeners('uncaughtException').length
guard.disarm()
const after = process.listeners('uncaughtException').length
ok(during === 1 && after === before, `listener set restored exactly (${before} -> ${during} -> ${after})`)
ok(process.listeners('uncaughtException')[0] === failLoud, 'the original handler is first in line again')

// ── repeated arm/disarm must not leak listeners ──────────────────────────────
for (let i = 0; i < 5; i++) { guard.arm(1000); guard.disarm() }
ok(process.listeners('uncaughtException').length === before, 'no listener leak after repeated switches')

// ── a handler registered WHILE the guard held the slot must survive ──────────
const late = () => {}
guard.arm(60000)
process.on('uncaughtException', late)
guard.disarm()
ok(process.listeners('uncaughtException').includes(late),
  'a handler registered during the switch window survives the handover')
process.removeListener('uncaughtException', late)
ok(process.listeners('uncaughtException').length === before, 'listener set back to baseline afterwards')

// ── unhandled rejections get the same treatment ──────────────────────────────
guard.arm(60000)
process.emit('unhandledRejection', { code: 'ECONNRESET' })
ok(failLoudCalls.length === 2, 'transient rejection absorbed during the window')
process.emit('unhandledRejection', new Error('real rejection'))
ok(failLoudCalls.length === 3 && failLoudCalls[2] === 'real rejection', 'real rejection replayed')
guard.disarm()

// ── switch hysteresis: the incident numbers as a regression case ─────────────
// Real log: `speed race: veee=48813kbps vs clash=45876kbps -> veee` (6.4% apart).
// That switch re-pointed the proxy env and killed the app; at the 10% default it
// must not happen at all.
const raced = [
  { provider: 'veee', port: 1, kbps: 48813 },
  { provider: 'clash', port: 2, kbps: 45876 },
]
const incident = pickProvider(raced, 'clash', 10)
ok(incident.picked.provider === 'clash' && incident.kept === true,
  `incident numbers: 6.4% faster veee does NOT take the slot from clash at 10% (kept, gap ${incident.gapPct.toFixed(1)}%)`)
ok(pickProvider(raced, 'clash', 5).picked.provider === 'veee',
  'a 5% hysteresis WOULD have switched on those numbers')
ok(pickProvider(raced, 'clash', 0).picked.provider === 'veee',
  'hysteresis 0 = always switch to the winner (opt-out still available)')
ok(pickProvider(raced, 'veee', 10).picked.provider === 'veee',
  'the tunnel already carrying traffic keeps the slot')
ok(pickProvider(raced, null, 10).picked.provider === 'veee',
  'with no active provider the fastest simply wins')
const clearWin = pickProvider([
  { provider: 'veee', port: 1, kbps: 48813 },
  { provider: 'clash', port: 2, kbps: 5000 },
], 'clash', 10)
ok(clearWin.picked.provider === 'veee' && clearWin.kept === false,
  'a clearly faster tunnel still takes over from the incumbent')

console.log(failures ? `\n${failures} CHECK(S) FAILED` : '\nALL CHECKS PASSED')
process.exit(failures ? 1 : 0)

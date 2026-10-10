// Regression suite: a provider switch must never kill the host process.
//
// Covered crashes (real host logs):
//   2026-10-04 18:01  ECONNRESET on TLSSocket.onConnectEnd during a probe
//   2026-10-06 16:47  same, right after `speed race: veee=48813 vs clash=45876`
//   2026-10-10 19:45  same, right after `speed race: veee=30152 vs clash=5481`
// Every one of them ends with `dsh: fatal uncaught exception: Error: Client
// network socket disconnected before secure TLS connection was established`
// and the desktop app disappearing.
//
// Each scenario runs in its own process with the host's fail-loud contract
// installed (one diagnostic, exit 1), because that is the only way to observe
// whether an unhandled socket error escapes. Survival scenarios are paired with
// negative controls that MUST die, so a green run cannot be a vacuous one.
//
// Run:  npm run test:crash      (or: node test/no-crash.mjs)
import { spawn } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const CHILD = path.join(HERE, 'no-crash.child.mjs')
const TIMEOUT_MS = 45000

function runChild(mode) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CHILD, mode], { stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    let err = ''
    child.stdout.on('data', (c) => { out += String(c) })
    child.stderr.on('data', (c) => { err += String(c) })
    const timer = setTimeout(() => { try { child.kill() } catch { /* noop */ } }, TIMEOUT_MS)
    child.on('close', (code) => {
      clearTimeout(timer)
      resolve({ code, out, err, combined: `${out}${err}` })
    })
    child.on('error', (e) => {
      clearTimeout(timer)
      resolve({ code: -1, out, err: `${err}${e.message}`, combined: `${out}${err}${e.message}` })
    })
  })
}

let failures = 0
const ok = (cond, label) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`)
  if (!cond) failures++
}

const SURVIVES = [
  ['speedtest', 'the dual-channel race worker (speedTest) survives a tunnel broken mid-handshake'],
  ['race', 'the whole two-channel speed race survives both channels being reset (guard armed)'],
  ['probes', 'every probe helper survives a broken CONNECT tunnel / TLS endpoint'],
  ['foreignSocket', 'a reset landing on a socket the plugin does NOT own is absorbed by the switch guard'],
  ['lateHandler', 'a fail-loud handler installed AFTER the guard took the slot cannot kill the host'],
]
const DIES = [
  ['unguarded', 'CONTROL: the same foreign reset without the guard kills the process (ECONNRESET)'],
  ['realBug', 'CONTROL: a real TypeError still fails loud (guard absorbs only transient network errors)'],
]

for (const [mode, label] of SURVIVES) {
  const r = await runChild(mode)
  const survived = r.code === 0 && r.out.includes('SURVIVED')
  ok(survived, `${label}${survived ? '' : `  [exit ${r.code}] ${r.combined.trim().split('\n').slice(-3).join(' | ')}`}`)
  if (mode === 'race') {
    ok(/race 1: \d+kbps/.test(r.out) && /race 2: \d+kbps/.test(r.out),
      'the race still reports both rounds (the fix does not skip the measurement)')
  }
  if (mode === 'foreignSocket') {
    ok(r.out.includes('absorbed a transient network error'),
      'the absorbed reset is logged by the guard (nothing hidden)')
    ok(r.out.includes('guard capture owned: true'),
      'the guard owns the uncaught-exception capture slot while it is armed')
  }
}

for (const [mode, label] of DIES) {
  const r = await runChild(mode)
  if (mode === 'unguarded') {
    ok(r.code === 1 && /Client network socket disconnected before secure TLS connection was established/.test(r.combined),
      `${label}${r.code === 1 ? '' : `  [exit ${r.code}]`}`)
  } else {
    ok(r.code === 1 && /real bug/.test(r.combined), `${label}${r.code === 1 ? '' : ` [exit ${r.code}]`}`)
  }
}

console.log(failures ? `\n${failures} CHECK(S) FAILED` : '\nALL CHECKS PASSED')
process.exit(failures ? 1 : 0)

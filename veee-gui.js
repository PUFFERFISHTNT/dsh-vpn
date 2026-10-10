// dsh-vpn · veee-gui — CDP driver for the Veee Electron GUI.
// Used by veee.js to (re)start the GUI with --remote-debugging-port, log in
// with the configured account, click the connect button, and read the live
// session (localStorage token) that the app keeps in memory. Zero third-party
// deps: node builtins + the global WebSocket (Node >= 22).
//
// Mac notes:
// - Veee.app on macOS is `/Applications/Veee.app/Contents/MacOS/Veee` (an
//   Electron app; the Squirrel-launcher argv-mangling only matters when
//   double-clicking the .app bundle, NOT when spawning the inner binary
//   directly with explicit --remote-debugging-port).
// - Killing the GUI: use `pkill -f Veee.app` (matches the bundle); `pkill -x
//   Veee` is unreliable because the helper processes also share the name.

import { spawn, execFileSync } from 'node:child_process'
import net from 'node:net'

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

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
    // Permanent, not `once`: destroy() on a half-open socket can emit one more
    // error, and an unhandled 'error' event kills the DSH host process.
    sock.on('error', () => finish(false))
  })
}

async function httpGet(url, timeoutMs = 2000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, { signal: controller.signal })
    return res.ok ? await res.text() : null
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

function killVeee() {
  // Mac: send TERM to the whole bundle (Veee + Renderer + GPU + Helper + ios/Veee),
  // then wait briefly. SIGKILL fallback if anything survives.
  // (Windows path kept for parity, but this module is Mac-tuned.)
  if (process.platform === 'win32') {
    try {
      execFileSync('taskkill', ['/IM', 'Veee.exe', '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 10000 })
    } catch { /* not running */ }
    return sleep(1200)
  }
  try {
    execFileSync('pkill', ['-TERM', '-f', '/Applications/Veee.app'], { stdio: 'ignore', timeout: 8000 })
  } catch { /* nothing matched — already gone */ }
  return sleep(1200).then(() => {
    try {
      execFileSync('pkill', ['-KILL', '-f', '/Applications/Veee.app'], { stdio: 'ignore', timeout: 4000 })
    } catch { /* already gone */ }
    return sleep(400)
  })
}

function startVeeeWithCdp(guiPath, guiDir, port) {
  return new Promise((resolve) => {
    let child
    try {
      const env = { ...process.env }
      // CRITICAL (macOS): the DSH host injects ELECTRON_RUN_AS_NODE=1 into
      // every shell child. That env var makes the Veee Electron binary run as
      // a plain Node interpreter and the GUI silently exits — Veee must be
      // spawned WITHOUT it.
      delete env.ELECTRON_RUN_AS_NODE
      child = spawn(guiPath, [`--remote-debugging-port=${port}`], {
        cwd: guiDir,
        detached: true,
        stdio: 'ignore',
        env,
        ...(process.platform === 'win32' ? { windowsHide: false } : {}),
      })
      child.unref()
    } catch {
      resolve(false)
      return
    }
    const deadline = Date.now() + 30000
    const poll = async () => {
      if (Date.now() > deadline) {
        resolve(false)
        return
      }
      if (await httpGet(`http://127.0.0.1:${port}/json/version`)) {
        resolve(true)
        return
      }
      setTimeout(poll, 500)
    }
    poll()
  })
}

async function getPageTarget(port) {
  const deadline = Date.now() + 30000
  while (Date.now() < deadline) {
    const raw = await httpGet(`http://127.0.0.1:${port}/json`)
    if (raw) {
      try {
        const list = JSON.parse(raw)
        const page = list.find((t) => t.type === 'page' && /index\.html/.test(t.url || ''))
        if (page && page.webSocketDebuggerUrl) return page
      } catch { /* retry */ }
    }
    await sleep(500)
  }
  return null
}

function cdpEvaluate(ws, expression, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const id = Math.floor(Math.random() * 1e9)
    const timer = setTimeout(() => reject(new Error('cdp evaluate timeout')), timeoutMs)
    const onMessage = (ev) => {
      let msg
      try { msg = JSON.parse(typeof ev.data === 'string' ? ev.data : ev.data.toString()) } catch { return }
      if (msg.id !== id) return
      clearTimeout(timer)
      ws.removeEventListener('message', onMessage)
      if (msg.error) reject(new Error(msg.error.message))
      else resolve(msg.result)
    }
    ws.addEventListener('message', onMessage)
    ws.send(JSON.stringify({
      id,
      method: 'Runtime.evaluate',
      params: { expression, returnByValue: true, awaitPromise: true },
    }))
  })
}

async function connectWs(target) {
  const ws = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve)
    ws.addEventListener('error', () => reject(new Error('cdp websocket error')))
  })
  return ws
}

// read the app's live session (localStorage) + page info
async function readGuiSession(ws) {
  const r = await cdpEvaluate(ws, `JSON.stringify({
    href: location.href,
    vToken: localStorage.getItem('vToken') || '',
    type: localStorage.getItem('type') || '',
    vStatus: localStorage.getItem('vStatus') || '',
    vProxy: localStorage.getItem('vProxy') || '{}',
    macId: localStorage.getItem('macId') || '',
    hasLogo: !!document.querySelector('.logo'),
    bodyText: (document.body.innerText || '').slice(0, 80),
  })`)
  try {
    return JSON.parse(r.result.value)
  } catch {
    return null
  }
}

// fill the Vuetify login form and submit via Enter on the password field
async function guiLogin(ws, email, password) {
  const expr = `(function(){
    const inputs = document.querySelectorAll('.form input, input');
    if (!inputs.length) return JSON.stringify({ ok: false, err: 'no inputs' });
    const setVal = (el, v) => {
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
      setter.call(el, v);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    };
    let user = null, pass = null;
    for (const el of inputs) {
      if (!user && (el.type === 'text' || el.type === 'email')) user = el;
      else if (el.type === 'password') pass = el;
    }
    if (!user || !pass) return JSON.stringify({ ok: false, err: 'inputs not found' });
    setVal(user, ${JSON.stringify(email)});
    setVal(pass, ${JSON.stringify(password)});
    pass.dispatchEvent(new KeyboardEvent('keyup', { key: 'Enter', keyCode: 13, which: 13, bubbles: true }));
    return JSON.stringify({ ok: true });
  })()`
  const r = await cdpEvaluate(ws, expr)
  try { return JSON.parse(r.result.value) } catch { return { ok: false, err: 'login eval failed' } }
}

// Drive the connect toggle. On macOS the reliable path is calling the Vue
// component method changeStatus() directly (found by walking the Vue tree for
// a component that owns both changeStatus and setLinkStatus). The .logo click
// is kept as a fallback for Windows.
async function guiClickConnect(ws) {
  const expr = `(function(){
    const seen = new Set();
    let target = null;
    const walk = (vm) => {
      if (!vm || target || seen.has(vm._uid)) return;
      seen.add(vm._uid);
      const methods = vm.$options && vm.$options.methods ? Object.keys(vm.$options.methods) : [];
      if (methods.includes('changeStatus') && methods.includes('setLinkStatus')) target = vm;
      for (const c of (vm.$children || [])) walk(c);
    };
    const appEl = document.querySelector('#app') || document.body.firstElementChild;
    let root = appEl && appEl.__vue__;
    while (root && root.$parent) root = root.$parent;
    walk(root);
    if (target && typeof target.changeStatus === 'function') {
      try {
        const p = target.changeStatus();
        return JSON.stringify({ ok: true, via: 'vue-changeStatus', status: target.status });
      } catch (e) {
        return JSON.stringify({ ok: false, err: e.message });
      }
    }
    const logo = document.querySelector('.logo');
    if (logo) {
      logo.click();
      return JSON.stringify({ ok: true, via: 'logo-click' });
    }
    return JSON.stringify({ ok: false, err: 'no vue component nor .logo element' });
  })()`
  const r = await cdpEvaluate(ws, expr, 20000)
  try { return JSON.parse(r.result.value) } catch { return { ok: false, err: 'connect eval failed' } }
}

// wait until localStorage.vToken appears (after login)
async function waitForToken(ws, ms = 20000) {
  const deadline = Date.now() + ms
  while (Date.now() < deadline) {
    const s = await readGuiSession(ws).catch(() => null)
    if (s && s.vToken) return s
    await sleep(1000)
  }
  return null
}

// Full flow: make the GUI logged-in and connected.
// verifyTunnel(port) is an optional callback that must return true only when
// the proxy port carries a WORKING tunnel (TCP listen alone is not enough —
// Veee keeps the ports listening even when disconnected).
// Returns { ok, tunnel, session: {token, macId, type} , error }
async function ensureGuiConnected({ guiPath, guiDir, cdpPort, email, password, httpPort, waitMs = 30000, verifyTunnel } = {}) {
  const tunnelOk = verifyTunnel || (async (port) => tcpAlive(port, '127.0.0.1', 600))
  let target = null
  const cdpUp = await httpGet(`http://127.0.0.1:${cdpPort}/json/version`)
  if (!cdpUp) {
    // GUI not running with CDP: restart it (single-instance app → kill first)
    await killVeee()
    const started = await startVeeeWithCdp(guiPath, guiDir, cdpPort)
    if (!started) return { ok: false, error: 'Veee CDP endpoint did not come up' }
  }
  target = await getPageTarget(cdpPort)
  if (!target) return { ok: false, error: 'no Veee page target' }
  let ws
  try {
    ws = await connectWs(target)
  } catch (err) {
    return { ok: false, error: err.message }
  }
  try {
    await sleep(2500) // let the app boot & route
    let session = await readGuiSession(ws)
    if (!session) return { ok: false, error: 'cannot read Veee GUI state' }
    if (!session.vToken) {
      if (!email || !password) return { ok: false, error: 'Veee 未登录且未配置账号密码', session }
      const lr = await guiLogin(ws, email, password)
      if (!lr.ok) return { ok: false, error: `Veee 登录表单填写失败: ${lr.err}`, session }
      session = await waitForToken(ws)
      if (!session) return { ok: false, error: 'Veee 登录失败（账号或密码错误？）' }
    }
    // already working tunnel? done.
    if (await tunnelOk(httpPort)) {
      const final = await readGuiSession(ws).catch(() => null)
      return { ok: true, tunnel: true, session: pickSession(final, session) }
    }
    // drive connect: if the UI thinks it is connected but the tunnel is dead,
    // click once to disconnect, wait, then click again to reconnect.
    for (let attempt = 0; attempt < 3; attempt++) {
      let st = await readGuiSession(ws).catch(() => null)
      if (st && !st.hasLogo) {
        await cdpEvaluate(ws, `location.hash = '#/'; true`).catch(() => null)
        await sleep(2500)
        st = await readGuiSession(ws).catch(() => null)
      }
      if (!st || !st.hasLogo) return { ok: false, error: 'Veee 主页面未加载（.logo 不存在）', session }
      if (st.vStatus === '1') {
        // UI claims connected but the tunnel is dead → disconnect first
        const cr = await guiClickConnect(ws)
        if (!cr.ok) return { ok: false, error: cr.err, session }
        const dcDeadline = Date.now() + 15000
        while (Date.now() < dcDeadline) {
          const s2 = await readGuiSession(ws).catch(() => null)
          if (s2 && s2.vStatus !== '1') break
          await sleep(800)
        }
        await sleep(1200)
      }
      const cr = await guiClickConnect(ws)
      if (!cr.ok) return { ok: false, error: cr.err, session }
      const deadline = Date.now() + waitMs
      let tunnel = false
      while (Date.now() < deadline) {
        tunnel = await tunnelOk(httpPort)
        if (tunnel) break
        await sleep(1000)
      }
      if (tunnel) {
        const final = await readGuiSession(ws).catch(() => null)
        return { ok: true, tunnel: true, session: pickSession(final, session) }
      }
    }
    const final = await readGuiSession(ws).catch(() => null)
    return { ok: false, error: 'Veee 连接按钮已点击但隧道未建立', session: pickSession(final, session) }
  } catch (err) {
    return { ok: false, error: err.message }
  } finally {
    try { ws.close() } catch { /* noop */ }
  }
}

function pickSession(final, fallback) {
  return {
    token: (final && final.vToken) || (fallback && fallback.vToken) || '',
    macId: (final && final.macId) || (fallback && fallback.macId) || '',
    type: (final && final.type) || (fallback && fallback.type) || '',
  }
}

export { ensureGuiConnected, readGuiSession, killVeee, startVeeeWithCdp, getPageTarget, cdpEvaluate, tcpAlive }

# dsh-vpn — 全局 VPN/代理管理插件（所有 agent 模式通用）

宿主平面插件：给 DSH 的**每一种 agent 模式/预设**提供统一的 VPN 能力，
遇到访问外网（github / google / huggingface / npm / pip …）失败时自动走代理，而不是卡住。

**代理优先级：Veee VPN 优先 → xray/v2rayN 兜底。**

## 它做什么

1. **全局 `vpn` 工具**（注册在宿主 global 层，所有预设/会话可见）
   - `action: status` — 当前代理状态、**正在使用的 provider**（Veee / xray）、
     google/github 经代理的可达性、两个 provider 的各自状态
   - `action: ensure` — 代理没在正常工作就启动它（**推荐**：网络失败后的标准动作；
     Veee 最佳线路优先，速度达标才用，否则 xray 兜底）
   - `action: start` — 强制（重）启动，同样的优先级
   - `action: stop` — 立即停止当前 provider 并清除注入的代理环境变量
     （外部 GUI 进程——v2rayN / Veee——不会被杀，只停止注入/停止自启的引擎）
   - `action: netcheck` — 诊断某个 URL（`url` 参数，默认 google）直连 vs 走代理，
     分别报告 veee / xray 两条通道
   - `action: speedtest` — 实测当前代理的下行吞吐（kbps），并对比速度门槛
2. **自动代理环境变量**：代理处于活动状态时，宿主进程设置
   `HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / NO_PROXY`（含小写形式），
   之后所有 shell 子进程（git / curl / pip / npm / wget / gradle / go …）自动继承，
   无需任何额外参数。停止后恢复原值。
3. **shell 事实变量**：每次 shell 执行注入
   - `$env:DSH_PROXY_URL` — `http://127.0.0.1:<port>`（活动时）
   - `$env:DSH_PROXY_SOCKS` — `socks5h://127.0.0.1:<port>`
   - `$env:DSH_PROXY_ACTIVE` — `1` / `0`
   - `$env:DSH_PROXY_PROVIDER` — `veee` / `xray`（活动时）
4. **全局提示段**：所有模式的 system prompt 会包含一条指引——
   外网操作失败/超时不要盲目重试，先调 `vpn ensure`；国内站点不要调用。

## Provider 一：Veee VPN（优先）

Veee 是本机安装的 Electron VPN 客户端（默认 `D:\Veee\Veee.exe`）。插件有两种工作模式：

### auto 模式（完整控制，优先）
- 会话令牌来源（按优先级）：**CDP 实时读取 GUI 内存 localStorage**（最实时）→
  会话缓存文件 `$DSH_HOME\vpn\veee-session.json`（CDP 读到后落盘）→
  LevelDB（`%APPDATA%\Veee\Local Storage\leveldb`，磁盘记录可能滞后于内存）。
  只要用户在 Veee 里登录过一次（或配置了账号密码自动登录），插件就能拿到有效令牌。
- 调用 Veee 官方 API（`cdn.kisslucky.com:9527`）拉取线路列表，优先向服务器请求
  **「最佳线路」**（与 App 内点「最佳线路」等价），失败再依次尝试服务器排序靠前的线路
  （`veeeMaxLines` 条）。
- 用拿到的节点参数驱动 Veee 自带的代理核心
  （`resources\libs\win\Veee.exe`，走其 AES-256-CFB 加密的 JSON-lines stdin 协议），
  在插件自选端口拉起独立隧道，**完全不依赖/不打扰 GUI**。
- 每条线路连上后先做隧道探测（google/github），再实测下载速度；
  只有 ≥ `veeeMinSpeedKbps`（默认 2048 kbps）才采用，否则换下一条。
- **实测**：最佳线路约 19~30 Mbps，远超门槛。
- **注意**：同账号不建议同时开 GUI 连接与独立 helper 连接（Veee 服务端可能互踢），
  因此 ensure 优先用独立 helper；GUI 隧道只在 helper 不可用时收养。

### gui 模式（收养，降级）
- 直接收养 Veee GUI 正在运行的隧道（127.0.0.1:15236，HTTP / 15235 SOCKS5），
  同样做网速测试、过门槛才用；不控制线路（用 GUI 当前线路）。
- **GUI 自动登录 + 连接**（`veee-gui.js`，CDP 驱动）：Veee 未运行或未连接时，
  插件会重启 GUI（带 `--remote-debugging-port`）、用配置的账号密码自动登录、
  点击连接按钮，并做「隧道真实可用」校验（端口监听≠隧道通，会断开重连）。
  这解决了「只打开应用不启用 VPN」的问题。

> 注：协议密钥/加密派生取自 Veee 3.0.2 桌面包（dist/electron/main.js）。
> 若 Veee 升级改了协议，auto 模式自动降级为 gui 收养模式，不会崩溃。

## Provider 二：xray / v2rayN（兜底，原行为）

- **external（收养）**：本地端口（默认 10808）已有健康代理（比如 v2rayN GUI 正在运行），
  直接收养使用，**绝不**杀死外部进程。
- **managed（托管）**：端口空闲时，用解析到的配置启动 `xray.exe run -c <config>`，
  等待端口就绪并做 TLS 隧道探测；异常退出时按 `autoRestart` 决定是否自动重启
  （60 秒退避），插件卸载/停止时杀掉托管的 xray。

## 智能启停（按需启用，用完复原）

- **默认不启用**——平时所有流量直连，国内网站完全不受影响。
- **按需启用**——agent 遇到外网失败时调 `vpn ensure`（prompt 已全局指引）。
- **有流量就保持**——插件每 15s 用 `netstat` 统计本地代理端口的活跃连接；
  只要有客户端在走代理，就一直维持。
- **用完自动复原**——连续 `idleTimeoutMs`（默认 10 分钟）没有任何代理流量时，
  自动停用：停止托管引擎、清除注入的代理环境变量、恢复直连。之后外网操作再失败，
  agent 再 `ensure` 即可。

## 配置（cordis.patch.yml 中 `config:` 全部可选）

```yaml
- insert:
    - id: vpn
      name: './plugins/dsh-vpn/index.js'
      config:
        proxyPort: 0            # xray 端口：0 = 从配置文件 inbounds 读取，默认 10808
        xrayPath: ''            # 留空自动探测：D:\v2rayN-windows-64、%LOCALAPPDATA%\v2rayN、
                                # Program Files、PATH
        configFile: ''          # 留空优先用 v2rayN binConfigs\config.json，否则插件自带
        autoStart: false        # 插件激活时自动 ensure（默认关闭）
        autoRestart: true       # 托管 xray 端口掉线时自动重启（60s 退避）
        monitorIntervalMs: 15000
        idleTimeoutMs: 600000   # 无代理流量 N 毫秒后自动停用并复原（0 = 禁用）
        noProxy: '…'            # 默认包含国内常见域名/IP 直连列表
        veeeEnabled: true       # false 可完全禁用 Veee 通道（只用 xray）
        veeePath: ''            # Veee 代理核心 exe（默认自动探测 D:\Veee\resources\libs\win）
        veeeGuiPath: ''         # Veee GUI exe（默认 D:\Veee\Veee.exe）
        veeeUserDataDir: ''     # Veee Electron 数据目录（默认 %APPDATA%\Veee）
        veeeApiBase: 'https://cdn.kisslucky.com:9527'
        veeeGuiPort: 15236      # GUI 隧道 HTTP 端口（默认 15236，SOCKS 为 -1）
        veeeSocksPort: 0        # 插件自启核心的 SOCKS 端口（0 = 自动挑空闲）
        veeeHttpPort: 0         # 插件自启核心的 HTTP 端口（0 = 自动挑空闲）
        veeeMinSpeedKbps: 2048  # 网速门槛：达标才用 Veee（0 = 不测速直接采用）
        veeeMaxLines: 3         # 最多尝试几条 Veee 线路（含“最佳线路”）
        veeeSpeedTestUrl: 'https://speed.cloudflare.com/__down?bytes=2000000'
        veeeSpeedTestBytes: 2000000
        veeeSpeedTestTimeoutMs: 12000
        veeeStartGui: true      # Veee 未运行时自动拉起 GUI
```

## 启动安全（关键设计）

dsh 采用 fail-loud 启动策略：插件树中任何一行加载/应用失败都会阻止整个 harness
启动。本插件为此做了三层防护：

1. **apply() 永不抛异常**：manager 初始化、服务注册、工具注册、提示段注册各自独立
   try/catch，任何一步失败只输出 `[dsh-vpn]` 前缀的错误日志，插件空载，harness 照常启动。
2. **零第三方依赖**：只使用 Node 内置模块（`node:path/fs/net/http/https/tls/crypto/
   child_process` 等），`veee.js` 同样零依赖；工具定义是手写 JSON Schema
   （`required` 只在对象顶层），并已通过注册表自身校验器的单元测试。
3. **模块顶层零副作用**：文件顶层只有常量与函数定义，import 即安全。

**应急恢复**：万一 vpn 行仍导致启动问题，删除 `cordis.patch.yml` 中 `vpn` 行
（或整个 `plugins\dsh-vpn\` 目录）即可恢复，不影响 harness 任何功能。

## 升级 / 更新说明（重要）

- **插件文件位置**：`%APPDATA%\dsh-desktop\harness\profiles\web\plugins\dsh-vpn\`，
  属于用户数据目录。DSH Desktop 升级只替换安装目录（`D:\DSH Desktop\resources`），
  **不会覆盖这个目录**，`cordis.patch.yml`（用户 patch 层）也一样保留。
- **Veee 升级**：若 Veee 更新后「最佳线路」自动选线失效，插件会自动退到 gui 收养模式
  （仍能直接用 GUI 隧道）；协议恢复后自动回到 auto 模式。
- **万一失效的恢复**：升级后若 `vpn` 工具消失，检查
  `profiles\web\cordis.patch.yml` 是否还包含 `vpn` 行、`plugins\dsh-vpn\`
  目录是否存在；缺失时从备份恢复（见下）并重启应用。

## 运行时文件

- `$DSH_HOME\vpn\xray.log` / `xray.pid` — 托管 xray 的日志 / PID
- 二进制/geodata 复用 v2rayN 安装目录（`bin\xray\xray.exe` 等）
- Veee 代理核心：`D:\Veee\resources\libs\win\Veee.exe`（插件直接驱动，不依赖 GUI）
- Veee 会话读取：`%APPDATA%\Veee\Local Storage\leveldb`（只读）

## 验证

- 注册表 schema 校验（复现启动失败路径）：`D:\AI\dsh-workspace\verify-tool-schema.mjs`（11/11 通过）
- xray 路径功能测试：`D:\AI\dsh-workspace\test-vpn.mjs`（21/21 通过，含闲置自动复原）
- Veee 路径功能测试：`D:\AI\dsh-workspace\test-veee.mjs`（17/17 通过，
  含加密协议回环、会话读取、GUI 隧道收养、网速门槛、xray 兜底）
- 真实启动验证：第二 harness 实例完整 boot 成功（`dsh web --port 53999`）
- 改动 `cordis.patch.yml` 后需**重启 DSH Desktop**（桌面版 profile boot 不热监听该文件）

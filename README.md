# dsh-vpn — 跨平台（macOS + Windows）全局 VPN/代理管理插件

DSH 宿主平面插件：为 DSH 的所有 agent 模式提供统一 VPN 能力。
遇到访问外网（github / google / huggingface / npm / pip…）失败时，agent 调用
`vpn ensure` 自动拉起代理，而不是卡住。

**Provider 优先级：Clash Verge（主通道，macOS + Windows）→ Veee VPN（次通道）**

**VPN 状态由 AI 全权决定**：默认没有闲置自动关闭；AI 按需 `ensure` /
`stop`，需要特定地区时用 `select` 切换节点（如 ChatGPT/Gemini 用美国节点）。

## 平台支持

| 能力 | macOS | Windows |
|---|---|---|
| Clash Verge 检测 | `/Applications/Clash Verge.app`（或 `Clash Verge Rev.app`） | `%LOCALAPPDATA%\Programs\clash-verge\Clash Verge.exe` 等自动探测 |
| 外部控制器 | UNIX socket（`/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`，本地免 secret） | TCP `127.0.0.1:9097` + secret（自动从 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\verge.yaml` 读取；也可配置） |
| 自动拉起 | `open -a` | `spawn` exe（detached） |
| 混合端口 | 核心 `GET /configs` 动态读取（默认 7897） | 同左 |
| 节点切换/测延迟 | mihomo controller API（`/proxies`、`/delay`、`PUT`） | 同左 |
| Veee 通道 | GUI/CDP 模式（mac 版无独立核心） | ✅ auto 模式（`libs\win\Veee.exe` 独立核心）+ GUI 模式 |

## 工作原理

1. **全局 `vpn` 工具**：
   `status / ensure / start / stop / netcheck / speedtest / select / nodes`
2. **Clash Verge 通道（主通道，收养式）**：
   - 自动探测 App 与外部控制器（macOS socket / Windows TCP+secret）
   - `GET /configs` 读 mixed-port，`GET /proxies` 读分组与当前节点
   - 隧道验证：TCP 探测 + TLS CONNECT 探测 google/github（**端口监听≠隧道通**）
   - 节点自愈（`clashAutoSelectNode` 默认开）：隧道探测失败时对候选节点测
     延迟（`GET /proxies/<name>/delay`），挑延迟最低的健康节点并
     `PUT /proxies/<group>` 选中；**只选 vless、绝不选 ss**（协议过滤）
   - 核心未运行（`clashStartApp` 默认开）→ 自动拉起 App 并等待控制器就绪
   - **绝不杀掉 Clash Verge**：`stop` 只清除收养状态与注入的 env
3. **智能节点切换（AI 驱动）**：
   - `vpn select country=US` — 按**文字**识别国家（中文"美国" / 英文
     "United States" / 简称 "US" 均可），在该池子中延迟测最优 vless 节点
   - `vpn select node="..."` — 精确/模糊指定节点名
   - `vpn nodes` — 列出所有池子及节点（名称/协议/识别出的国家）
   - 典型场景：ChatGPT/Gemini/Claude → 美国节点；GitHub/Google → 任意；
     国内网站 → 不启用 VPN
4. **Veee 通道（跨平台次通道）**：
   - **Windows**：优先 auto 模式——Veee 带独立代理核心
     （`resources\libs\win\Veee.exe`），插件直接驱动核心走加密协议，
     选最佳线路 + 网速门槛；GUI 未运行也能独立工作
   - **macOS**：Veee 包内无 Windows 式独立核心（只有 `libs/ios/Veee`），
     自动退化为 GUI/CDP 模式——CDP 拉起 GUI、调用 Vue 组件
     `changeStatus()` 连接后收养隧道
   - 仅当 Clash Verge 不可用时启用
5. **代理环境变量注入**：代理活动时给宿主进程设
   `HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY`（含小写），所有 shell 子进程
   （git/curl/pip/npm…）自动继承。停止后恢复原值。
6. **AI 控制启停**：默认不启用；`ensure` 按需拉起；**无闲置自动关闭**
   （`idleTimeoutMs` 默认 0）——VPN 状态由 AI 决策，用完显式 `vpn stop`。

## AI 使用纪律（agent 调用 vpn 工具必读）

1. **用完即停**：外网访问完成后，主动 `vpn stop` 清除代理注入与占用；
   不要让 VPN 在不需要时保持激活。
2. **坏节点不留占用**：`vpn status` / `vpn netcheck` 显示
   `reachability ... fail`、或访问/下载持续超时 = 当前节点已坏 →
   立即 `vpn select`（按国家/节点名）换健康节点；选不到健康节点就
   `vpn stop`。**绝不允许坏节点一直占用注入环境**。
3. **国内直连任务不动 VPN**：访问国内资源（hf-mirror、清华 pip 镜像等）
   不需要代理。大文件下载（如 aria2 直连 hf-mirror）是独立进程、不受
   VPN 启停影响——但 Clash 核心重启可能短暂干扰本机系统代理设置，
   下载期间尽量避免 `ensure`/`select` 触发核心重启。
4. **双通道测速选优**：`ensure` 并行拉起 Clash 与 Veee，对两个隧道用
   同一 URL 实测吞吐，选快的注入（Veee 未过 2048kbps 门槛但隧道活着
   也参与对比）。provider 在 clash / veee 之间切换是正常的择优结果。
5. **select 只选健康 vless**：自动选节点只测延迟挑健康 vless 节点，
   绝不选 Shadowsocks；`select` 无健康节点可选时报错，换国家再试或
   直接 `stop`。
6. **绝不修改 Windows 系统代理**：本插件只注入进程环境变量
   （HTTPS_PROXY 等），不写注册表 `Internet Settings`（ProxyEnable /
   ProxyServer）。Clash Verge 保持 `enable_system_proxy: false`。
   若用户浏览器报 `ERR_PROXY_CONNECTION_FAILED`，通常是**其他软件**
   把系统代理指向了死端口（如某个已停止的本地代理服务）——检查
   `HKCU\...\Internet Settings` 的 ProxyServer，把 ProxyEnable 设为 0
   即可恢复直连，与 dsh-vpn 无关。

## 安装到 DSH

把本插件放到 DSH 的 vendor 插件目录，例如：

```
~/.dsh/profiles/desktop/.vendor-plugins/dsh-vpn/
├── index.js
├── clash.js                  # Clash Verge 跨平台 provider（主通道）
├── veee.js
├── veee-gui.js
├── package.json
└── cordis.patch.yml
```

在 `profiles/desktop/package.json` 注册依赖：

```json
"dependencies": {
  "dsh-vpn": "file:.vendor-plugins/dsh-vpn"
}
```

（或按 DSH 官方插件装载约定在 `cordis.patch.yml` 注册。）

### 配置项（cordis.patch.yml config，全部可选）

```yaml
- insert:
    - id: vpn
      name: 'dsh-vpn'
      config:
        # —— Clash Verge (主通道，macOS + Windows) ——
        clashAppPath: ''           # 留空自动探测
        clashSocketPath: ''        # macOS 控制器 socket（留空自动探测）
        clashControllerHost: ''    # Windows 控制器地址（默认 127.0.0.1）
        clashControllerPort: 0     # Windows 控制器端口（默认 9097，留空自动读 verge.yaml）
        clashControllerSecret: ''  # Windows 控制器 secret（留空自动读 verge.yaml）
        clashPort: 0               # 0 = 从核心 /configs 读取 mixed-port
        clashStartApp: true        # 核心未运行时自动拉起 Clash Verge
        clashAutoSelectNode: true  # 隧道不通时自动切健康节点
        clashPreferTypes: ['Vless']    # 自动选择只考虑这些协议
        clashBanTypes: ['Shadowsocks'] # 绝不选择的协议
        clashDelayTestUrl: 'https://www.gstatic.com/generate_204'
        clashDelayTimeoutMs: 3000
        clashMaxNodeTries: 20
        clashStartTimeoutMs: 30000
        # —— Veee (跨平台次通道) ——
        veeeGuiPath: ''            # 留空自动探测 /Applications/Veee.app
        veeeCdpPort: 9222
        veeeGuiPort: 15236
        veeeMinSpeedKbps: 2048
        veeeStartGui: true
        # —— 全局 ——
        autoStart: false
        # idleTimeoutMs: 600000    # 可选：闲置自动停用（默认 0 = 关闭，AI 决定）
        switchGuardMs: 90000       # 切换线路后守护窗口时长（默认 90s）：窗口内
                                   # 因换线产生的瞬时网络错误（ECONNRESET / TLS
                                   # 断连等）只记警告，不再让宿主进程致命退出；
                                   # 非网络错误仍按原样 fail-loud
        switchGuardWhileActive: true # 只要本插件还注入着代理环境变量就一直守护
                                   # （默认 true）：换线之后旧隧道上的连接可能在
                                   # 几分钟后才被重置，固定窗口覆盖不到；
                                   # false = 只用上面的固定窗口（旧行为）
        switchHysteresisPct: 10    # 测速险胜阈值（默认 10%）：两条线路速度差在此
                                   # 之内就不切换，保留正在承载流量的那条
                                   # （0 = 关闭，永远切给更快的）
```

改动后重启 DSH Desktop。

## 已知边界

- **Clash Verge 需要以 service 模式运行**（Clash Verge Rev 默认即是）。
  macOS 走 UNIX socket；Windows 走 TCP 9097 + secret（verge.yaml 自动读取）。
  若自动探测失败，用 `clashSocketPath` / `clashControllerPort` /
  `clashControllerSecret` 显式配置。
- Veee 是跨平台应用：Windows 版带独立代理核心（auto 模式，插件直接驱动）；
  macOS 版无独立核心，插件自动使用 GUI/CDP 模式，**macOS 上 Veee GUI 需要
  已登录过一次**。
- 若 Veee 更新改变了 Vue 组件结构（`changeStatus` 找不到），插件会回退尝试
  `.logo` 点击；两者都失败时报错，不会崩溃。

## 为什么它不会再拖垮宿主进程（三次崩溃与修复）

同一个症状出现过三次，每次都是宿主进程退出码 1、整个桌面应用消失：

```text
[dsh-vpn] speed race: veee=30152kbps vs clash=5481kbps -> veee
dsh: fatal uncaught exception: Error: Client network socket disconnected
before secure TLS connection was established        code: 'ECONNRESET'
```

根因不是「换线」本身，而是**插件自己的 socket 没有挂 error 监听**：一条连接在
TLS 握手还没完成时被重置，`error` 事件无人接，Node 就把它升级成进程级未捕获异常；
DSH 宿主装的是 fail-loud 处理器（打一行诊断后 `exit(1)`），于是应用直接没了。
换线（核心重启、切节点、双通道测速竞争、env 重指）恰好是最容易重置在途连接的
时刻，所以三次都发生在 `vpn ensure` 之后。

修复分两层：

1. **socket 卫生（根因）**：插件创建的每一个 socket / stream 都在「产生的那一刻」
   挂上**永久** error 监听，且挂在任何可能失败或 `destroy()` 的动作之前——
   CONNECT 隧道 socket、TLS tunnel（握手期就要挂，`speedTest` 过去只在
   `secureConnect` 回调里挂，这正是 10-06 / 10-10 崩溃的落点）、`tlsProbeDirect`、
   `tcpAlive`、HTTPS 响应流、子进程 stdout/stderr/stdin 管道。一律不用
   `once('error')`：自己 `destroy()` 的 socket 可能在监听被消费后再报一次错。
2. **切换守卫（纵深防御）**：宿主环境里别的组件（宿主自己的 API 连接、其他插件）
   的 socket 也可能被换线重置。守卫在危险动作**开始前**就接管进程级处理：
   吸收瞬时网络错误（打日志，不隐瞒），非网络错误照原样交回宿主 fail-loud；
   并且在可用时占住 `setUncaughtExceptionCaptureCallback`——它会屏蔽所有
   `uncaughtException` 监听器，因此**在守卫之后**才注册的 fail-loud 处理器
   也无法抢先杀掉进程（旧的「抢监听槽位」做法做不到这一点，这正是 10-10 复发的
   原因）。只要插件还注入着代理环境变量，守卫就持续有效（`switchGuardWhileActive`）。

回归测试（`npm test`，全部在独立子进程里按宿主的 fail-loud 契约跑）：

- `test/switch-guard.mjs` — 守卫分类/交接/阈值（18 项）
- `test/no-crash.mjs` — 崩溃场景重放：双通道测速竞争、握手期断链/重置、
  全部探测助手、非本插件 socket 被重置、守卫之后再装 fail-loud 处理器；
  并带**反向对照**：同一场景在没有守卫时必须死（证明测试不是空转），
  真实 bug（TypeError）必须照旧 fail-loud（证明没把宿主变成静默黑洞）
- `test/real-env.check.mjs` — 手动，对**真实** Clash Verge / Veee 环境跑只读检查
  （status / probe / speedtest / netcheck，不停线路、不切节点、不重指 env），
  同样装在宿主的 fail-loud 契约下运行：真环境里若还有漏网的 socket 错误会当场暴露

## 验证

- `vpn status` — 查看 provider（clash/veee）、隧道、当前节点、端口
- `vpn ensure` — 按优先级自动拉起（Clash Verge → Veee）
- `vpn nodes` — 列出所有池子与节点
- `vpn select country=US` — 智能切换到美国节点（ChatGPT/Gemini 场景）
- `vpn netcheck url` — 直连 vs 代理对比
- `vpn speedtest` — 实测吞吐
- `vpn stop` — 停用并清除代理环境变量（外部 GUI 进程保留）

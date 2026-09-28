# dsh-vpn-mac — macOS 版全局 VPN/代理管理插件

DSH 宿主平面插件：为 DSH 的所有 agent 模式提供统一 VPN 能力。
遇到访问外网（github / google / huggingface / npm / pip…）失败时，agent 调用
`vpn ensure` 自动拉起代理，而不是卡住。

**Provider 优先级：Clash Verge（macOS 主通道）→ Veee VPN（次通道）→ xray（兜底）**

**本仓库是 [PUFFERFISHTNT/dsh-vpn](https://github.com/PUFFERFISHTNT/dsh-vpn) 的
macOS 特化版**。无任何本机路径硬编码，全部通过 `config:` 注入；默认路径仅作
探测候选。

## 与上游（Windows 版）的差异

| 项目 | Windows 版 (dsh-vpn) | 本版 (dsh-vpn-mac) |
|---|---|---|
| 主通道 | Veee（auto 模式） | **Clash Verge（收养式）**，Veee 次之 |
| Clash 控制 | — | verge-mihomo 核心的 external-controller UNIX socket（`/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`，本地 socket 免 secret） |
| Clash 端口 | — | 从核心 `GET /configs` 读 mixed-port（默认 7897），自动检测 |
| Clash 节点 | — | 隧道不通时自动测延迟（`GET /proxies/<name>/delay`）并 `PUT /proxies/<group>` 选择健康节点 |
| Veee GUI 路径 | `D:\Veee\Veee.exe` | `/Applications/Veee.app/Contents/MacOS/Veee`（探测） |
| Veee 用户数据 | `%APPDATA%\Veee` | `~/Library/Application Support/veee-desktop` |
| 代理核心驱动 (auto) | `libs\win\Veee.exe` 加密 stdin 协议 | **macOS 不可用**（`libs/ios/Veee` 协议不同）→ 自动走 GUI/CDP 模式 |
| GUI 控制 | 直接 CDP + `.logo` 点击 | CDP + **调用 Vue 组件 `changeStatus()`**（实测 `.logo` 点击无效） |
| 关键修复 | — | spawn Veee 前 **必须清除 `ELECTRON_RUN_AS_NODE`**（DSH 宿主会注入该变量，使 Electron 应用以 Node 模式运行并秒退） |
| 进程清理 | `taskkill /IM Veee.exe` | `pkill -f /Applications/Veee.app` |
| xray | v2rayN 安装目录探测 | brew (`/opt/homebrew/bin/xray`、`/usr/local/bin/xray`) + PATH |
| 连接计数 | `netstat -ano` | `lsof -nP -iTCP:<port> -sTCP:ESTABLISHED` |
| DSH_HOME | `%APPDATA%\dsh-desktop\harness` | `~/Library/Application Support/dsh-desktop/harness` |

## 工作原理

1. **全局 `vpn` 工具**：`status / ensure / start / stop / netcheck / speedtest`
2. **Clash Verge 通道（macOS 主通道，收养式）**：
   - 自动探测 `/Applications/Clash Verge.app` / `Clash Verge Rev.app`
   - 通过 verge-mihomo 的 external-controller **UNIX socket** 查询
     `GET /configs` 拿到 mixed-port（默认 7897），`GET /proxies` 读取分组与
     当前节点
   - 隧道验证：TCP 探测 + TLS CONNECT 探测 google/github，**端口监听≠隧道通**
   - 节点自愈（`clashAutoSelectNode`，默认开）：探测失败时对候选节点做延迟
     测试（`GET /proxies/<name>/delay`），挑第一个健康节点并
     `PUT /proxies/<group>` 选中（只动失效的组，不干扰用户手动选中的健康节点）
   - 核心未运行（`clashStartApp`，默认开）→ `open -a` 拉起 App 并等待 socket
     就绪（默认 30s）
   - **绝不杀掉 Clash Verge**：`stop` 只清除本插件的收养状态与注入的 env，
     App 与核心原样保留（同 v2rayN「external」契约）
3. **Veee 通道（macOS 次通道 = gui/CDP）**：
   - 自动探测 `/Applications/Veee.app`（或 `config.veeeGuiPath` 指定）
   - GUI 未运行 → 以 `--remote-debugging-port` 启动（清除 `ELECTRON_RUN_AS_NODE`）
   - 未登录 → 若配置了 `veeeAccount/veeePassword` 自动填表登录
   - 点连接 → CDP 找到 Vue 主组件调用 `changeStatus()`（`vStatus=0`→连接）
   - 隧道验证：TCP 探测 + TLS CONNECT 探测 google/github，**端口监听≠隧道通**
   - 网速门槛：实测吞吐 ≥ `veeeMinSpeedKbps`（默认 2048 kbps）才采用
4. **xray 兜底**（`config.xrayPath` 指定或自动探测 brew/PATH）：
   - external：端口已有健康代理 → 收养，绝不杀外部进程
   - managed：用 `config.configFile` 指定的 xray 配置托管启动
   - ⚠️ 仓库自带的 `xray-config.json` 是**占位模板**，需换成你自己的节点
5. **代理环境变量注入**：代理活动时给宿主进程设
   `HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY`（含小写），所有 shell 子进程
   （git/curl/pip/npm…）自动继承。停止后恢复原值。
6. **智能启停**：默认不启用；`ensure` 按需拉起；闲置 `idleTimeoutMs`
   （默认 10 分钟）自动停用并复原；国内网站不受影响。

## 安装到 DSH

把本插件放到 DSH 用户数据目录的插件目录，例如：

```
~/Library/Application Support/dsh-desktop/harness/profiles/web/plugins/dsh-vpn-mac/
├── index.js
├── clash.js                  # Clash Verge 收养式 provider（macOS 主通道）
├── veee.js
├── veee-gui.js
├── package.json
└── xray-config.json        # 换成你自己的 xray 节点（可选，仅 xray 兜底用）
```

然后在 `profiles/web/cordis.patch.yml` 注册：

```yaml
- insert:
    - id: vpn
      name: './plugins/dsh-vpn-mac/index.js'
      config:
        # —— Clash Verge (macOS 主通道) ——
        clashAppPath: ''           # 留空自动探测 /Applications/Clash Verge.app / Clash Verge Rev.app
        clashSocketPath: ''        # 留空自动探测 /var/run/clash-verge-service/users/<uid>/verge-mihomo.sock
        clashPort: 0               # 0 = 从核心 /configs 读取 mixed-port（默认 7897）
        clashStartApp: true        # 核心未运行时自动拉起 Clash Verge
        clashAutoSelectNode: true  # 隧道不通时自动测延迟并切换到健康节点
        clashDelayTestUrl: 'https://www.gstatic.com/generate_204'
        clashDelayTimeoutMs: 3000  # 节点测延迟超时（ms）
        clashMaxNodeTries: 6       # 最多测几个候选节点
        clashStartTimeoutMs: 30000 # 拉起 App 后等待核心就绪的最长时间
        # —— Veee (macOS 次通道) ——
        veeeGuiPath: ''            # 留空自动探测 /Applications/Veee.app
        veeeCdpPort: 9222          # GUI CDP 调试端口
        veeeGuiPort: 15236         # GUI 隧道 HTTP 端口
        veeeUserDataDir: ''        # 留空自动探测 ~/Library/Application Support/veee-desktop
        # veeeAccount: ''          # 可选：GUI 未登录时自动登录
        # veeePassword: ''         # 可选
        veeeMinSpeedKbps: 2048     # 网速门槛（0 = 关闭测速，直接采用）
        # —— xray (兜底) ——
        xrayPath: ''               # 留空自动探测 brew/PATH
        configFile: ''             # 留空用插件自带占位模板（需替换节点）
        # —— 全局 ——
        autoStart: false           # 插件激活时自动 ensure
        idleTimeoutMs: 600000      # 闲置自动复原（0 = 禁用）
```

改动后重启 DSH Desktop。

## 已知边界

- **Clash Verge 需要以 service 模式运行**（Clash Verge Rev 默认即是：核心
  `verge-mihomo` 由 `clash-verge-service` 以 root 启动，socket 归属当前用户，
  本地免 secret 访问）。若你的版本没有 `/var/run/clash-verge-service/` socket，
  插件会回退尝试 Veee；也可用 `clashSocketPath` 显式指定。
- macOS 上 Veee 的独立代理核心协议与 Windows 不同，auto（独立隧道）模式
  不可用；插件自动使用 GUI/CDP 模式（启动 GUI → 连接 → 收养隧道）。
  因此 **Veee GUI 需要已安装且用户已登录过一次**（localStorage 保存 token）。
- 同账号 GUI 与插件独立连接会互踢，因此本版刻意复用 GUI 隧道而非另起隧道。
- 若 Veee 更新改变了 Vue 组件结构（`changeStatus` 找不到），插件会回退尝试
  `.logo` 点击；两者都失败时报错，不会崩溃。

## 验证

- `vpn status` — 查看 provider（clash/veee/xray）、隧道、节点、端口
- `vpn ensure` — 按优先级自动拉起（Clash Verge → Veee → xray）
- `vpn netcheck url` — 直连 vs 代理对比（三个 provider 分别探测）
- `vpn speedtest` — 实测吞吐
- `vpn stop` — 停用并清除代理环境变量（外部 GUI 进程保留）

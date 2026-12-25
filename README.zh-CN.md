# `wehhew/latticelog_mcp` (`v0.2.0`)

[English](README.md) | **简体中文**

基于 [`wehhew/latticelog@0.2.2`](https://mooncakes.io/docs/wehhew/latticelog) 构建的**纯 MoonBit、零第三方依赖、Wasm/Native 双端神经符号护栏 MCP Server 与交互式 MCP Apps（SEP-1865）UI 面板**。

[![在线 Playground](https://img.shields.io/badge/Playground-Agent_Workspace_Guard-0D9488)](https://wehhew.github.io/latticelog/playground/?preset=guard&lang=zh)
[![mooncakes.io](https://img.shields.io/badge/mooncakes.io-wehhew%2Flatticelog__mcp%400.2.0-7B61FF)](https://mooncakes.io/docs/wehhew/latticelog_mcp)
[![核心引擎](https://img.shields.io/badge/Core_Engine-wehhew%2Flatticelog-2563EB)](https://github.com/wehhew/latticelog)
[![OpenSeek 基准](https://img.shields.io/badge/Benchmark-openseek--guard--bench-0EA5E9)](https://github.com/wehhew/openseek-guard-bench)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **5 秒免安装体验**：[在线浏览器 Playground（中文）](https://wehhew.github.io/latticelog/playground/?lang=zh) · [Agent Workspace Guard 预设](https://wehhew.github.io/latticelog/playground/?preset=guard&lang=zh)（浏览器 100% 离线运行 Datalog + 交互式 SVG Proof DAG）
- **已上架 `mooncakes.io`**：[`wehhew/latticelog_mcp@0.2.0`](https://mooncakes.io/docs/wehhew/latticelog_mcp)（支持 `moonx wehhew/latticelog_mcp@0.2.0` 免安装运行，热启动 ~**103 ms**，0 杂项 `stdout` 输出）
- **配套生态**：核心引擎 [`wehhew/latticelog`](https://github.com/wehhew/latticelog) · 宿主 Pre-Hook 基准 [`wehhew/openseek-guard-bench`](https://github.com/wehhew/openseek-guard-bench)

![LatticeLog Guard MCP App 交互演示：DENY -> 展开 Why-Provenance Proof DAG -> fork() What-If DENY 到 ALLOW 且父会话零污染](docs/assets/guard-demo.gif)

*由真实编译的 `latticelog_mcp` native 二进制在严格 CSP（`default-src 'none'`，0 外网请求）下服务 `ui://latticelog/guard.html` 录制：**`DENY`**（`CVE-2026-4242` + `GPL-3.0-only`）→ 展开 **Why-Provenance Proof DAG** 因果证据链 → `fork()` 反事实 **What-If `DENY → ALLOW`** 且顶栏父会话主裁决保持 **`DENY`**（`parent_isolated=true`）。静态高清帧见 [`docs/assets/guard-whatif-diff.png`](docs/assets/guard-whatif-diff.png)。*

> **信任边界说明**：`latticelog_mcp` 通过 MCP 协议暴露确定性 Lattice Datalog 规则校验与交互式 SEP-1865 UI，**默认属于模型/UI 调用的辅助审计与 What-If 推演层**（除非由宿主策略层强制调用拦截，否则并非不可绕过的强制 `PreToolUse` 拦截器）。宿主强制 `PreToolUse` 钩子直接嵌入 `wehhew/latticelog` 引擎的落地形态见 [`wehhew/openseek-guard-bench`](https://github.com/wehhew/openseek-guard-bench) 与 [OpenSeek RFC `#3394`](https://github.com/moonbitlang/openseek/issues/3394)。静态前缀规则、OS 沙箱与人类/LLM 意图理解仍是必需层，`latticelog` 补齐的是中间缺失的关系型多跳确定性推理层。

---

## 1 分钟接入（4 大客户端一键复制配置）

> **前置要求与能力范围**：以下零安装 `moonx` 配置需本机已安装 [MoonBit CLI](https://www.moonbitlang.com/) 且 `moonx` 位于 `PATH` 中（Windows 若 GUI 客户端未继承用户 `PATH`，可将 `"command"` 改为 `%USERPROFILE%\.moon\bin\moonx.exe` 或指向本地编译的 `latticelog_mcp.exe`）。服务严格采用 **NDJSON stdio**（单行换行分隔 JSON-RPC 2.0，绝不使用 `Content-Length` 头）。**SEP-1865 交互式 UI 面板（`ui://latticelog/guard.html`）当前面向 Antigravity 插件（`examples/antigravity-plugin/`）；OpenSeek（`2026-07-28`）、Claude Desktop 与 Cursor 均通过标准 NDJSON stdio 消费 MCP 工具。**

### 1. Claude Desktop（标准 NDJSON stdio MCP 工具）

写入 `claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "moonx",
      "args": ["wehhew/latticelog_mcp@0.2.0"]
    }
  }
}
```

### 2. Cursor（标准 NDJSON stdio MCP 工具）

写入项目 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`：

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "moonx",
      "args": ["wehhew/latticelog_mcp@0.2.0"]
    }
  }
}
```

### 3. Antigravity（完整 SEP-1865 交互式 UI 面板 + MCP 工具）

将 [`examples/antigravity-plugin/latticelog-guard/`](examples/antigravity-plugin/latticelog-guard/) 复制到插件目录，即可同时获得左侧全局导航面板、侧栏 `+` 菜单与聊天内联 Verdict/Proof UI 卡片：

```bash
mkdir -p ~/.gemini/config/plugins
cp -R examples/antigravity-plugin/latticelog-guard ~/.gemini/config/plugins/latticelog-guard
```

*（Windows 复制到 `%USERPROFILE%\.gemini\config\plugins\latticelog-guard\`，本地二进制调试与热覆盖详见 [插件 README](examples/antigravity-plugin/latticelog-guard/README.md)。）*

### 4. OpenSeek（现代无状态 MCP `2026-07-28` stdio 工具，零降级）

将 [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) 复制到 `~/.openseek/skills/`：

```bash
mkdir -p ~/.openseek/skills
cp -R examples/openseek-skill/latticelog-guard ~/.openseek/skills/latticelog-guard
```

---

## `v0.2.0` 核心能力

- **自包含交互式 MCP Apps（SEP-1865）UI（`ui://latticelog/guard.html`，面向 Antigravity 插件）**：
  - 使用官方 `@modelcontextprotocol/ext-apps` SDK 构建，经 `esbuild` 打包为单文件零外部 CDN HTML（`299.3 KB` raw）并内嵌在 `ui_html_generated.mbt` 中（`moonc v1.0.0-rc2` 未 strip `moon build --target wasm --release` 实测 **`1,867.9 KB` raw / `592.0 KB` gzip**，`latticelog_mcp.exe` 为 `3,603.8 KB` raw / `1,277.8 KB` gzip；核心裸引擎 `wehhew/latticelog` `wasm-gc --release --strip` 为 **`473.9 KB` raw / `182.2 KB` gzip**）。
  - 严格遵守 Antigravity 默认 CSP（`default-src 'none'`，零外链脚本/样式/字体、零 `localStorage`/`IndexedDB`），原生适配宿主明暗主题变量与中英双语自动识别，并依据宿主能力动态显隐「发送结论到对话 / 附加证明上下文」按钮。
  - 提供 **Verdict 状态徽章**、**点击违例实时展开的 Proof DAG 因果树**、**一键 SBOM / RBAC / Workspace Guard 演示**、**`fork()` 隔离 What-If 反事实模拟器**与 **自定义 `.dl` 规则试炼台**（带 `^~~~` 诊断高亮）。
  - 支持环境变量 `LATTICELOG_MCP_APP_HTML` 热覆盖本地 HTML 快速调试。
- **MCP Resources 与 Antigravity 入口声明**：
  - 在 `initialize` 与 `server/discover` 中同时声明 `"capabilities": { "tools": {}, "resources": {} }`，提供 `resources/list` 与 `resources/read`（`text/html;profile=mcp-app`）。
  - 为 `check_action`、`explain_verdict`、`simulate_what_if`、`scan_workspace`、`audit_diff` 与 `open_guard_panel` 挂载内联 `_meta.ui.resourceUri`。
  - 新增 **`open_guard_panel`**（全可选参数，支持 `{}` 空参从侧栏 `+` 菜单与左侧全局导航打开）与 **`app_state`**（`visibility: ["app"]`，对模型不可见、零 Prompt 膨胀）。
- **不可变快照护栏与 L3 `audit_diff` 事后审计** *（详见 [`docs/PEP_INTEGRATION_GUIDE.md`](docs/PEP_INTEGRATION_GUIDE.md)）*：
  - **不可变 Manifest 快照缓存（`WorkspaceSnapshotCache`，LRU 8 槽）**：仅跟踪 `moon.mod*`、`moon.pkg*`、`.guard-policy.json` 与 `.guard-release.json`，支持 `refresh_mode`（`"auto"` | `"cached"` | `"force"`）。清单变更时仅增量重解析变动清单并原子替换全新干净 Base `Engine`（409 包 `moonbitlang/openseek` 实测：默认 **`auto`** 热查 P50 **`8.37 ms`** Native / **`14.57 ms`** Wasm、仓内 `0` 次 `openat`；**`cached`** 热查 P50 **`1.46 ms`** Native / **`3.48 ms`** Wasm；单清单增量重建 **`32.11 ms`** Native / **`59.67 ms`** Wasm；连续 500 次热查 Native `VmRSS` 0 KB 增长）。
  - **Fail-Closed `corrupt_manifest` 毒化语义**：任意 `moon.pkg` / `moon.mod` / `.guard-policy.json` 语法损坏时保留 `last_good_deps` 与 `last_good_release_pkgs`，同时注入 `DenyReason("corrupt_manifest", path)` 与完整 Proof DAG。
  - **需求驱动局部热路径与路径加固**：只读请求 0 次 `git` 子进程；写/删请求单目标严格 `<= 2` 次加固 `git` 子进程（严禁用 `.git/index` mtime 缓存脏状态）；32 跳全路径重写软链展开，捕获中间目录软链、悬空逃逸与软链环（`symlink_cycle`）；对称路径语法校验拦截 NUL/控制字符、NTFS ADS `:`、尾点/尾空格、DOS 保留名与 Win 8.3 高危短名（`invalid_path_syntax`）。
  - **L3 `audit_diff` 工具与诚实分层保证契约**：强制刷新清单快照，冷进程亦防删/清空 `moon.pkg` 绕过（`deleted_manifest` / `unverified_manifest_change` + 只读 `HEAD` 基线恢复），支持宿主 OverlayFS `changed_paths`（零宿主 `git`）或加固 `git status -z --ignored=matching`；`check_action`、`scan_workspace` 与 `audit_diff` 统一返回 `"assurance_level"`（`L1a_advisory_mcp` / `L1b_host_pre_hook` / `L3_post_audit`）与 `"toctou_protected": false`。

## 核心保障

- **零第三方 MoonBit 依赖**：`moon.mod` 仅依赖 `wehhew/latticelog@0.2.2` 与标准库 `moonbitlang/core`。
- **双版本 MCP 协议兼容**：现代无状态 `2026-07-28`（OpenSeek 直连零降级）+ 传统 `2025-11-25` ~ `2024-11-05`。
- **严格 `stdout` 纯净**：单行 JSON-RPC 2.0，通知静默，超 `4 MiB` 优雅返回 `-32600`，非法 JSON/UTF-8 返回 `-32700`。
- **纯内存推理核与本地扫描解耦**：Datalog 规则求值零文件/子进程 IO（[`STRESS_REPORT_v020.md`](results/stress_v020/STRESS_REPORT_v020.md) 实测 native `M4` RBAC `0.61 ms`、`M2` 5,000 次 What-If P50 `1.27 ms`）；可选只读 `scan_workspace` 与 `audit_diff` 在无权限 Wasm 沙箱中优雅降级。
- **`fork()` 隔离防污染**：所有写事务、校验与反事实推演均在 `Engine::fork()` 副本上执行，语法错、E006、除零或资源超限绝不污染父会话。

## 工具与资源清单（9 工具 + 1 UI 资源）

| 工具 / 资源 | 可见性 | 纯内存 | 说明 |
| --- | :---: | :---: | --- |
| `load_policy` | model + app | 是 | 加载内置预设（`workspace_guard` / `sbom_audit` / `rbac_audit`）或自定义 `.dl` 规则（16 槽 LRU）。 |
| `ingest_json` | model + app | 是 | 通过 `fork()` 原子事务入库，支持对象行/位置数组 `rows`、`json_data`（+ `shred_rules`）与 `doc_json`。 |
| `check_action` *(UI)* | model + app | 是 | 在隔离副本上求值并返回 `decision`、违规列表、风险分数、`assurance_level`、`toctou_protected=false` 与裁剪因果链（仅 `commit=true` 提交）。 |
| `explain_verdict` *(UI)* | model + app | 是 | 导出 BFS 裁剪后的 Proof DAG JSON 与可读因果链（默认 `max_nodes=64`，硬上限 `256`）。 |
| `simulate_what_if` *(UI)* | model + app | 是 | 在隔离副本上执行增删与回撤推演，输出 `before/after` 决策、新增/消除违规及精确关系 Diff。 |
| `scan_workspace` *(UI)* | model + app | 否（只读） | 不可变清单快照 + 需求驱动局部采集器（`refresh_mode: auto\|cached\|force`，只读零 `git`，Fail-Closed `corrupt_manifest`），驱动 `workspace_guard`。 |
| `audit_diff` *(UI)* | model + app | 否（只读） | L3 事后差异审计门禁：强制刷新清单快照，审计宿主 OverlayFS `changed_paths` 或加固 `git status -z --ignored=matching`，输出确定性 Proof DAG。 |
| `open_guard_panel` *(UI)* | model + app | 是 | 打开交互式 LatticeLog Guard 面板（`aux_pane` + `global` 入口，支持 `{}` 空参）。 |
| `app_state` | **仅 app** | 是 | UI 内部刷新活跃会话与最新 Verdict/Proof 状态的专用工具（不占模型 Prompt）。 |
| `ui://latticelog/guard.html` | MCP 资源 | 是 | 自包含 `text/html;profile=mcp-app` 单文件 UI（支持 `LATTICELOG_MCP_APP_HTML` 热覆盖）。 |

## 构建与验证

```bash
# 免安装直接运行（已上架 mooncakes.io）
moonx wehhew/latticelog_mcp@0.2.0

# 重新打包前端单文件 UI 并校验零漂移
(cd ui && npm ci && npm run build && npm run check)

# 双端检查、单测、发布构建、跨端 E2E 与打包核验
moon check --target wasm --deny-warn
moon check --target native --deny-warn
moon test --target wasm
moon test --target native
moon build --target wasm --release
moon build --target native --release
python3 tests/test_mcp_e2e.py
moon package --list
```

宿主 PEP 集成指南（L1a / L1b / L2 / L3 分级保证与 `moonbitlang/openseek` 实测基准）：[`docs/PEP_INTEGRATION_GUIDE.md`](docs/PEP_INTEGRATION_GUIDE.md)。
完整归档压测报告（M1–M7）：[`results/stress_v020/STRESS_REPORT_v020.md`](results/stress_v020/STRESS_REPORT_v020.md)。

## 许可证

Apache-2.0

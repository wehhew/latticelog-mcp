# `wehhew/latticelog_mcp` (`v0.3.0`)

[English](README.md) | **简体中文**

基于 [`wehhew/latticelog@0.3.0`](https://mooncakes.io/docs/wehhew/latticelog) 构建的**纯 MoonBit、零第三方依赖、Wasm/Native 双端神经符号护栏 MCP Server 与交互式 MCP Apps（SEP-1865）UI 面板**。

[![在线 Playground](https://img.shields.io/badge/Playground-Agent_Workspace_Guard-0D9488)](https://wehhew.github.io/latticelog/playground/?preset=guard&lang=zh)
[![mooncakes.io](https://img.shields.io/badge/mooncakes.io-wehhew%2Flatticelog__mcp%400.3.0-7B61FF)](https://mooncakes.io/docs/wehhew/latticelog_mcp)
[![核心引擎](https://img.shields.io/badge/Core_Engine-wehhew%2Flatticelog-2563EB)](https://github.com/wehhew/latticelog)
[![OpenSeek 基准](https://img.shields.io/badge/Benchmark-openseek--guard--bench-0EA5E9)](https://github.com/wehhew/openseek-guard-bench)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **5 秒免安装体验**：[在线浏览器 Playground（中文）](https://wehhew.github.io/latticelog/playground/?lang=zh) · [Agent Workspace Guard 预设](https://wehhew.github.io/latticelog/playground/?preset=guard&lang=zh)（浏览器 100% 离线运行 Datalog + 交互式 SVG Proof DAG）
- **包仓库状态**：[`wehhew/latticelog_mcp@0.3.0`](https://mooncakes.io/docs/wehhew/latticelog_mcp)（支持 `moonx wehhew/latticelog_mcp@0.3.0` 免安装运行，热启动 ~**103 ms**，0 杂项 `stdout` 输出），亦可通过下文 `moon build` 本地编译
- **配套生态**：核心引擎 [`wehhew/latticelog@0.3.0`](https://github.com/wehhew/latticelog) · JS/TS SDK [`@latticelog/core@0.3.0`](https://www.npmjs.com/package/@latticelog/core) · [生态全景导读](https://wehhew.github.io/latticelog/zh/guides/07-ecosystem-overview/) · 宿主 Pre-Hook 基准 [`wehhew/openseek-guard-bench`](https://github.com/wehhew/openseek-guard-bench)

![LatticeLog Guard v0.2.1 Carbon Graphite MCP App 交互演示：SBOM DENY -> 纯 SVG Why-Provenance Proof DAG -> fork() What-If DENY 到 ALLOW 且父会话零污染 -> L3 audit_diff 事后审计](docs/assets/guard-demo.gif)

*由真实编译的 `v0.2.1` `latticelog_mcp` native 二进制在严格 CSP（`default-src 'none'`，0 外网请求）下服务 `ui://latticelog/guard.html`（`1120×760` Carbon Graphite 深色主题）录制：**`DENY`**（`CVE-2026-4242` + `GPL-3.0-only`）→ 纯 SVG **Why-Provenance Proof DAG**（`16` 节点）→ `fork()` 反事实 **What-If `DENY → ALLOW`** 且顶栏父会话主裁决保持 **`DENY`**（`parent_isolated=true`）→ 实时 **`L3 Post-Audit`（`audit_diff`）**快照版本与变更路径展示。静态高清帧见 [`docs/assets/guard-whatif-diff.png`](docs/assets/guard-whatif-diff.png)。*

> **信任边界说明**：`latticelog_mcp` 通过 MCP 协议暴露确定性 Lattice Datalog 规则校验与交互式 SEP-1865 UI，**默认属于模型/UI 调用的辅助审计与 What-If 推演层**（除非由宿主策略层强制调用拦截，否则并非不可绕过的强制 `PreToolUse` 拦截器）。宿主强制 `PreToolUse` 钩子直接嵌入 `wehhew/latticelog` 引擎的落地形态见 [`wehhew/openseek-guard-bench`](https://github.com/wehhew/openseek-guard-bench) 与 [OpenSeek RFC `#3394`](https://github.com/moonbitlang/openseek/issues/3394)。静态前缀规则、OS 沙箱与人类/LLM 意图理解仍是必需层，`latticelog` 补齐的是中间缺失的关系型多跳确定性推理层。

---

## 1 分钟接入（4 大客户端一键复制配置）

提供三种开箱即用方式——使用 `npx` 或 GitHub Release 预编译二进制时**完全无需安装 MoonBit 工具链**：

| 方式 | 前置依赖 | 说明 |
| --- | --- | --- |
| **`npx -y @latticelog/mcp`** *（免安装 MoonBit）* | Node.js >= 18 | 通过平台 `optionalDependencies`（`linux-x64`、`linux-arm64`、`darwin-arm64`、`win32-x64`）直接解析原生可执行文件，零 postinstall 联网下载。 |
| **GitHub Release 原生二进制** | 无 | 前往 [GitHub Releases](https://github.com/wehhew/latticelog-mcp/releases) 下载对应平台压缩包与 `SHA256SUMS.txt`，将 `"command"` 指向解压后的二进制路径。 |
| **`moonx wehhew/latticelog_mcp@0.3.0`** | [MoonBit CLI](https://www.moonbitlang.com/) | 直接运行 `mooncakes.io` 发布的 Wasm 包（Windows 若 GUI 客户端未继承用户 `PATH`，请写 `%USERPROFILE%\.moon\bin\moonx.exe`）。 |

> **传输协议与 UI 范围**：服务严格采用 **NDJSON stdio**（单行换行分隔 JSON-RPC 2.0，绝不使用 `Content-Length` 头）。**SEP-1865 交互式 UI 面板（`ui://latticelog/guard.html`）面向支持 SEP-1865 MCP Apps 的宿主与 Antigravity 插件（`examples/antigravity-plugin/`）；OpenSeek（`2026-07-28`）、Claude Desktop 与 Cursor 均通过标准 NDJSON stdio 消费 MCP 工具。**

### 1. Claude Desktop（标准 NDJSON stdio MCP 工具）

写入 `claude_desktop_config.json`（推荐 `npx` 免安装 MoonBit；亦可换用 `"command": "moonx", "args": ["wehhew/latticelog_mcp@0.3.0"]` 或 GitHub Release 独立二进制路径）：

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "npx",
      "args": ["-y", "@latticelog/mcp"]
    }
  }
}
```

### 2. Cursor（标准 NDJSON stdio MCP 工具）

写入项目 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`（亦可换用 `moonx` 或 Release 独立二进制）：

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "npx",
      "args": ["-y", "@latticelog/mcp"]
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

*（Windows 复制到 `%USERPROFILE%\.gemini\config\plugins\latticelog-guard\`，本地 `v0.3.0` 二进制调试与热覆盖详见 [插件中文文档](examples/antigravity-plugin/latticelog-guard/README.zh-CN.md)。）*

### 4. OpenSeek（现代无状态 MCP `2026-07-28` stdio 工具，零降级）

将 [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) 复制到 `~/.openseek/skills/`：

```bash
mkdir -p ~/.openseek/skills
cp -R examples/openseek-skill/latticelog-guard ~/.openseek/skills/latticelog-guard
```

---

## `v0.2.1` 更新内容

- **Carbon Graphite 深色 & Swiss Editorial 浅色 SEP-1865 UI + 纯 SVG Proof DAG（`ui://latticelog/guard.html`）**：
  - 使用官方 `@modelcontextprotocol/ext-apps` SDK 构建的单文件、零外链 CDN、**100% 零 `innerHTML`** HTML 资产（`a067213` 实测：**`341,949 B`** / **`333.9 KiB`** raw，**`93,021 B`** / **`90.8 KiB`** gzip-9，强制接入严格 `tsc --noEmit` + 零漂移校验）并内嵌在 `ui_html_generated.mbt` 中。
  - `v0.2.1`（`a067213`）`moonc v1.0.0-rc3` 未 strip `wasm --release` 产物实测：**`latticelog_mcp.wasm`** 为 **`1,845,573 B`**（**`1,802.3 KiB`** / **`1,845.6 KB`**）raw / **`557,444 B`**（**`544.4 KiB`**）gzip-9 *（Windows `zlib-ng`；原 `moonc v1.0.0-rc2` Ubuntu 24.04 Native ELF 基准见 `docs/PEP_INTEGRATION_GUIDE.md`：`3,756,632 B` raw / `1,324,145 B` gzip-9；对比 `moonc v1.0.0-rc3 --release --strip` 裸引擎 `wehhew/latticelog`：**`473.5 KB` raw / `181.8 KB` gz9** `wasm-gc` 与 **`482.6 KB` raw / `199.4 KB` gz9** 线性 `wasm`）*。
  - 严格遵守 Antigravity 默认 CSP（`default-src 'none'`，零外链脚本/样式/字体、零 `localStorage`/`IndexedDB`），原生继承宿主明暗主题变量（双主题正文对比度均 `>= 15.5:1`），零渐变细线分栏、`tabular-nums` 遥测排版与实时 `中 / EN` 热切换。
  - **纯 SVG 分层拓扑 Proof DAG 图谱**：支持 `SVG 图谱 | 树形列表 | JSON` 切换、宽窄屏自适应横向/纵向拓扑排版、鼠标拖拽平移与滚轮缩放、`适配` / `聚焦` / `+` / `-` 控制、全部 6 类 `ProofNode` 语义节点、点击高亮因果链与底部节点检查器（含上游一键跳转）。
  - **`v0.2.1` 后端遥测与 `audit_diff` 展示**：顶栏 `v0.2.1` 徽章、分级 `assurance_level` 标签（`L1a 辅助建议` / `L1b 宿主前钩子` / `L3 事后差异审计`）、诚实 `TOCTOU: 宿主 PEP` 标识、`快照 #rev`（`命中` / `已重建`）、`采集耗时` 与 `变更路径 (L3 audit_diff)`，同时保留一键 SBOM / RBAC / 仓库守卫演示、`fork()` 隔离 What-If 模拟与自定义 `.dl` 规则试炼台（`E006` `^~~~` 诊断高亮）。
  - 支持环境变量 `LATTICELOG_MCP_APP_HTML` 热覆盖本地 HTML 快速调试。
- **不可变快照护栏与 L3 `audit_diff` 事后审计** *（详见 [`docs/PEP_INTEGRATION_GUIDE.md`](docs/PEP_INTEGRATION_GUIDE.md)）*：
  - **不可变跨语言 Manifest 快照缓存（`WorkspaceSnapshotCache`，LRU 8 槽）**：零第三方依赖，仅跟踪 **MoonBit**（`moon.mod*`、`moon.pkg*`）、**JS/TS**（`package.json`、`pnpm-workspace.yaml`）、**Rust**（`Cargo.toml`）、**Python**（`pyproject.toml`）、**Go**（`go.mod`、`go.work`）及 `.guard-policy.json` / `.guard-release.json`，支持 `refresh_mode`（`"auto"` | `"cached"` | `"force"`）、`.guard-policy.json` `ignore_manifest_dirs` 夹具目录排除白名单与 `public_release_pkgs` 声明包名匹配。清单变更时仅增量重解析变动清单并原子替换全新干净 Base `Engine`（`v0.2.1` 在 409 包 `moonbitlang/openseek` `f57abfd` 实测：默认 **`auto`** 热查 P50 **`8.17 ms`** Native / **`14.90 ms`** Wasm、仓内 `0` 次 `openat`；**`cached`** 热查 P50 **`1.64 ms`** Native / **`3.26 ms`** Wasm；单清单增量重建 **`33.72 ms`** Native / **`54.04 ms`** Wasm；500 次连续热查 Native `VmRSS` 仅 `+16 KB`，720 次混合压测总增长 `+1,372 KB`）。
  - **Fail-Closed `corrupt_manifest` 毒化语义与 `D16-3` 保护边界**：任意受跟踪 MoonBit 或跨语言清单语法损坏或触发 DoS 熔断时，保留 `last_good_deps`、`last_good_declared_names` 与 `last_good_release_pkgs`，同时注入 `DenyReason("corrupt_manifest", path)` 与完整 Proof DAG。跨语言清单、`Dockerfile*` 与 `.gitlab-ci.yml` 放行只读查看、写/删/`audit_diff` 硬拦（`protected_file`）；锁文件（`package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`、`Cargo.lock`、`uv.lock`、`poetry.lock`、`go.sum`）保持可写；跨语言凭证（`.cargo/credentials*`、`.git-credentials`、`.yarnrc.yml`、`auth.toml`）对包含 `read_file` 与软链逃逸在内的所有操作永久硬拒（`secret_access`）。
  - **需求驱动局部热路径与路径加固**：只读请求 0 次 `git` 子进程；写/删请求单目标严格 `<= 2` 次加固 `git` 子进程（严禁用 `.git/index` mtime 缓存脏状态）；32 跳全路径重写软链展开，捕获中间目录软链、悬空逃逸与软链环（`symlink_cycle`）；对称路径语法校验拦截 NUL/控制字符、NTFS ADS `:`、尾点/尾空格、DOS 保留名与 Win 8.3 高危短名（`invalid_path_syntax`）。
  - **L3 `audit_diff` 工具与诚实分层保证契约**：强制刷新清单快照，冷进程亦防删/清空 MoonBit 或跨语言清单绕过（`deleted_manifest` / `unverified_manifest_change` + 只读 `HEAD` 基线恢复），支持宿主 OverlayFS `changed_paths`（零宿主 `git`）或加固 `git status -z --ignored=matching` *（自动 git 模式默认 `include_ignored: true` + `skip_ignored_cache_dirs: true`，跳过经校验的非软链 `_build/`、`.mooncakes/`、`node_modules/`、`target/`、`.venv/`、`venv/`、`vendor/`、`__pycache__/` 缓存，同时持续审计软链伪装缓存目录以及跳过缓存外的 `.gitignore` `.env` 密钥与越界软链；需要密钥审计时切勿关闭 `include_ignored`，不可信工作负载需详尽审计缓存内部时请传 `skip_ignored_cache_dirs: false` 或显式 OverlayFS `changed_paths`）*；`check_action`、`scan_workspace` 与 `audit_diff` 统一返回 `"assurance_level"`（`L1a_advisory_mcp` / `L1b_host_pre_hook` / `L3_post_audit`）与 `"toctou_protected": false`。
- **MCP Resources 与 Antigravity 入口声明**：
  - 在 `initialize` 与 `server/discover` 中声明 `"capabilities": { "tools": {}, "resources": {} }`，提供 `resources/list` 与 `resources/read`（`text/html;profile=mcp-app`），为 `check_action`、`explain_verdict`、`simulate_what_if`、`scan_workspace`、`audit_diff` 与 `open_guard_panel` 挂载 `_meta.ui.resourceUri`（并保留仅 app 可见的 `app_state`）。

## 核心保障

- **零第三方 MoonBit 依赖**：`moon.mod` 仅依赖 `wehhew/latticelog@0.2.2` 与标准库 `moonbitlang/core`（`toml.mbt` 中的加固 TOML 1.1 解析核按 MIT 许可精简移植自 `yuxuan-fan/moonmark`，详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)）。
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
| `audit_diff` *(UI)* | model + app | 否（只读） | L3 事后差异审计门禁：强制刷新清单快照，审计宿主 OverlayFS `changed_paths` 或加固 `git status -z --ignored=matching` *（自动 git 模式默认 `include_ignored: true` + `skip_ignored_cache_dirs: true`，跳过经校验的非软链缓存并持续审计跳过缓存外的 `.env`/软链；详尽审计缓存内部请传 `skip_ignored_cache_dirs: false` 或 OverlayFS `changed_paths`）*，输出确定性 Proof DAG。 |
| `open_guard_panel` *(UI)* | model + app | 是 | 打开交互式 LatticeLog Guard 面板（`aux_pane` + `global` 入口，支持 `{}` 空参）。 |
| `app_state` | **仅 app** | 是 | UI 内部刷新活跃会话与最新 Verdict/Proof 状态的专用工具（不占模型 Prompt）。 |
| `ui://latticelog/guard.html` | MCP 资源 | 是 | 自包含 `text/html;profile=mcp-app` 单文件 UI（支持 `LATTICELOG_MCP_APP_HTML` 热覆盖）。 |

## 构建与验证

```bash
# 免安装 MoonBit 直接通过 npm 原生二进制运行
npx -y @latticelog/mcp --version

# 免安装直接运行已发布至 mooncakes.io 的版本（需本机安装 MoonBit CLI）
moonx wehhew/latticelog_mcp@0.2.2

# 重新打包前端单文件 UI 并校验零漂移
(cd ui && npm ci && npm run build && npm run check)

# 内置 L1b PreToolUse 钩子与 L3 事后差异审计 CLI（附 examples/claude-settings.json 与 examples/cursor-hooks.json）
latticelog-mcp --hook claude < pre_tool_event.json
latticelog-mcp --hook cursor < before_shell_event.json
latticelog-mcp --hook antigravity < agy_event.json
latticelog-mcp --audit-diff --workspace . --json  # 退出码：0=allow, 2=deny, 3=escalate, 1=error

# 本地编译双端产物、检查、单测、跨端 E2E、npm 隔离冒烟与打包核验
moon check --target wasm --deny-warn
moon check --target native --deny-warn
moon test --target wasm
moon test --target native
moon build --target wasm --release
moon build --target native --release
python3 tests/test_mcp_e2e.py
node scripts/package_npm_mcp.mjs --current-binary _build/native/release/build/latticelog_mcp.exe --pack --smoke
moon package --list
```

宿主 PEP 集成指南（L1a / L1b / L2 / L3 分级保证与 `moonbitlang/openseek` 实测基准）：[`docs/PEP_INTEGRATION_GUIDE.md`](docs/PEP_INTEGRATION_GUIDE.md)。
完整归档压测报告（M1–M7）：[`results/stress_v020/STRESS_REPORT_v020.md`](results/stress_v020/STRESS_REPORT_v020.md)。

## 许可证

Apache-2.0

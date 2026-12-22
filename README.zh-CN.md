# `wehhew/latticelog_mcp` (`v0.2.0`)

基于 [`wehhew/latticelog@0.2.2`](https://mooncakes.io/docs/wehhew/latticelog) 构建的**纯 MoonBit、零第三方依赖、Wasm/Native 双端神经符号护栏 MCP Server 与交互式 MCP Apps（SEP-1865）UI 面板**。

支持通过 `moonx wehhew/latticelog_mcp` 免安装运行（实测热启动 ~**103 ms**，0 杂项输出），采用标准 **NDJSON stdio**（单行换行分隔 JSON-RPC 2.0，绝不使用 `Content-Length` 头）。

## `v0.2.0` 新增能力

- **自包含交互式 MCP Apps（SEP-1865）UI（`ui://latticelog/guard.html`）**：
  - 使用官方 `@modelcontextprotocol/ext-apps` SDK 构建，经 `esbuild` 打包为单文件零外部 CDN HTML 并内嵌在 `ui_html_generated.mbt` 中。
  - 严格遵守 Antigravity 默认 CSP（`default-src 'none'`，零外链脚本/样式/字体、零 `localStorage`/`IndexedDB`），原生适配宿主明暗主题变量，并依据宿主能力动态显隐「发送结论到对话 / 附加证明上下文」按钮。
  - 提供 **Verdict 状态徽章**、**点击违例实时展开的 Proof DAG 因果树**、**一键 SBOM / RBAC / Workspace Guard 演示**、**`fork()` 隔离 What-If 反事实模拟器**与 **自定义 `.dl` 规则试炼台**（带 `^~~~` 诊断高亮）。
  - 支持环境变量 `LATTICELOG_MCP_APP_HTML` 热覆盖本地 HTML 快速调试。
- **MCP Resources 与 Antigravity 入口声明**：
  - 在 `initialize` 与 `server/discover` 中同时声明 `"capabilities": { "tools": {}, "resources": {} }`，提供 `resources/list` 与 `resources/read`（`text/html;profile=mcp-app`）。
  - 为 `check_action`、`explain_verdict`、`simulate_what_if`、`scan_workspace` 挂载内联 `_meta.ui.resourceUri`。
  - 新增 **`open_guard_panel`**（全可选参数，支持 `{}` 空参从侧栏 `+` 菜单与左侧全局导航打开）与 **`app_state`**（`visibility: ["app"]`，对模型不可见、零 Prompt 膨胀）。
- **开箱即用 Antigravity 插件模板**：见 [`examples/antigravity-plugin/latticelog-guard/`](examples/antigravity-plugin/latticelog-guard/)。

## 核心保障

- **零第三方 MoonBit 依赖**：`moon.mod` 仅依赖 `wehhew/latticelog@0.2.2` 与标准库 `moonbitlang/core`。
- **双版本 MCP 协议兼容**：现代无状态 `2026-07-28`（OpenSeek 直连零降级）+ 传统 `2025-11-25` ~ `2024-11-05`。
- **严格 `stdout` 纯净**：单行 JSON-RPC 2.0，通知静默，超 `4 MiB` 优雅返回 `-32600`，非法 JSON/UTF-8 返回 `-32700`。
- **`fork()` 隔离防污染**：所有写事务、校验与反事实推演均在 `Engine::fork()` 副本上执行，语法错、E006、除零或资源超限绝不污染父会话。

## 工具与资源清单

| 工具 / 资源 | 可见性 | 纯内存 | 说明 |
| --- | :---: | :---: | --- |
| `load_policy` | model + app | 是 | 加载内置预设（`workspace_guard` / `sbom_audit` / `rbac_audit`）或自定义 `.dl` 规则（16 槽 LRU）。 |
| `ingest_json` | model + app | 是 | 通过 `fork()` 原子事务入库，支持对象行/位置数组 `rows`、`json_data`（+ `shred_rules`）与 `doc_json`。 |
| `check_action` *(UI)* | model + app | 是 | 在隔离副本上求值并返回 `decision`、违规列表、风险分数与裁剪因果链（仅 `commit=true` 提交）。 |
| `explain_verdict` *(UI)* | model + app | 是 | 导出 BFS 裁剪后的 Proof DAG JSON 与可读因果链（默认 `max_nodes=64`，硬上限 `256`）。 |
| `simulate_what_if` *(UI)* | model + app | 是 | 在隔离副本上执行增删与回撤推演，输出 `before/after` 决策、新增/消除违规及精确关系 Diff。 |
| `scan_workspace` *(UI)* | model + app | 否（只读） | 单跳只读 `git` + `moon.pkg` 采集器；环境受限或路径非法时优雅返回 `isError: true`。 |
| `open_guard_panel` *(UI)* | model + app | 是 | 打开交互式 LatticeLog Guard 面板（`aux_pane` + `global` 入口，支持 `{}` 空参）。 |
| `app_state` | **仅 app** | 是 | UI 内部刷新活跃会话与最新 Verdict/Proof 状态的专用工具（不占模型 Prompt）。 |
| `ui://latticelog/guard.html` | MCP 资源 | 是 | 自包含 `text/html;profile=mcp-app` 单文件 UI（支持 `LATTICELOG_MCP_APP_HTML` 热覆盖）。 |

## Antigravity 插件与 OpenSeek 集成

- **Antigravity 插件**：将 [`examples/antigravity-plugin/latticelog-guard/`](examples/antigravity-plugin/latticelog-guard/) 复制到 `~/.gemini/config/plugins/latticelog-guard/`（Windows 为 `%USERPROFILE%\.gemini\config\plugins\latticelog-guard\`），详细本地二进制调试方法见其 [README](examples/antigravity-plugin/latticelog-guard/README.md)。
- **OpenSeek 技能**：将 [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) 复制到 `~/.openseek/skills/`。

## 构建与验证

```bash
# 重新打包前端单文件 UI 并校验零漂移
(cd ui && npm install && npm run build && npm run check)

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

## 许可证

Apache-2.0

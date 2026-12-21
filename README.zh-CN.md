# `wehhew/latticelog_mcp`

基于 [`wehhew/latticelog@0.2.2`](https://mooncakes.io/docs/wehhew/latticelog) 构建的**纯 MoonBit、零第三方依赖、Wasm/Native 双端神经符号护栏 MCP Server**。

支持通过 `moonx wehhew/latticelog_mcp` 免安装运行，采用标准 **NDJSON stdio**（单行换行分隔 JSON-RPC 2.0，绝不使用 `Content-Length` 头）。

## 核心特性

- **零第三方依赖**：`moon.mod` 仅依赖 `wehhew/latticelog@0.2.2` 与标准库 `moonbitlang/core`。
- **双版本 MCP 协议兼容**：
  - 现代无状态协议 `2026-07-28`（`server/discover` + `resultType: "complete"`，OpenSeek 直连零降级）。
  - 标准握手协议（`2025-11-25`、`2025-06-18`、`2025-03-26`、`2024-11-05`）。
- **严格 `stdout` 纯净**：仅输出单行 JSON-RPC 2.0；通知消息绝对静默；单行超 `4 MiB` 优雅返回 `-32600`；非法 JSON/UTF-8 返回 `-32700`。
- **纯内存核心解耦**：前 5 个核心工具零文件系统 IO、零子进程，可在零权限 Wasm 沙盒中完整运行。
- **`fork()` 隔离防污染**：所有写事务、只读检查与 `simulate_what_if` 反事实推演均在 `Engine::fork()` 副本上执行，语法错、E006、除零或资源超限均不会污染父会话。
- **3 套内置策略预设**：
  - `workspace_guard`：需求驱动反向传递闭包（`TouchedPkgReach`、`TouchedLinkReach`），相比全图闭包在 500 包稠密图上将证明节点压降约 124×。
  - `sbom_audit`：内置 CycloneDX JSON `ShredSpec`，支持许可证传染（`SetUnion`）、生产依赖最短跳数（`Min<Int>`）与 VEX 豁免。
  - `rbac_audit`：多跳角色继承与显式拒绝审计。

## 工具列表

| 工具 | 纯内存 | 说明 |
| --- | :---: | --- |
| `load_policy` | 是 | 加载内置预设（`workspace_guard` / `sbom_audit` / `rbac_audit`）或自定义 `.dl` 规则（默认 `"default"`，16 槽 LRU）。 |
| `ingest_json` | 是 | 通过 `fork()` 原子事务入库，支持对象行/位置数组 `rows`、`json_data`（+ `shred_rules`）与无 Schema `doc_json`。 |
| `check_action` | 是 | 在隔离副本上求值并返回 `decision`、违规列表、风险标签/分数与裁剪后因果摘要（仅 `commit=true` 时提交）。 |
| `explain_verdict` | 是 | 导出 BFS 裁剪后的 Proof DAG JSON 与可读因果链（默认 `max_nodes=64`，硬上限 `256`）。 |
| `simulate_what_if` | 是 | 在隔离副本上执行增删与回撤推演，输出 `before/after` 决策、新增/消除违规及精确关系 Diff。 |
| `scan_workspace` | 否（只读） | 单跳只读 `git` + `moon.pkg` 采集器；环境受限或路径非法时优雅返回 `isError: true`。 |

## 本地构建与测试

```bash
moon check --target wasm --deny-warn
moon check --target native --deny-warn
moon test --target wasm
moon test --target native
moon build --target wasm --release
moon build --target native --release
python3 tests/test_mcp_e2e.py
```

## OpenSeek 技能集成

将 [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) 复制到 `~/.openseek/skills/` 即可通过 `moonx wehhew/latticelog_mcp` 接入 OpenSeek。

## 许可证

Apache-2.0

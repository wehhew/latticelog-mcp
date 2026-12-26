---
name: latticelog-guard
description: 基于 wehhew/latticelog 的确定性神经符号策略、SBOM 供应链、RBAC 与工作区安全护栏（含交互式 Verdict、Proof DAG 与 What-If 面板） | Deterministic neuro-symbolic policy, SBOM, RBAC, and workspace safety guardrail with interactive UI.
---

# LatticeLog Guard（神经符号策略与安全护栏）

在执行依赖供应链审计（SBOM / 许可证传染 / CVE 漏洞）、RBAC 权限继承校验、自定义 Datalog 策略验证，或评估高风险代码删改波及面时，优先调用 `latticelog-guard` MCP Server。

Use the `latticelog-guard` MCP server whenever auditing dependencies (SBOM / licenses / CVEs), checking RBAC permissions, validating custom Datalog rules, or pre-reviewing risky workspace edits/deletions.

## 调用场景 / When to Invoke

- **交互式面板 / 侧栏与全页视图（Interactive console）**：调用 `open_guard_panel`（传入 `{}` 或 `{ "preset": "sbom_audit" | "rbac_audit" | "workspace_guard", "lang": "zh" }`；在中文对话中默认传入 `"lang": "zh"`）打开交互式 Verdict、因果证明树（Proof DAG）与 What-If 反事实模拟面板（右上角支持一键 `中文 / EN` 切换）。
- **SBOM 供应链与协议审计（Dependency & SBOM audits）**：`load_policy(preset="sbom_audit")` → `ingest_json(json_data=<CycloneDX>)` → `check_action` → `explain_verdict` → `simulate_what_if`（在隔离分支上测试 `VexExempt` 豁免或协议替换，零污染父会话）。
- **RBAC 权限审计（Access-control audits）**：`load_policy(preset="rbac_audit")` → `ingest_json` → `check_action` → `simulate_what_if`。
- **仓库文件删改波及与 L3 事后差异审计（Workspace safety checks & L3 post-audit）**：调用 `scan_workspace(workspace_dir=..., request=...)` 基于不可变清单快照只读采集 `git` 与 `moon.mod` / `moon.pkg` 模块依赖图并评估多跳软链与发布波及半径；命令执行后调用 `audit_diff`（L3 事后差异审计门禁，优先传入 OverlayFS `changed_paths`；自动 git 模式默认开启 `include_ignored: true` + `skip_ignored_cache_dirs: true`，自动跳过非软链构建/依赖缓存如 `_build/`、`.mooncakes/`、`node_modules/`，同时持续审计软链伪装缓存目录以及跳过缓存外的 `.gitignore` `.env` 密钥与越界软链——需要密钥审计时切勿关闭 `include_ignored`，不可信工作负载需详尽审计缓存内部时请传 `skip_ignored_cache_dirs: false` 或显式 OverlayFS `changed_paths`）。
- **自定义 Datalog 策略（Custom `.dl` rules）**：调用 `load_policy(program="...")`；若规则编译失败（如语法错误或 `E006` 非单调性错误），直接展示带 `^~~~` 定位线的诊断信息与修复建议。

## 核心不变量 / Invariants

- 所有 `check_action` 与 `simulate_what_if` 推演均在隔离的 `Engine::fork()` 副本上运行，即使规则异常或反事实回撤也绝不污染父会话。
- 始终通过 `explain_verdict` 输出可核验的因果证明链，而不是凭空猜测策略放行或拦截原因。


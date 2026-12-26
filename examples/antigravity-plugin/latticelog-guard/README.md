# LatticeLog Guard — 神经符号策略与安全护栏插件

> [English Overview below](#english-overview) · [独立中文完整文档](README.zh-CN.md)

基于 **MoonBit 1.0 零依赖 Lattice Datalog 引擎** (`wehhew/latticelog@0.2.2` / `wehhew/latticelog_mcp@0.2.1`) 构建的 Antigravity 交互式安全护栏插件（SEP-1865 MCP App）。所有裁决均在毫秒级完成确定性不动点推导，并附带可核验的 **Why-Provenance 因果证明图（Proof DAG）** 与 **`fork()` 零污染反事实模拟（What-If）**。

## 核心能力

- **交互式安全护栏面板（中英双语）**：支持从左侧全局栏、侧栏 `+` 菜单或对话中直接打开，提供纯 SVG 拓扑因果证明图（支持缩放/聚焦/链条高亮）、树形与 JSON 视图、以及右上角 `中文 / EN` 一键切换。
- **SBOM 供应链审计（`sbom_audit`）**：直接摄入 CycloneDX JSON，计算生产依赖最短跳数（`Min<Int>`）与传递许可证（`SetUnion`），精准拦截高危 CVE 与 Copyleft（如 GPL-3.0）协议冲突，支持一键 VEX 豁免反事实推演。
- **RBAC 多跳权限审计（`rbac_audit`）**：追踪多跳角色继承链、敏感资源访问与显式拒绝策略（`ExplicitDeny`），可视化展示放行或拦截的完整推导依据。
- **工作区安全守卫与 L3 差异审计（`workspace_guard` / `scan_workspace` / `audit_diff`）**：基于不可变清单快照缓存与按需采集，拦截路径穿越、软链接/Junction 越界逃逸、受保护关键文件删改与跨包发布半径波及；对损坏清单自动 fail-closed。
- **自定义 `.dl` 规则工作台**：实时编写并编译 Lattice Datalog 策略（含静态 `E006` 循环安全诊断），隔离会话互不污染。

## 快速使用

开启插件后，可以直接点击左侧栏或侧栏 `+` 菜单打开 **LatticeLog Guard**，或在对话中输入：

- `打开 LatticeLog Guard 面板运行 SBOM 依赖漏洞与协议冲突演示，并用 What-If 模拟豁免`
- `用 LatticeLog Guard 审计 RBAC 角色继承权限是否存在越权风险，并展开因果证明树`
- `用 scan_workspace 检查删除核心依赖包文件对下游包的波及范围`

---

## English Overview

Interactive MCP App (SEP-1865) plugin for Antigravity backed by `wehhew/latticelog_mcp@0.2.1` (Carbon Graphite & Swiss Editorial panel with pure-SVG Proof DAG, full Chinese/English UI localization, immutable manifest snapshot cache, and L3 `audit_diff`).

### Quick Install

**macOS / Linux:**

```bash
mkdir -p ~/.gemini/config/plugins
cp -R examples/antigravity-plugin/latticelog-guard ~/.gemini/config/plugins/latticelog-guard
```

**Windows (PowerShell):**

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force "examples\antigravity-plugin\latticelog-guard" "$env:USERPROFILE\.gemini\config\plugins\latticelog-guard"
```

### Local Development & Live UI Hot-Reload

Point `mcp_config.json` at a locally built release binary and optionally set `LATTICELOG_MCP_APP_HTML` to iterate on `ui/dist/guard.html` without rebuilding the MoonBit binary:

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "/ABSOLUTE/PATH/TO/latticelog_mcp.exe",
      "args": [],
      "env": {
        "LATTICELOG_MCP_APP_HTML": "/ABSOLUTE/PATH/TO/latticelog-mcp/ui/dist/guard.html"
      }
    }
  }
}
```

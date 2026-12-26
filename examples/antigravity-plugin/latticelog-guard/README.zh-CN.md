# LatticeLog Guard — Antigravity 交互式安全护栏插件

> [English Guide](README.md)

基于 `wehhew/latticelog_mcp@0.2.1` 的 Antigravity MCP App（SEP-1865）零依赖交互式安全护栏插件，提供纯 SVG 因果证明图（Proof DAG）、`fork()` 零污染 What-If 反事实模拟、不可变清单快照缓存、L3 `audit_diff` 差异审计以及完整中英双语界面（支持系统/对话语言自动识别与右上角 `中文 / EN` 一键切换）。

## 快速安装

### Windows（PowerShell）

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force "examples\antigravity-plugin\latticelog-guard" "$env:USERPROFILE\.gemini\config\plugins\latticelog-guard"
```

### macOS / Linux

```bash
mkdir -p ~/.gemini/config/plugins
cp -R examples/antigravity-plugin/latticelog-guard ~/.gemini/config/plugins/latticelog-guard
```

安装完成后在 Antigravity 插件页面开启 **LatticeLog Guard**，即可从左侧全局栏、侧栏 `+` 菜单打开，或在对话中直接让 Agent 调用 `open_guard_panel`（中文对话自动以简体中文打开）。

## 本地开发与热更新调试

若需在本地调试未发布二进制，可将 `mcp_config.json` 指向本地编译产物绝对路径（并通过 `LATTICELOG_MCP_APP_HTML` 热覆盖前端页面，无需重编后端）：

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

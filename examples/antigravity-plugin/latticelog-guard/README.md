# LatticeLog Guard — Antigravity UI Plugin

> [简体中文说明](README.zh-CN.md)

Interactive MCP App (SEP-1865) plugin for Antigravity backed by `wehhew/latticelog_mcp@0.2.1` (Carbon Graphite & Swiss Editorial panel with pure-SVG Proof DAG, full Chinese/English UI localization, immutable snapshot cache, and L3 `audit_diff`).

## Quick Install

### macOS / Linux

```bash
mkdir -p ~/.gemini/config/plugins
cp -R examples/antigravity-plugin/latticelog-guard ~/.gemini/config/plugins/latticelog-guard
```

### Windows (PowerShell)

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force "examples\antigravity-plugin\latticelog-guard" "$env:USERPROFILE\.gemini\config\plugins\latticelog-guard"
```

## Local Development / Pre-Publish Testing

Before `0.2.1` is published to `mooncakes.io` (currently `0.2.0` is published on `mooncakes.io`; or on Windows when `moonx` is not on the GUI `PATH`), point `mcp_config.json` directly at your locally built release binary using an **absolute path** (or temporarily pin `wehhew/latticelog_mcp@0.2.0`):

### Option A: Native binary (fastest startup, ~2 ms)

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "/ABSOLUTE/PATH/TO/latticelog-mcp/_build/native/release/build/latticelog_mcp.exe",
      "args": []
    }
  }
}
```

### Option B: Wasm binary via `moonrun`

```json
{
  "mcpServers": {
    "latticelog-guard": {
      "command": "C:\\Users\\<YOU>\\.moon\\bin\\moonrun.exe",
      "args": ["C:\\PATH\\TO\\latticelog-mcp\\_build\\wasm\\release\\build\\latticelog_mcp.wasm"]
    }
  }
}
```

### Live UI Hot-Reload Override

Set `LATTICELOG_MCP_APP_HTML` in `env` to iterate on `ui/dist/guard.html` without rebuilding the MoonBit binary:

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

Reload plugins in Antigravity, then open **LatticeLog Guard** from the left global navigation bar, the side-pane `+` menu, or by asking the agent to run `open_guard_panel`.

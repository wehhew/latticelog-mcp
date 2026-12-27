# `@latticelog/mcp`

Zero-MoonBit-install native launcher for [`wehhew/latticelog-mcp`](https://github.com/wehhew/latticelog-mcp) — a deterministic neuro-symbolic Lattice Datalog guardrail MCP server and interactive **MCP Apps (SEP-1865)** UI.

## Quick Start (`npx`)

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

## How It Works

- Installs the matching prebuilt native executable via npm `optionalDependencies` (`@latticelog/mcp-linux-x64`, `@latticelog/mcp-linux-arm64`, `@latticelog/mcp-darwin-arm64`, `@latticelog/mcp-darwin-x64`, `@latticelog/mcp-win32-x64`).
- **Zero postinstall network downloads** and **zero runtime npm dependencies** (offline and corporate-proxy friendly).
- Passes `stdin`, `stdout`, `stderr`, CLI flags, signals, and exit codes directly through to the native binary so MCP NDJSON `stdout` stays 100% pure.

## Alternative Install Methods

- **GitHub Releases**: download a standalone stripped binary + `SHA256SUMS.txt` from [GitHub Releases](https://github.com/wehhew/latticelog-mcp/releases).
- **MoonBit CLI (`moonx`)**: `moonx wehhew/latticelog_mcp` (requires MoonBit toolchain on `PATH`).

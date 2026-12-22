# `wehhew/latticelog_mcp` (`v0.2.0`)

Zero-dependency Wasm/Native MCP neuro-symbolic guardrail server & interactive **MCP Apps (SEP-1865)** UI powered by [`wehhew/latticelog@0.2.2`](https://mooncakes.io/docs/wehhew/latticelog).

Designed for zero-install execution via `moonx wehhew/latticelog_mcp` (~**103 ms** warm start, 0 stray `stdout` bytes) over NDJSON stdio (newline-delimited single-line JSON-RPC 2.0, **never** `Content-Length` headers).

## What's New in `v0.2.0`

- **Interactive MCP Apps (SEP-1865) UI (`ui://latticelog/guard.html`)**:
  - Self-contained, zero-CDN single-file HTML embedded directly inside the Wasm/Native binary via `ui_html_generated.mbt`, built with the official `@modelcontextprotocol/ext-apps` SDK.
  - Strict Antigravity CSP compliance (`default-src 'none'`, zero external scripts/styles/fonts, zero `localStorage`/`IndexedDB`), native host light/dark theme variables, and dynamic capability-gated buttons (`sendMessage`, `updateModelContext`).
  - Interactive **Verdict badge**, **clickable Violations -> Why-Provenance Proof DAG tree**, **1-click Preset Demos** (SBOM / RBAC / Workspace Guard), **fork-isolated Counterfactual What-If Simulator**, and **Custom `.dl` Rule Workbench** with `^~~~` diagnostics.
  - Optional hot-reload override via `LATTICELOG_MCP_APP_HTML=/path/to/guard.html`.
- **MCP Resources & Antigravity Entrypoints**:
  - Declares `"capabilities": { "tools": {}, "resources": {} }`, serving `resources/list` and `resources/read` (`mimeType: "text/html;profile=mcp-app"`).
  - Attaches `_meta.ui.resourceUri` to `check_action`, `explain_verdict`, `simulate_what_if`, and `scan_workspace`.
  - Adds **`open_guard_panel`** (zero-arg `{}` entrypoint for Antigravity `aux_pane` & `global` navigation) and **`app_state`** (`visibility: ["app"]`, zero prompt bloat).
- **Antigravity Plugin Template**: drop-in bundle under [`examples/antigravity-plugin/latticelog-guard/`](examples/antigravity-plugin/latticelog-guard/).

## Core Guarantees

- **Zero third-party MoonBit dependencies**: `moon.mod` imports only `wehhew/latticelog@0.2.2` and `moonbitlang/core`.
- **Dual MCP protocol support**:
  - Modern stateless MCP `2026-07-28` (`server/discover` + `resultType: "complete"`, compatible with OpenSeek with zero downgrade).
  - Standard legacy MCP (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`).
- **Strict `stdout` purity**: single-line JSON-RPC 2.0 only; notifications stay silent; lines over `4 MiB` return `-32600`; invalid UTF-8 / JSON return `-32700`; diagnostics never leak to `stdout`.
- **Pure in-memory core decoupled from local scanning**: all pure tools perform zero filesystem or subprocess IO so they run identically inside zero-permission Wasm sandboxes.
- **Fork-isolated safety**: all checks, ingest transactions, and counterfactual `simulate_what_if` evaluations run on `Engine::fork()` copies so syntax errors, `E006` violations, `DivisionByZero`, or resource limits never contaminate parent sessions.

## Quick Start

```bash
# Run zero-install via moonx (once published to mooncakes.io)
moonx wehhew/latticelog_mcp@0.2.0

# Local build (Wasm & Native)
moon build --target wasm --release
moon build --target native --release

# Print version
moonrun _build/wasm/release/build/latticelog_mcp.wasm -- --version
_build/native/release/build/latticelog_mcp.exe --version
```

## MCP Tools & Resources

| Tool / Resource | Visibility | Pure In-Memory | Description |
| --- | :---: | :---: | --- |
| `load_policy` | model + app | Yes | Load a built-in preset (`workspace_guard` / `sbom_audit` / `rbac_audit`) or custom `.dl` program into a named session (max 16 LRU slots). |
| `ingest_json` | model + app | Yes | Atomically ingest facts via `rows` (object or positional array), `json_data` (+ optional `shred_rules`), or schema-less `doc_json`. |
| `check_action` *(UI)* | model + app | Yes | Evaluate against an isolated `fork()` copy; returns `decision`, violations, risk tags/scores, proof summary, and stats (`commit=true` to persist). |
| `explain_verdict` *(UI)* | model + app | Yes | Export BFS-pruned Proof DAG JSON (`max_nodes` default 64, cap 256) and concise causal text for a target tuple or all violations. |
| `simulate_what_if` *(UI)* | model + app | Yes | Counterfactual diff (`add_rows`, `ingest_json`, `retract_rows`, `retract_keys`) on a `fork()` with exact added/resolved violation diffs. |
| `scan_workspace` *(UI)* | model + app | No (read-only) | Single-hop read-only `git` + `moon.pkg` collector feeding `workspace_guard`; returns `isError: true` gracefully if restricted. |
| `open_guard_panel` *(UI)* | model + app | Yes | Open the LatticeLog Guard interactive UI (`aux_pane` + `global` entrypoints, works with `{}`). |
| `app_state` | **app only** | Yes | Internal live session & verdict snapshot fetched by the UI (hidden from model prompt). |
| `ui://latticelog/guard.html` | MCP resource | Yes | Self-contained `text/html;profile=mcp-app` UI bundle (`LATTICELOG_MCP_APP_HTML` hot-reload override supported). |

## Antigravity Plugin & OpenSeek Integration

- **Antigravity UI Plugin** (side-pane + global nav + inline Verdict/Proof cards): copy [`examples/antigravity-plugin/latticelog-guard/`](examples/antigravity-plugin/latticelog-guard/) into `~/.gemini/config/plugins/latticelog-guard/` (see its [README](examples/antigravity-plugin/latticelog-guard/README.md) for Windows & local binary testing).
- **OpenSeek Skill**: copy [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) into `~/.openseek/skills/`.

## Rebuilding the Embedded UI & Verification

```bash
# Rebuild ui_html_generated.mbt from ui/src/
(cd ui && npm install && npm run build && npm run check)

# Dual-target checks, unit tests, release builds, E2E parity, and packaging
moon check --target wasm --deny-warn
moon check --target native --deny-warn
moon test --target wasm
moon test --target native
moon build --target wasm --release
moon build --target native --release
python3 tests/test_mcp_e2e.py
moon package --list
```

## License

Apache-2.0

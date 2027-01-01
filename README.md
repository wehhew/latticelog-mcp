# `wehhew/latticelog_mcp` (`v0.3.0`)

**English** | [简体中文](README.zh-CN.md)

Zero-dependency Wasm/Native MCP neuro-symbolic guardrail server & interactive **MCP Apps (SEP-1865)** UI powered by [`wehhew/latticelog@0.3.0`](https://mooncakes.io/docs/wehhew/latticelog).

[![Live Playground](https://img.shields.io/badge/Playground-Agent_Workspace_Guard-0D9488)](https://wehhew.github.io/latticelog/playground/?preset=guard&lang=en)
[![mooncakes.io](https://img.shields.io/badge/mooncakes.io-wehhew%2Flatticelog__mcp%400.3.0-7B61FF)](https://mooncakes.io/docs/wehhew/latticelog_mcp)
[![Core Engine](https://img.shields.io/badge/Core_Engine-wehhew%2Flatticelog-2563EB)](https://github.com/wehhew/latticelog)
[![OpenSeek Benchmark](https://img.shields.io/badge/Benchmark-openseek--guard--bench-0EA5E9)](https://github.com/wehhew/openseek-guard-bench)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Try in browser (5 sec, zero install)**: [Live Browser Playground (EN)](https://wehhew.github.io/latticelog/playground/?lang=en) · [Agent Workspace Guard Preset](https://wehhew.github.io/latticelog/playground/?preset=guard&lang=en) (100% offline Lattice Datalog + SVG Proof DAG)
- **Package registry**: [`wehhew/latticelog_mcp@0.3.0`](https://mooncakes.io/docs/wehhew/latticelog_mcp) (`moonx wehhew/latticelog_mcp@0.3.0`, ~**103 ms** warm start, 0 stray `stdout` bytes); or build locally from source via `moon build` below
- **Ecosystem**: Core engine [`wehhew/latticelog@0.3.0`](https://github.com/wehhew/latticelog) · JS/TS SDK [`@latticelog/core@0.3.0`](https://www.npmjs.com/package/@latticelog/core) · [Ecosystem Overview](https://wehhew.github.io/latticelog/guides/07-ecosystem-overview/) · Host pre-hook benchmark [`wehhew/openseek-guard-bench`](https://github.com/wehhew/openseek-guard-bench)

![LatticeLog Guard v0.2.1 Carbon Graphite MCP App demo: SBOM DENY -> Pure-SVG Why-Provenance Proof DAG -> fork() What-If DENY to ALLOW with parent_isolated=true -> L3 audit_diff Post-Audit](docs/assets/guard-demo.gif)

*Captured from the compiled `v0.2.1` `latticelog_mcp` native binary serving `ui://latticelog/guard.html` (`1120×760`, Carbon Graphite Dark) under strict CSP (`default-src 'none'`, zero external requests): **`DENY`** (`CVE-2026-4242` + `GPL-3.0-only`) → pure-SVG **Why-Provenance Proof DAG** (`16` nodes) → `fork()` counterfactual **What-If `DENY → ALLOW`** while the parent session verdict remains **`DENY`** (`parent_isolated=true`) → live **`L3 Post-Audit` (`audit_diff`)** with `snap` revision and `Changed Paths`. Static snapshot: [`docs/assets/guard-whatif-diff.png`](docs/assets/guard-whatif-diff.png).*

> **Trust boundary**: `latticelog_mcp` exposes deterministic Lattice Datalog policy evaluation and an interactive SEP-1865 UI over MCP, operating by default as a **model/UI-invoked advisory audit and What-If layer** (it does not enforce non-bypassable tool interception unless invoked by a host policy gate). For **host-enforced `PreToolUse` approval hooks** embedding the `wehhew/latticelog` engine directly, see [`wehhew/openseek-guard-bench`](https://github.com/wehhew/openseek-guard-bench) and [OpenSeek RFC `#3394`](https://github.com/moonbitlang/openseek/issues/3394). Static prefix rules, OS sandboxes, and human/LLM intent review remain necessary complementary layers; `latticelog` supplies the deterministic relational multi-hop reasoning layer in between.

---

## 1-Minute Client Setup (4 Clients)

Three installation options are supported — **no MoonBit toolchain required** when using `npx` or a prebuilt GitHub Release binary:

| Method | Prerequisite | Notes |
| --- | --- | --- |
| **`npx -y @latticelog/mcp`** *(zero MoonBit install)* | Node.js >= 18 | Resolves the prebuilt native binary from platform `optionalDependencies` (`linux-x64`, `linux-arm64`, `darwin-arm64`, `win32-x64`) with zero postinstall network downloads. |
| **Prebuilt GitHub Release binary** | None | Download `latticelog-mcp-<platform>.tar.gz` / `.zip` + `SHA256SUMS.txt` from [GitHub Releases](https://github.com/wehhew/latticelog-mcp/releases) and point `"command"` to the binary path. |
| **`moonx wehhew/latticelog_mcp@0.3.0`** | [MoonBit CLI](https://www.moonbitlang.com/) | Runs the published `mooncakes.io` Wasm package via `moonx` (on Windows GUI apps that do not inherit user `PATH`, use `%USERPROFILE%\.moon\bin\moonx.exe`). |

> **Transport & UI Scope**: Communicates strictly over NDJSON stdio (single-line JSON-RPC 2.0, **never** `Content-Length` headers). **The interactive SEP-1865 UI panel (`ui://latticelog/guard.html`) targets SEP-1865 MCP Apps hosts and the Antigravity plugin (`examples/antigravity-plugin/`); OpenSeek (`2026-07-28`), Claude Desktop, and Cursor consume the MCP tools over standard NDJSON stdio.**

### 1. Claude Desktop (Standard NDJSON Stdio MCP Tools)

Add to `claude_desktop_config.json` (zero MoonBit install via `npx`; or use `"command": "moonx", "args": ["wehhew/latticelog_mcp@0.3.0"]` or a standalone GitHub Release binary path):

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

### 2. Cursor (Standard NDJSON Stdio MCP Tools)

Add to project `.cursor/mcp.json` or global `~/.cursor/mcp.json` (or swap for `moonx` / standalone Release binary):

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

### 3. Antigravity (Full Interactive SEP-1865 UI Panel + MCP Tools)

Copy [`examples/antigravity-plugin/latticelog-guard/`](examples/antigravity-plugin/latticelog-guard/) into your plugins directory to enable the left global navigation panel, side-pane `+` menu, and inline chat Verdict/Proof cards:

```bash
mkdir -p ~/.gemini/config/plugins
cp -R examples/antigravity-plugin/latticelog-guard ~/.gemini/config/plugins/latticelog-guard
```

*(Windows: copy to `%USERPROFILE%\.gemini\config\plugins\latticelog-guard\`; see the [plugin README](examples/antigravity-plugin/latticelog-guard/README.md) for local `v0.3.0` binary & hot-reload setup.)*

### 4. OpenSeek (Stateless MCP `2026-07-28` Stdio Tools, Zero Downgrade)

Copy [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) into `~/.openseek/skills/`:

```bash
mkdir -p ~/.openseek/skills
cp -R examples/openseek-skill/latticelog-guard ~/.openseek/skills/latticelog-guard
```

---

## What's New in `v0.2.1`

- **Carbon Graphite Dark & Swiss Editorial Light SEP-1865 UI + Pure-SVG Proof DAG (`ui://latticelog/guard.html`)**:
  - Redesigned single-file, zero-CDN, **zero-`innerHTML`** HTML bundle (`a067213`: **`341,949 B`** / **`333.9 KiB`** raw, **`93,021 B`** / **`90.8 KiB`** gzip-9) built with `@modelcontextprotocol/ext-apps` (enforcing strict `tsc --noEmit` + zero-drift check) and embedded in `ui_html_generated.mbt`.
  - Full unstripped `v0.2.1` (`a067213`) `moonc v1.0.0-rc3` `wasm --release` binary: **`latticelog_mcp.wasm`** **`1,845,573 B`** (**`1,802.3 KiB`** / **`1,845.6 KB`**) raw / **`557,444 B`** (**`544.4 KiB`**) gzip-9 *(Windows `zlib-ng`; prior `moonc v1.0.0-rc2` Ubuntu 24.04 native ELF benchmark baseline in `docs/PEP_INTEGRATION_GUIDE.md`: `3,756,632 B` raw / `1,324,145 B` gzip-9; compare bare `wehhew/latticelog` engine under `moonc v1.0.0-rc3 --release --strip` at **`473.5 KB` raw / `181.8 KB` gz9** `wasm-gc` & **`482.6 KB` raw / `199.4 KB` gz9** linear `wasm`)*.
  - Strict Antigravity CSP compliance (`default-src 'none'`, zero external scripts/styles/fonts, zero `localStorage`/`IndexedDB`), native host light/dark CSS variable inheritance (`>= 15.5:1` primary text contrast in both themes), zero gradients, hairline split panes, `tabular-nums` telemetry, and live `中 / EN` switching.
  - **Pure-SVG Layered Topological Proof DAG Viewer** (`SVG Graph | Tree | JSON` switcher, responsive Left-to-Right / Top-Down layout, drag-pan & wheel-zoom, `Fit` / `Focus` / `+` / `-`, all 6 `ProofNode` semantic types, causal-chain highlight, and clickable bottom Node Inspector with upstream jump buttons).
  - **`v0.2.1` Backend Telemetry & `audit_diff` Rendering**: topbar `v0.2.1` tag, color-coded `assurance_level` badge (`L1a Advisory` / `L1b Pre-Hook` / `L3 Post-Audit`), honest `TOCTOU: Host PEP` chip, `snapshot_rev` (`cached` / `rebuilt`) chip, `collect_us`, and `Changed Paths (L3 audit_diff)` chips alongside 1-click SBOM / RBAC / Workspace Guard demos, fork-isolated What-If diffs, and Custom `.dl` Rule Workbench (`E006` `^~~~` caret diagnostics).
  - Optional hot-reload override via `LATTICELOG_MCP_APP_HTML=/path/to/guard.html`.
- **Immutable Snapshot Guard & L3 `audit_diff` Post-Audit** *(see [`docs/PEP_INTEGRATION_GUIDE.md`](docs/PEP_INTEGRATION_GUIDE.md))*:
  - **Immutable Polyglot Manifest Snapshot Cache (`WorkspaceSnapshotCache`, LRU 8)**: tracks only manifest files across **MoonBit** (`moon.mod*`, `moon.pkg*`), **JS/TS** (`package.json`, `pnpm-workspace.yaml`), **Rust** (`Cargo.toml`), **Python** (`pyproject.toml`), **Go** (`go.mod`, `go.work`), and `.guard-policy.json` / `.guard-release.json` with configurable `refresh_mode` (`"auto"` | `"cached"` | `"force"`). Supports `.guard-policy.json` `ignore_manifest_dirs` allowlisting for intentional malformed test fixtures and declared package names in `public_release_pkgs`. Reuses parsed metadata on single-manifest edits and swaps in a fresh immutable base `Engine` atomically (fresh `v0.2.1` benchmarks on 409-package `moonbitlang/openseek` `f57abfd`: default **`auto`** P50 **`8.17 ms`** Native / **`14.90 ms`** Wasm with `0` workspace `openat`s; **`cached`** P50 **`1.64 ms`** Native / **`3.26 ms`** Wasm; 1-manifest incremental rebuild **`33.72 ms`** Native / **`54.04 ms`** Wasm; `+16 KB` Native RSS across 500 warm checks and `+1,372 KB` total across 720 mixed ops).
  - **Fail-Closed `corrupt_manifest` poison & `D16-3` manifest/credential boundaries**: syntax or DoS errors in any tracked MoonBit or polyglot manifest preserve `last_good_deps`, `last_good_declared_names`, and `last_good_release_pkgs` while injecting `DenyReason("corrupt_manifest", path)` with Proof DAGs. Polyglot manifests, `Dockerfile*`, and `.gitlab-ci.yml` allow `read_file` while hard-denying write/delete/`audit_diff` (`protected_file`); lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `go.sum`) stay writable; polyglot credentials (`.cargo/credentials*`, `.git-credentials`, `.yarnrc.yml`, `auth.toml`) hard-deny even on `read_file` (`secret_access`, including via symlinks).
  - **Demand-driven local collection & path hardening**: 0 `git` subprocesses on read-only ops; `<= 2` hardened single-path `git` subprocesses on destructive ops (never `.git/index` mtime caching); 32-hop full-path symlink rewrite catching intermediate directory symlinks, dangling escapes, and `ELOOP` cycles (`symlink_cycle`); strict user-path validation (`invalid_path_syntax` for NUL/control, NTFS ADS `:`, trailing `.`/space, DOS reserved names, Win 8.3 short names).
  - **L3 `audit_diff` tool & honest assurance contract**: force-refreshes manifests, defends even cold processes against deleted/emptied MoonBit or polyglot manifests via `deleted_manifest` / `unverified_manifest_change` and read-only `HEAD` recovery, and audits caller-supplied OverlayFS `changed_paths` (zero host `git`) or hardened `git status -z --ignored=matching` *(auto-git mode defaults to `include_ignored: true` + `skip_ignored_cache_dirs: true`, skipping verified non-symlink `_build/`, `.mooncakes/`, `node_modules/`, `target/`, `.venv/`, `venv/`, `vendor/`, `__pycache__/` caches while still auditing symlink-replaced cache dirs and ignored `.env` secrets/symlinks outside skipped caches; do not disable `include_ignored` when secret auditing is required, and pass `skip_ignored_cache_dirs: false` or explicit OverlayFS `changed_paths` for untrusted exhaustive auditing)*. `check_action`, `scan_workspace`, and `audit_diff` emit explicit `"assurance_level"` (`L1a_advisory_mcp` / `L1b_host_pre_hook` / `L3_post_audit`) and `"toctou_protected": false`.
- **MCP Resources & Antigravity Entrypoints**:
  - Declares `"capabilities": { "tools": {}, "resources": {} }`, serving `resources/list` and `resources/read` (`mimeType: "text/html;profile=mcp-app"`), attaching `_meta.ui.resourceUri` to `check_action`, `explain_verdict`, `simulate_what_if`, `scan_workspace`, `audit_diff`, and `open_guard_panel` (plus app-only `app_state`).

## Core Guarantees

- **Zero third-party MoonBit dependencies**: `moon.mod` imports only `wehhew/latticelog@0.2.2` and `moonbitlang/core` (the hardened TOML 1.1 parser core in `toml.mbt` is an MIT-ported subset of `yuxuan-fan/moonmark`; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- **Dual MCP protocol support**:
  - Modern stateless MCP `2026-07-28` (`server/discover` + `resultType: "complete"`, compatible with OpenSeek with zero downgrade).
  - Standard legacy MCP (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`).
- **Strict `stdout` purity**: single-line JSON-RPC 2.0 only; notifications stay silent; lines over `4 MiB` return `-32600`; invalid UTF-8 / JSON return `-32700`; diagnostics never leak to `stdout`.
- **Pure in-memory core decoupled from local scanning**: Datalog kernel evaluation performs zero filesystem or subprocess IO (native `M4` RBAC `0.61 ms`, `M2` 5,000× What-If P50 `1.27 ms` in [`STRESS_REPORT_v020.md`](results/stress_v020/STRESS_REPORT_v020.md)); optional read-only `scan_workspace` and `audit_diff` degrade gracefully inside zero-permission Wasm sandboxes.
- **Fork-isolated safety**: all checks, ingest transactions, and counterfactual `simulate_what_if` evaluations run on `Engine::fork()` copies so syntax errors, `E006` violations, `DivisionByZero`, or resource limits never contaminate parent sessions.

## Quick Start (CLI & Local Build)

```bash
# Zero-MoonBit-install execution via npm (prebuilt native binary)
npx -y @latticelog/mcp --version

# Zero-install execution of the live release from mooncakes.io (requires MoonBit CLI)
moonx wehhew/latticelog_mcp@0.2.2

# Local build from source (Wasm & Native)
moon build --target wasm --release
moon build --target native --release

# Stage, npm pack, and smoke-test @latticelog/mcp locally (without moon/moonx on PATH)
node scripts/package_npm_mcp.mjs \
  --current-binary _build/native/release/build/latticelog_mcp.exe \
  --pack --smoke

# Built-in L1b PreToolUse hook & L3 post-diff CLI gates (see examples/claude-settings.json & examples/cursor-hooks.json)
latticelog-mcp --hook claude < pre_tool_event.json
latticelog-mcp --hook cursor < before_shell_event.json
latticelog-mcp --hook antigravity < agy_event.json
latticelog-mcp --audit-diff --workspace . --json  # exit: 0=allow, 2=deny, 3=escalate, 1=error

# Print version / CLI help
moonrun _build/wasm/release/build/latticelog_mcp.wasm -- --version
_build/native/release/build/latticelog_mcp.exe --help
```

## MCP Tools & Resources (9 Tools + 1 UI Resource)

| Tool / Resource | Visibility | Pure In-Memory | Description |
| --- | :---: | :---: | --- |
| `load_policy` | model + app | Yes | Load a built-in preset (`workspace_guard` / `sbom_audit` / `rbac_audit`) or custom `.dl` program into a named session (max 16 LRU slots). |
| `ingest_json` | model + app | Yes | Atomically ingest facts via `rows` (object or positional array), `json_data` (+ optional `shred_rules`), or schema-less `doc_json`. |
| `check_action` *(UI)* | model + app | Yes | Evaluate against an isolated `fork()` copy; returns `decision`, violations, risk tags/scores, `assurance_level`, `toctou_protected=false`, proof summary, and stats (`commit=true` to persist). |
| `explain_verdict` *(UI)* | model + app | Yes | Export BFS-pruned Proof DAG JSON (`max_nodes` default 64, cap 256) and concise causal text for a target tuple or all violations. |
| `simulate_what_if` *(UI)* | model + app | Yes | Counterfactual diff (`add_rows`, `ingest_json`, `retract_rows`, `retract_keys`) on a `fork()` with exact added/resolved violation diffs. |
| `scan_workspace` *(UI)* | model + app | No (read-only) | Immutable manifest-snapshot + demand-driven local collector (`refresh_mode: auto\|cached\|force`, 0 `git` on reads, Fail-Closed `corrupt_manifest`) feeding `workspace_guard`. |
| `audit_diff` *(UI)* | model + app | No (read-only) | L3 post-execution diff gate: force-refreshes manifests and audits explicit OverlayFS `changed_paths` or hardened `git status -z --ignored=matching` *(git mode defaults to `include_ignored: true` + `skip_ignored_cache_dirs: true`, skipping verified non-symlink caches while still auditing ignored `.env`/symlinks outside skipped caches; pass `skip_ignored_cache_dirs: false` or OverlayFS `changed_paths` for exhaustive cache auditing)*, returning deterministic Proof DAGs. |
| `open_guard_panel` *(UI)* | model + app | Yes | Open the LatticeLog Guard interactive UI (`aux_pane` + `global` entrypoints, works with `{}`). |
| `app_state` | **app only** | Yes | Internal live session & verdict snapshot fetched by the UI (hidden from model prompt). |
| `ui://latticelog/guard.html` | MCP resource | Yes | Self-contained `text/html;profile=mcp-app` UI bundle (`LATTICELOG_MCP_APP_HTML` hot-reload override supported). |

## Rebuilding the Embedded UI & Verification

```bash
# Rebuild ui_html_generated.mbt from ui/src/
(cd ui && npm ci && npm run build && npm run check)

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

Architecture & host enforcement guide (L1a / L1b / L2 / L3 & real `moonbitlang/openseek` benchmarks): [`docs/PEP_INTEGRATION_GUIDE.md`](docs/PEP_INTEGRATION_GUIDE.md).
Archival stress report (`M1`–`M7`): [`results/stress_v020/STRESS_REPORT_v020.md`](results/stress_v020/STRESS_REPORT_v020.md).

## License

Apache-2.0

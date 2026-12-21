# `wehhew/latticelog_mcp`

Zero-dependency Wasm/Native MCP neuro-symbolic guardrail server powered by [`wehhew/latticelog@0.2.2`](https://mooncakes.io/docs/wehhew/latticelog).

Designed for zero-install execution via `moonx wehhew/latticelog_mcp` over NDJSON stdio (newline-delimited single-line JSON-RPC 2.0, **never** `Content-Length` headers).

## Features

- **Zero third-party dependencies**: imports only `wehhew/latticelog@0.2.2` and `moonbitlang/core`.
- **Dual MCP protocol support**:
  - Modern stateless MCP `2026-07-28` (`server/discover` + `resultType: "complete"`, compatible with OpenSeek with zero downgrade).
  - Standard legacy MCP (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`).
- **Strict `stdout` purity**: single-line JSON-RPC 2.0 only; notifications stay silent; lines over `4 MiB` return `-32600`; invalid UTF-8 / JSON return `-32700`; diagnostics never leak to `stdout`.
- **Pure in-memory core decoupled from local scanning**: tools 1–5 perform zero filesystem or subprocess IO so they run identically inside zero-permission Wasm sandboxes.
- **Fork-isolated safety**: all checks, ingest transactions, and counterfactual `simulate_what_if` evaluations run on `Engine::fork()` copies so rule syntax errors, `E006` violations, `DivisionByZero`, or resource limits never contaminate parent sessions.
- **3 built-in policy presets**:
  - `workspace_guard`: demand-driven reverse transitive closure (`TouchedPkgReach`, `TouchedLinkReach`) reducing Scale-500 proof nodes by ~124× vs full-graph closure.
  - `sbom_audit`: CycloneDX SBOM supply-chain license conflict (`SetUnion`) & vulnerability impact (`Min<Int>` `ProdDepth`, VEX exemptions).
  - `rbac_audit`: multi-hop role inheritance and explicit-deny auditing.

## Quick Start

```bash
# Run zero-install via moonx (once published to mooncakes.io)
moonx wehhew/latticelog_mcp

# Local build (Wasm & Native)
moon build --target wasm --release
moon build --target native --release

# Print version
moonrun _build/wasm/release/build/latticelog_mcp.wasm --version
_build/native/release/build/latticelog_mcp.exe --version
```

## MCP Tools

| Tool | Pure In-Memory | Description |
| --- | :---: | --- |
| `load_policy` | Yes | Load a built-in preset (`workspace_guard` / `sbom_audit` / `rbac_audit`) or custom `.dl` program into a named session (max 16 LRU slots). |
| `ingest_json` | Yes | Atomically ingest facts via `rows` (object or positional array), `json_data` (+ optional `shred_rules`), or schema-less `doc_json`. |
| `check_action` | Yes | Evaluate against an isolated `fork()` copy; returns `decision`, violations, risk tags/scores, proof summary, and stats (`commit=true` to persist). |
| `explain_verdict` | Yes | Export BFS-pruned Proof DAG JSON (`max_nodes` default 64, cap 256) and concise causal text for a target tuple or all violations. |
| `simulate_what_if` | Yes | Counterfactual diff (`add_rows`, `ingest_json`, `retract_rows`, `retract_keys`) on a `fork()` with exact added/resolved violation diffs. |
| `scan_workspace` | No (read-only) | Single-hop read-only `git` + `moon.pkg` collector feeding `workspace_guard`; returns `isError: true` gracefully if restricted. |

## OpenSeek Integration

Copy [`examples/openseek-skill/latticelog-guard/`](examples/openseek-skill/latticelog-guard/) into `~/.openseek/skills/` to register the `latticelog-guard` MCP skill.

## Verification

```bash
moon check --target wasm --deny-warn
moon check --target native --deny-warn
moon test --target wasm
moon test --target native
python3 tests/test_mcp_e2e.py
```

## License

Apache-2.0

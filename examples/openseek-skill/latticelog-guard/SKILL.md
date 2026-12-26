---
name: latticelog-guard
description: Neuro-symbolic policy, SBOM supply-chain, RBAC, and workspace safety guardrail powered by wehhew/latticelog.
---

# LatticeLog Guardrail Skill

Use the `latticelog-guard` MCP server to run deterministic, explainable, fork-isolated policy checks before risky actions.

## Workflow

1. **Load policy**: call `load_policy` with `preset: "workspace_guard" | "sbom_audit" | "rbac_audit"` or a custom `program`.
2. **Ingest facts**: call `ingest_json` with `rows`, structured `json_data` (auto-shredded for presets), or `doc_json`.
3. **Evaluate safely**: call `check_action` (runs on an isolated `fork()` unless `commit: true`).
4. **Explain**: call `explain_verdict` to inspect pruned Proof DAG JSON and concise causal chains.
5. **Counterfactual diff**: call `simulate_what_if` to test exemptions, additions, or retractions without mutating the parent session.
6. **Workspace pre-review**: call `scan_workspace` for read-only workspace analysis backed by the immutable manifest snapshot cache (`moon.mod` / `moon.pkg` / `.guard-policy.json`, multi-hop symlink & package-dependency reachability, configurable `refresh_mode: "auto" | "cached" | "force"`; tools 1-5 remain pure in-memory and work in zero-permission Wasm sandboxes).
7. **Post-execution diff gate (L3)**: call `audit_diff` after shell/build/test execution to force-refresh manifests and audit explicit OverlayFS `changed_paths` (zero host `git`) or hardened `git status -z` with default `include_ignored: true` + `skip_ignored_cache_dirs: true` (skips verified non-symlink `_build/`, `.mooncakes/`, `node_modules/`, `target/`, `.venv/`, `venv/`, `vendor/`, `__pycache__/` caches while still auditing symlink-replaced cache dirs and `.gitignore`d `.env` secrets/symlinks outside skipped caches; avoid `include_ignored: false` when secret auditing is required, and pass `skip_ignored_cache_dirs: false` or OverlayFS `changed_paths` for untrusted exhaustive auditing).

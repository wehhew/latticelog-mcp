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
6. **Workspace pre-review**: call `scan_workspace` for read-only single-hop `git` + `moon.pkg` analysis (tools 1-5 remain pure in-memory and work in zero-permission Wasm sandboxes).

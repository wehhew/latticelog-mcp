---
name: latticelog-guard
description: Deterministic neuro-symbolic policy, SBOM supply-chain, RBAC, and workspace safety guardrail with interactive Verdict, Proof DAG, and What-If UI.
---

# LatticeLog Guard

Use the `latticelog-guard` MCP server whenever auditing dependencies (SBOM / licenses / CVEs), checking RBAC permissions, validating custom Datalog rules, or pre-reviewing risky workspace edits/deletions.

## When to Invoke

- **Interactive inspection / side-pane console**: call `open_guard_panel` (with `{}` or `{ "preset": "sbom_audit" | "rbac_audit" | "workspace_guard" }`) to surface the interactive Verdict, Proof DAG, and What-If console.
- **Dependency & SBOM audits**: call `load_policy(preset="sbom_audit")` -> `ingest_json(json_data=<CycloneDX>)` -> `check_action` -> `explain_verdict` -> `simulate_what_if` (e.g. test `VexExempt` or license replacement on a fork without mutating the session).
- **Access-control / RBAC audits**: call `load_policy(preset="rbac_audit")` -> `ingest_json` -> `check_action` -> `simulate_what_if`.
- **Workspace deletion / write safety checks**: call `scan_workspace(workspace_dir=..., request=...)` for read-only single-hop `git` + `moon.pkg` blast-radius evaluation.
- **Custom neuro-symbolic policies**: call `load_policy(program="...")`; if compilation fails, inspect the formatted `^~~~` diagnostic and hint.

## Invariants

- All evaluations and counterfactual `simulate_what_if` checks execute on isolated `Engine::fork()` copies; failing rules never contaminate parent sessions.
- Prefer showing `explain_verdict` causal chains rather than guessing why a policy denied or allowed an action.

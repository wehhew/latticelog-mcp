# PEP Integration Guide (`wehhew/latticelog_mcp`)

This guide defines the exact boundary between the **Policy Decision Point (PDP)** provided by `wehhew/latticelog` / `wehhew/latticelog_mcp` and the **Policy Enforcement Point (PEP)** that an agent host or operating system must implement.

---

## 1. PDP vs. PEP Responsibility Split

| Layer | Component | What It Guarantees | What It Does **Not** Guarantee |
| :--- | :--- | :--- | :--- |
| **PDP** | `wehhew/latticelog` + `latticelog_mcp` | Deterministic multi-hop Lattice Datalog verdicts (`deny` / `escalate` / `allow`), Why-Provenance Proof DAGs, immutable manifest snapshot caching, Fail-Closed `corrupt_manifest` poison semantics, full-path symlink/cycle/path-syntax detection, and L3 post-execution diff auditing (`audit_diff`). | Non-bypassable interception when run only as an advisory MCP tool; kernel-level TOCTOU immunity; OS process/network isolation; secret redaction from shell environments. |
| **PEP** | Host runtime / OS sandbox | Mandatory invocation before tool execution (`PreToolUse`), FD-pinned file IO (`O_NOFOLLOW` / `openat2`), container/OverlayFS sandboxing for shell execution, secret stripping, egress blocking, and allowlisted copy-back after `audit_diff`. | Relational multi-hop dependency graph inference, symlink-chain reachability, or human-auditable Proof DAGs. |

Every `check_action`, `scan_workspace`, and `audit_diff` response explicitly emits honest contract fields in `structuredContent`:

- `"assurance_level"`:
  - `"L1a_advisory_mcp"` (default when `enforcement_context` is omitted or `"mcp"`) — model/UI-invoked advisory check.
  - `"L1b_host_pre_hook"` (when `enforcement_context: "pre_hook"`) — synchronous host `PreToolUse` approval hook.
  - `"L3_post_audit"` (when `enforcement_context: "l3_post_audit"`) — host post-execution diff gate after isolated container exit.
- `"toctou_protected"`: **`false`** — always declared honestly because a pure user-space path PDP cannot independently eliminate kernel TOCTOU race windows.
- `"snapshot_rev"` (integer) and `"snapshot_cache_hit"` (boolean) on `scan_workspace` and `audit_diff`.

---

## 2. Tiered Assurance Matrix (L1a / L1b / L2 / L3)

| Level | Deployment Pattern | Interception | TOCTOU / Symlink Race Defense | Shell / Subprocess Coverage | Residual Risks & Honest Limits |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **L1a** | Standard MCP server (`claude_desktop_config.json`, Cursor, Antigravity UI) | Advisory (model or user chooses to call) | None (`toctou_protected: false`) | Static command/path inspection only | Uncooperative model can bypass; best suited for audit, What-If simulation, and interactive review. |
| **L1b** | Host synchronous `PreToolUse` hook calling `scan_workspace(..., enforcement_context="pre_hook")` | Mandatory before tool dispatch | User-space path check before dispatch (`toctou_protected: false`) | Static command/flag/target inspection | Vulnerable to concurrent filesystem races (TOCTOU) or obfuscated shell scripts that mutate paths at runtime. |
| **L2** | Host **FD-pinned file-tool PEP** consulting `latticelog` PDP | Mandatory for structured file tools (`read`/`write`/`delete`/`rename`) | **Read side**: pin workspace root FD, traverse component-by-component with `openat(..., O_NOFOLLOW \| O_CLOEXEC)` / `openat2(..., RESOLVE_BENEATH)`, and reject any resolved `(st_dev, st_ino)` matching an in-workspace sensitive inode table (blocking in-workspace hardlinks to `.env` / `secrets/*`).<br>**Write side**: `O_NOFOLLOW` traversal to parent dir FD, write sibling temp file preserving mode/`+x` bits, `fsync`, and atomic `renameat`. | Structured file tools only (not arbitrary shell commands) | **Honest L2 limitation**: FD-pinning does **not** defend against **pre-existing hardlinks pointing to files outside the workspace** (created prior to agent execution) or arbitrary shell commands spawning child processes. |
| **L3** | **Isolated Container / OverlayFS + `audit_diff` Post-Audit Gate** | Mandatory for arbitrary shell, build, and test execution | Host runs command in an isolated workspace copy or OverlayFS (`lowerdir` read-only repo, `upperdir` writable scratch) with **secrets stripped before mount** and **egress network disabled**. On exit, host feeds exact `upperdir` paths to `audit_diff(workspace_dir, changed_paths=[...], enforcement_context="l3_post_audit")` and performs allowlisted copy-back only when zero policy redlines fire. | Full arbitrary shell & toolchain coverage | Post-execution gate cannot prevent compute/CPU abuse inside the container without cgroup/timeout limits; host must enforce container resource quotas and strict copy-back (rejecting symlinks/special files during merge). |

---

## 3. Immutable Snapshot Cache & Fail-Closed Guarantees

`scan_workspace` and `audit_diff` share an in-memory LRU `WorkspaceSnapshotCache` (max 8 workspaces, keyed by canonical workspace path):

1. **Manifest-only tracking**: Discovers and hashes only `moon.mod`, `moon.mod.json`, `moon.pkg`, `moon.pkg.json`, `.guard-policy.json`, and `.guard-release.json` (never follows symlinked directories; never enumerates ordinary `.mbt` source files).
2. **No `O(V^2)` precomputation**: Each snapshot preloads only static EDB facts (`PkgDep`, `PublicReleasePkg`, `ManifestParseError`) into a fresh `@latticelog.Engine` with `enable_provenance=true`, preserving demand-driven `TouchedPkg` -> `TouchedPkgReach` evaluation.
3. **Immutable rebuilds (zero `ValTable` leakage)**: Whenever any tracked manifest is added, removed, or edited, a brand-new base `Engine` is constructed and atomically swapped in while the old base is dropped (avoiding long-lived `retract` reference-count bugs and monotonic `string_bytes` growth). Snapshots are `deny_only`-independent (`PolicyMode` is injected per forked request so toggling `deny_only` never thrashes the cache). Manifests are verified with `@fs.kind(..., follow_symlink=false) is Regular` before reading so symlinked/FIFO manifests fail closed as `corrupt_manifest` without ever opening them.
4. **Fail-Closed `corrupt_manifest` poison & L3 pre-execution union**:
   - If a manifest (`moon.pkg`, `moon.mod`, `.guard-policy.json`, or `.guard-release.json`) has syntax/parse errors or is non-regular, the cache **preserves `last_good_deps` and `last_good_release_pkgs`** (so corrupting a `moon.pkg` cannot sever dependency chains to bypass `transitive_release_impact`) **and** injects `ManifestParseError(pkg_dir, path)` -> `DenyReason("corrupt_manifest", path)` with a Proof DAG.
   - During `audit_diff`, the engine unions the pre-execution cached `PkgDep`/`PublicReleasePkg`/`pkg_by_dir` facts with the freshly rescanned workspace so deleting or emptying `moon.pkg`/`.guard-policy.json` inside an L3 container cannot hide blast-radius violations on modified/deleted package files.
   - `.guard-policy.json`, `.guard-release.json`, `moon.mod`, `moon.mod.json`, `.git`, and `.github/workflows` are protected case-insensitively (`protected_file`).
5. **Demand-driven local hot path**:
   - **Read-only ops (`read`, `grep`, `ls`, etc.)**: **0 `git` subprocesses**.
   - **Destructive ops (`delete`, `write`, `mv`, `cp`)**: runs hardened single-path `git --no-optional-locks --literal-pathspecs -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.quotepath=false -c core.attributesFile=/dev/null ... status --porcelain=v1 -z --ignored=matching -uall -- <target>` (with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LITERAL_PATHSPECS=1`) **only** when static redlines have not already fired. Never caches dirty status using `.git/index` mtime (which misses unstaged working-tree edits).
   - **Dynamic `O(depth)` `FileInPkg`**: computed per target path (including exact package directory targets like `rm -r core`) and canonical symlink target via longest-prefix lookup in `pkg_by_dir` (skipping `*_test.mbt` / `*_wbtest.mbt`; mapping rootless non-protected files to `"<repo-root>"`).
   - **Strict left-to-right POSIX symlink expansion (32-hop cap)**: resolves every path segment left-to-right **before** collapsing `segment/..` (catching both `docs/escape/../passwd` and symlink chains `docs/bait -> escape/../passwd`), rewrites intermediate directory symlinks (`docs/latest/.env.prod` where `docs/latest -> ../secrets`) into explicit `SymlinkEdge`s, catches dangling escapes and symlink cycles (`SymlinkCycle` / `ELOOP`), and validates user-input path syntax (`invalid_path_syntax` for NUL/control chars, NTFS ADS `:`, trailing `.`/space, DOS reserved device names, high-risk Windows 8.3 short names) while permitting valid `..` inside in-workspace relative symlink targets.

### Choosing `refresh_mode` on `scan_workspace`

- `"auto"` *(default)*: verifies tracked manifest raw-byte FNV-1a fingerprints, root manifests, and `O(depth)` ancestor directories of current request targets (detecting in-place edits and newly created target-ancestor manifests even under coarse mtime). Newly created manifests in *unrelated* subdirectories require `"force"` or `audit_diff`.
- `"cached"`: reuses the in-memory snapshot with zero manifest reads (sub-millisecond Native / ~1.7 ms Wasm). Best when the host explicitly invalidates with `"force"` or `audit_diff` after mutating steps.
- `"force"`: unconditionally rescans the manifest tree and rebuilds a fresh immutable snapshot (`snapshot_rev += 1`). `audit_diff` always forces a snapshot refresh.

---

## 4. L3 `audit_diff` Integration Recipe

### Recommended Pattern: OverlayFS `upperdir` -> `changed_paths` (Zero Host `git`)

When the host runs an agent shell command in an OverlayFS container:

1. Extract relative paths from the container's `upperdir` (including whiteouts / created symlinks).
2. Call `audit_diff` with explicit `changed_paths` so the host never parses untrusted `.git` state inside the container:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "method": "tools/call",
  "params": {
    "name": "audit_diff",
    "arguments": {
      "session": "l3_gate",
      "workspace_dir": "/path/to/staged_workspace",
      "changed_paths": ["core/lib.mbt", "docs/new_link"],
      "deny_only": true,
      "enforcement_context": "l3_post_audit"
    }
  }
}
```

3. Inspect `structuredContent.decision` and `structuredContent.deny_reasons`:
   - If `decision == "deny"`, discard the container `upperdir` and attach `structuredContent.proofs` (or call `explain_verdict`) to the audit log.
   - If `decision != "deny"`, perform allowlisted copy-back from `upperdir` to the host workspace (rejecting symlinks/device nodes/hardlinks during copy-back).

### Fallback Pattern: Hardened Auto-Git Diff (`--ignored=matching`)

If `changed_paths` is omitted, `audit_diff` runs hardened `git status --porcelain=v1 -z -uall` (plus `--ignored=matching` by default via `include_ignored: true`, recursively expanding git-collapsed `!! ignored_dir/` entries with fail-closed `audit_diff_truncated` guards if any ignored directory exceeds the per-dir `512` or total `2048` cap). Callers can pass a host-trusted `git_dir` override to avoid untrusted `.git` indirection.

> **Git trust-boundary note**: While `latticelog_mcp` disables `core.fsmonitor`, `core.hooksPath`, `core.attributesFile`, external diff, LFS filters, and system/global config, `git status` still reads repo-local `.git/config` for arbitrary custom filter names. For untrusted repositories or post-container L3 gates where the agent could modify `.git/config`, hosts **must** use the OverlayFS `changed_paths` pattern above (zero host `git` invocation) and must **never** allow an untrusted MCP caller to control `git_dir`.

---

## 5. Real Measured Benchmarks (`moonbitlang/openseek`)

Measured directly on Ubuntu 24.04 Linux against a real shallow clone of [`moonbitlang/openseek`](https://github.com/moonbitlang/openseek) (**409 `moon.pkg`**, **20 `moon.mod`**, **4,951 files**; **0 false-positive `corrupt_manifest`** across all 429 manifests) using release binaries built with `moonc v1.0.0-rc2` (`latticelog_mcp.exe`: `3,515.5 KB` raw / `1,243.9 KB` gz; `latticelog_mcp.wasm` unstripped with embedded `299.3 KB` UI HTML: `1,826.1 KB` raw / `576.7 KB` gz; compare bare `wehhew/latticelog` `wasm-gc --release --strip` at `473.9 KB` raw / `182.2 KB` gz):

| Operation (`moonbitlang/openseek`, 409 pkgs / 4,951 files) | Release Native (`latticelog_mcp.exe`) | Release Wasm (`moonrun`) | Notes |
| :--- | :---: | :---: | :--- |
| **Cold `scan_workspace` (read)** | **154.50 ms** wall (`150.97 ms` collect / `0.39 ms` eval) | **414.62 ms** wall (`327.33 ms` collect / `11.69 ms` eval) | `1,788` facts, `1,791` proof nodes, `snapshot_rev=1`, `cache_hit=false` |
| **Warm `scan_workspace` (`read`, `refresh_mode="auto"`, 50 runs)** | **P50 59.88 ms** / P95 66.87 ms (`58.78 ms` collect / `0.42 ms` eval; **2.58×** vs cold) | **P50 82.11 ms** / P95 90.97 ms (`80.14 ms` collect / `0.90 ms` eval; **5.05×** vs cold) | Content-hashes all 429 manifests via raw `@fs.read_binary`; 0 `git` spawns |
| **Warm `scan_workspace` (`read`, `refresh_mode="cached"`, 50 runs)** | **P50 0.81 ms** / P95 1.04 ms (`0.25 ms` collect / `0.26 ms` eval; **191.2×** vs cold) | **P50 1.66 ms** / P95 2.30 ms (`0.49 ms` collect / `0.60 ms` eval; **249.6×** vs cold) | In-memory snapshot reuse + `fork()` + demand-driven eval |
| **Warm `scan_workspace` (`delete`, `auto` + single-path git, 10 runs)** | **P50 73.82 ms** (`72.66 ms` collect / `0.49 ms` eval) | **P50 94.72 ms** (`92.72 ms` collect / `0.98 ms` eval) | Hardened single-path `git status -z` adds ~13–14 ms on top of `auto`; returns `deny` on `agent/agent.mbt` |
| **Warm `scan_workspace` (`write`, `auto` + single-path git, 10 runs)** | **P50 70.08 ms** (`69.11 ms` collect / `0.47 ms` eval) | **P50 91.36 ms** (`89.40 ms` collect / `0.84 ms` eval) | Hardened single-path `git status -z` + single-path hot-commit check |
| **1-manifest edit auto-rebuild (`agent/moon.pkg`)** | **184.69 ms** (`183.60 ms` collect / `0.38 ms` eval) | **281.88 ms** (`279.80 ms` collect / `0.78 ms` eval) | Detects content change automatically; `snapshot_rev: 1 -> 2`, `cache_hit=false` |
| **`audit_diff` (explicit `changed_paths`, 2 paths incl. `/etc/passwd` symlink)** | **171.84 ms** (`170.65 ms` collect / `0.45 ms` eval) | **275.70 ms** (`271.59 ms` collect / `1.39 ms` eval) | Force-refreshes manifests; `deny` (`symlink_workspace_escape`), `1,820` proof nodes |
| **`audit_diff` (auto-git `--ignored=matching`, 2 changed paths)** | **320.27 ms** (`316.43 ms` collect / `0.77 ms` eval) | **400.27 ms** (`397.04 ms` collect / `1.10 ms` eval) | Force-refreshes manifests + hardened `git status -z`; `deny`, `1,820` proof nodes |
| **Long-lived RSS stability (500× Warm `auto` `scan_workspace`)** | **#50: 6,972 KB / #250: 6,972 KB / #500: 6,972 KB** (**0 KB growth**; P50 `60.24 ms`) | **#50: 49,576 KB / #250: 49,624 KB / #500: 49,756 KB** (**+180 KB / +0.36%**; P50 `79.77 ms`) | Zero `ValTable` leakage across 500 consecutive `fork()` evaluations |

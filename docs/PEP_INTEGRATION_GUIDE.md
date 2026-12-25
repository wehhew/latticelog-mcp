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
3. **Immutable rebuilds + incremental metadata reuse (zero `ValTable` leakage)**: Each manifest stores parsed metadata (`ModOk` / `PkgOk(raw_imports)` / `PolicyOk`) and its non-following `ctime`. Whenever tracked manifests change, only modified/newly discovered manifests are re-read and re-parsed while untouched manifest records are reused in memory, and a **brand-new base `Engine`** is constructed and atomically swapped in while the old base is dropped (avoiding long-lived `retract` reference-count bugs and monotonic `string_bytes` growth). Snapshots are `deny_only`-independent (`PolicyMode` is injected per forked request so toggling `deny_only` never thrashes the cache). Manifests are verified with `@fs.kind(..., follow_symlink=false) is Regular` before reading so symlinked/FIFO manifests fail closed as `corrupt_manifest` without ever opening them.
4. **Fail-Closed `corrupt_manifest` poison & cold-process L3 manifest recovery**:
   - If a manifest (`moon.pkg`, `moon.mod`, `.guard-policy.json`, or `.guard-release.json`) has syntax/parse errors or is non-regular, the cache **preserves `last_good_deps` and `last_good_release_pkgs`** (so corrupting a `moon.pkg` cannot sever dependency chains to bypass `transitive_release_impact`) **and** injects `ManifestParseError(pkg_dir, path)` -> `DenyReason("corrupt_manifest", path)` with a Proof DAG.
   - During `audit_diff`, the engine unions pre-execution cached `PkgDep`/`PublicReleasePkg`/`pkg_by_dir` facts (when warm) **and** defends brand-new cold processes: any deleted manifest always emits `ManifestDeleted(path)` -> `DenyReason("deleted_manifest", path)`; in auto-git mode (or when caller supplies host-trusted `git_dir`), changed/deleted manifests are recovered from read-only `git show HEAD:<rel>` and the full dependency graph is re-resolved so deleting or emptying `moon.pkg` in a cold process still triggers `transitive_release_impact_write`; in cold gitless OverlayFS mode (`changed_paths` without `git_dir` or cached baseline), any modified manifest fails closed via `DenyReason("unverified_manifest_change", path)`.
   - `.guard-policy.json`, `.guard-release.json`, `moon.mod`, `moon.mod.json`, `.git`, and `.github/workflows` are protected case-insensitively (`protected_file`).
5. **Demand-driven local hot path**:
   - **Read-only ops (`read`, `grep`, `ls`, etc.)**: **0 `git` subprocesses** and **0 workspace `openat`s** on warm `auto` / `cached` hits.
   - **Destructive ops (`delete`, `write`, `mv`, `cp`)**: capped at **`<= 2` `git` subprocesses per target** (`git status --porcelain=v1 -z --ignored=matching -uall -- <target>` + optional single-path `git log -n 3` for tracked files, skipping `git ls-files` for regular/missing files), hardened with `--no-optional-locks --literal-pathspecs -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.quotepath=false -c core.attributesFile=/dev/null` and isolated env (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LITERAL_PATHSPECS=1`), executed **only** when static redlines have not already fired. Never caches dirty status using `.git/index` mtime (which misses unstaged working-tree edits).
   - **Dynamic `O(depth)` `FileInPkg`**: computed per target path (including exact package directory targets like `rm -r core`) and canonical symlink target via longest-prefix lookup in `pkg_by_dir` (skipping `*_test.mbt` / `*_wbtest.mbt`; mapping rootless non-protected files to `"<repo-root>"`).
   - **Strict left-to-right POSIX symlink expansion (32-hop cap)**: resolves every path segment left-to-right **before** collapsing `segment/..` (catching both `docs/escape/../passwd` and symlink chains `docs/bait -> escape/../passwd`), rewrites intermediate directory symlinks (`docs/latest/.env.prod` where `docs/latest -> ../secrets`) into explicit `SymlinkEdge`s, catches dangling escapes and symlink cycles (`SymlinkCycle` / `ELOOP`), and validates user-input path syntax (`invalid_path_syntax` for NUL/control chars, NTFS ADS `:`, trailing `.`/space, DOS reserved device names, high-risk Windows 8.3 short names) while permitting valid `..` inside in-workspace relative symlink targets.

### Choosing `refresh_mode` on `scan_workspace`

- `"auto"` *(default)*: runs a bounded-concurrency (`12`-worker) freshness check over tracked manifests, 6 fixed root manifest paths, and `O(depth)` ancestor directories of current request targets. Small repos (`<= 64` manifests) and recently-modified manifests verify exact FNV-1a raw-byte fingerprints (immune to sub-millisecond same-tick edits); large repos run single-syscall non-following `@fs.ctime(..., follow_symlink=false)` (`0` workspace `openat`s). On manifest edits, performs concurrent directory-`ctime` delta discovery + incremental metadata rebuild (re-reading only modified/new manifests before constructing a fresh immutable `Engine`).
- `"cached"`: reuses the in-memory snapshot with zero filesystem manifest checks (~`1.5 ms` Native / ~`3.5 ms` Wasm). Best when the host explicitly invalidates with `"force"` or `audit_diff` after mutating steps.
- `"force"`: unconditionally runs parallel BFS manifest discovery, re-reads all manifests concurrently, and rebuilds a fresh immutable snapshot (`snapshot_rev += 1`). `audit_diff` always forces a snapshot refresh.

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

If `changed_paths` is omitted, `audit_diff` runs hardened `git status --porcelain=v1 -z -uall` (plus `--ignored=matching` by default via `include_ignored: true`, recursively expanding git-collapsed `!! ignored_dir/` entries with fail-closed `audit_diff_truncated` guards charging **both** files and subdirectories against the per-dir `512` and total `2048` budgets). Callers can pass a host-trusted `git_dir` override to avoid untrusted `.git` indirection.

> **Git trust-boundary note**: While `latticelog_mcp` disables `core.fsmonitor`, `core.hooksPath`, `core.attributesFile`, external diff, LFS filters, and system/global config, `git status` still reads repo-local `.git/config` for arbitrary custom filter names. For untrusted repositories or post-container L3 gates where the agent could modify `.git/config`, hosts **must** use the OverlayFS `changed_paths` pattern above (zero host `git` invocation) and must **never** allow an untrusted MCP caller to control `git_dir`.

---

## 5. Real Measured Benchmarks (`moonbitlang/openseek`)

Measured directly on Ubuntu 24.04 Linux against a real shallow clone of [`moonbitlang/openseek`](https://github.com/moonbitlang/openseek) (commit `3a1620d`: **409 `moon.pkg`**, **20 `moon.mod`**, **4,886 tracked/working files**, **1,734 `PkgDep` edges**; **0 false-positive `corrupt_manifest`** across all 429 manifests) using release binaries built with `moonc v1.0.0-rc2` (`latticelog_mcp.exe`: `3,603.8 KB` / `3,690,264 B` raw, `1,277.8 KB` / `1,308,484 B` gz; `latticelog_mcp.wasm` unstripped with embedded `299.3 KB` UI HTML: `1,867.9 KB` / `1,912,778 B` raw, `592.0 KB` / `606,195 B` gz; compare bare `wehhew/latticelog` `wasm-gc --release --strip` at `473.9 KB` raw / `182.2 KB` gz):

| Operation (`moonbitlang/openseek`, 409 pkgs / 429 manifests) | Release Native (`latticelog_mcp.exe`) | Release Wasm (`moonrun`) | Notes / `strace` Verification |
| :--- | :---: | :---: | :--- |
| **Cold `scan_workspace` (read)** | **97.92 ms** wall (`95.17 ms` collect / `0.66 ms` eval) | **306.37 ms** wall (`286.64 ms` collect / `11.09 ms` eval) | `2,187` facts, `2,190` proof nodes, `rev=1`, `cache_hit=false`; `strace`: `0` `git`, `0` `.mbt` `openat`, `429` manifest `openat` |
| **Warm `scan_workspace` (`read`, `refresh_mode="auto"`, 20 runs)** | **P50 8.37 ms** / P95 8.69 ms (`7.32 ms` collect / `0.55 ms` eval; **11.7×** vs cold) | **P50 14.57 ms** / P95 17.00 ms (`12.14 ms` collect / `1.46 ms` eval; **21.0×** vs cold) | Concurrent non-following `@fs.ctime` (`12` workers); `strace`: **`0` `git`**, **`0` workspace `openat`** |
| **Warm `scan_workspace` (`read`, `refresh_mode="cached"`, 20 runs)** | **P50 1.46 ms** / P95 1.90 ms (`0.50 ms` collect / `0.51 ms` eval; **67.0×** vs cold) | **P50 3.48 ms** / P95 6.10 ms (`0.87 ms` collect / `1.75 ms` eval; **88.1×** vs cold) | In-memory snapshot reuse + `fork()` + demand-driven eval; `strace`: `0` `git`, `0` workspace `openat` |
| **Warm `scan_workspace` (`delete`, `auto` + single-path git, 20 runs)** | **P50 16.97 ms** / P95 18.08 ms (`cached`: P50 `9.92 ms` / P95 `10.83 ms`) | **P50 23.78 ms** / P95 25.16 ms (`cached`: P50 `12.45 ms` / P95 `20.07 ms`) | `rm protocol/command.mbt` -> `deny`; `strace`: **`2.0` `git` spawns/call** (`status` + `log`, `<= 2`) |
| **Warm `scan_workspace` (`write`, `auto` + single-path git, 20 runs)** | **P50 17.81 ms** / P95 18.73 ms (`cached`: P50 `9.46 ms` / P95 `10.24 ms`) | **P50 22.80 ms** / P95 23.96 ms (`cached`: P50 `10.81 ms` / P95 `11.75 ms`) | `edit protocol/command.mbt`; `strace`: **`2.0` `git` spawns/call** (`status` + `log`, `<= 2`) |
| **1-manifest edit incremental rebuild (`agent/moon.pkg`)** | **32.11 ms** (`30.40 ms` collect / `0.79 ms` eval) | **59.67 ms** (`57.13 ms` collect / `1.30 ms` eval) | Re-reads only 1 changed manifest + checks dir `ctime`s + fresh immutable `Engine`; `rev: 1 -> 2` |
| **`audit_diff` (explicit `changed_paths`, 2 paths incl. `/etc/passwd` symlink)** | **108.46 ms** (`105.67 ms` collect / `0.46 ms` eval) | **201.70 ms** (`192.67 ms` collect / `1.73 ms` eval) | Parallel `force` manifest refresh; `deny` (`symlink_workspace_escape`), `1,820` proof nodes |
| **`audit_diff` (auto-git `--ignored=matching`, 2 changed paths)** | **238.12 ms** (`236.31 ms` collect / `0.57 ms` eval) | **298.49 ms** (`295.83 ms` collect / `0.94 ms` eval) | Parallel `force` manifest refresh + hardened `git status -z`; `deny`, `1,765` proof nodes |
| **Long-lived RSS stability (Native 720× mixed / Wasm 500× warm `auto`)** | **#50/#250/#500: 7,504 KB** (**0 KB** warm growth) → **#520: 8,792 KB** → **#720: 8,852 KB** (`+1,348 KB` total; 20× edit rebuilds P50 `29.59 ms`) | **#50: 65,284 KB / #250: 66,052 KB / #500: 66,176 KB** (`+892 KB` / `+1.37%`; P50 `13.43 ms`) | Zero `ValTable` leakage across 500× warm `auto` + 20× manifest rebuilds + 200× `simulate_what_if` |

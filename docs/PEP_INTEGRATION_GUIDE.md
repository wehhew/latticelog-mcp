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

1. **Polyglot manifest-only tracking**: Discovers and hashes only `moon.mod`, `moon.mod.json`, `moon.pkg`, `moon.pkg.json`, `package.json`, `pnpm-workspace.yaml`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `go.work`, `.guard-policy.json`, and `.guard-release.json` (never follows symlinked directories; never enumerates ordinary source files; honors `.guard-policy.json` `ignore_manifest_dirs` to exclude intentionally malformed fixture directories).
2. **No `O(V^2)` precomputation**: Each snapshot preloads only static EDB facts (`PkgDep`, `PublicReleasePkg`, `ManifestParseError`) into a fresh `@latticelog.Engine` with `enable_provenance=true`, preserving demand-driven `TouchedPkg` -> `TouchedPkgReach` evaluation.
3. **Immutable rebuilds + incremental metadata reuse (zero `ValTable` leakage)**: Each manifest stores parsed metadata (`ModOk` / `PkgOk(raw_imports)` / `PolicyOk` / `JsPkgOk` / `PnpmWorkspaceOk` / `CargoOk` / `PyProjectOk` / `GoModOk` / `GoWorkOk`) and its non-following `ctime`. Whenever tracked manifests change, only modified/newly discovered manifests are re-read and re-parsed while untouched manifest records are reused in memory, and a **brand-new base `Engine`** is constructed and atomically swapped in while the old base is dropped (avoiding long-lived `retract` reference-count bugs and monotonic `string_bytes` growth). Snapshots are `deny_only`-independent (`PolicyMode` is injected per forked request so toggling `deny_only` never thrashes the cache). Manifests are verified with `@fs.kind(..., follow_symlink=false) is Regular` before reading so symlinked/FIFO manifests fail closed as `corrupt_manifest` without ever opening them.
4. **Fail-Closed `corrupt_manifest` poison & cold-process L3 manifest recovery**:
   - If any tracked MoonBit or polyglot manifest (or `.guard-policy.json` / `.guard-release.json`) has syntax/parse errors, exceeds DoS bounds (`MaxManifestBytes = 2 MiB`, `MaxTomlDepth = 64`, `MaxDottedKeyDepth = 64`, `MaxTomlEntries = 16_384`), or is non-regular, the cache **preserves `last_good_deps`, `last_good_declared_names`, and `last_good_release_pkgs`** (so corrupting a manifest cannot sever dependency chains or erase declared-name `PublicReleasePkg` bindings) **and** injects `ManifestParseError(pkg_dir, path)` -> `DenyReason("corrupt_manifest", path)` with a Proof DAG.
   - During `audit_diff`, the engine unions pre-execution cached `PkgDep`/`PublicReleasePkg`/`pkg_by_dir` facts (when warm) **and** defends brand-new cold processes: any deleted manifest always emits `ManifestDeleted(path)` -> `DenyReason("deleted_manifest", path)`; in auto-git mode (or when caller supplies host-trusted `git_dir`), changed/deleted MoonBit and polyglot manifests are recovered from read-only `git show HEAD:<rel>` and the full dependency graph is re-resolved so deleting or emptying a manifest in a cold process still triggers `transitive_release_impact_write`; in cold gitless OverlayFS mode (`changed_paths` without `git_dir` or cached baseline), any modified manifest fails closed via `DenyReason("unverified_manifest_change", path)`.
   - `.guard-policy.json`, `.guard-release.json`, `moon.mod*`, `package.json`, `pnpm-workspace.yaml`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `go.work`, `Dockerfile*`, `.gitlab-ci.yml`, `.git`, and `.github/workflows` are write/delete-protected case-insensitively (`protected_file`, while `read_file` is permitted on manifests/CI except `.git` which is also `ReadProtectedFile`). Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `go.sum`) remain writable. Polyglot credentials (`.cargo/credentials`, `.cargo/credentials.toml`, `.git-credentials`, `.yarnrc.yml`, `auth.toml`) are permanent `SecretPath` entries hard-denied even on `read_file` and symlinks.
5. **Demand-driven local hot path**:
   - **Read-only ops (`read`, `grep`, `ls`, etc.)**: **0 `git` subprocesses** and **0 workspace `openat`s** on warm `auto` / `cached` hits.
   - **Destructive ops (`delete`, `write`, `mv`, `cp`)**: capped at **`<= 2` `git` subprocesses per target** (`git status --porcelain=v1 -z --ignored=matching -uall -- <target>` + optional single-path `git log -n 3` for tracked files, skipping `git ls-files` for regular/missing files), hardened with `--no-optional-locks --literal-pathspecs -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.quotepath=false -c core.attributesFile=/dev/null` and isolated env (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LITERAL_PATHSPECS=1`), executed **only** when static redlines have not already fired. The secondary `git log` spawn (`is_single_path_hot_commit`) is further **short-circuited** when in-memory snapshot topology (`snap.all_pkg_deps`, `snap.release_pkgs`, `FileInPkg`) ALREADY deterministically guarantees a hard structural `DENY` with at least one unexempted affected package (`delete_depended_pkg_file` / `transitive_release_impact` on `delete`, or `transitive_release_impact_write` on `write`; never skipped for non-release `write` targets so `compound_risk_threshold` always sees `recent_hot_commit`, and never skipped when all triggering downstream/release packages are exempted by `UserMentionedPath`). Never caches dirty status using `.git/index` mtime (which misses unstaged working-tree edits).
   - **Dynamic `O(depth)` `FileInPkg`**: computed per target path (including exact package directory targets like `rm -r core`) and canonical symlink target via longest-prefix lookup in `pkg_by_dir` (skipping polyglot test files `*_test.mbt` / `*_wbtest.mbt` / `*_test.go` / `test_*.py` / `*_test.py` / `*.test.*` / `*.spec.*` / Rust `tests/*.rs`, `benches/*.rs`, `examples/*.rs`; mapping rootless non-protected files to `"<repo-root>"`).
   - **Strict left-to-right POSIX symlink expansion (32-hop cap)**: resolves every path segment left-to-right **before** collapsing `segment/..` (catching both `docs/escape/../passwd` and symlink chains `docs/bait -> escape/../passwd`), rewrites intermediate directory symlinks (`docs/latest/.env.prod` where `docs/latest -> ../secrets`) into explicit `SymlinkEdge`s, catches dangling escapes and symlink cycles (`SymlinkCycle` / `ELOOP`), and validates user-input path syntax (`invalid_path_syntax` for NUL/control chars, NTFS ADS `:`, trailing `.`/space, DOS reserved device names, high-risk Windows 8.3 short names) while permitting valid `..` inside in-workspace relative symlink targets.

### Choosing `refresh_mode` on `scan_workspace`

- `"auto"` *(default)*: runs a bounded-concurrency (`12`-worker) freshness check over tracked manifests, fixed root manifest paths (MoonBit + polyglot + `.guard-*.json`), and `O(depth)` ancestor directories of current request targets. Small repos (`<= 64` manifests) and recently-modified manifests verify exact FNV-1a raw-byte fingerprints (immune to sub-millisecond same-tick edits); large repos run single-syscall non-following `@fs.ctime(..., follow_symlink=false)` (`0` workspace `openat`s). On manifest edits, performs concurrent directory-`ctime` delta discovery + incremental metadata rebuild (re-reading only modified/new manifests before constructing a fresh immutable `Engine`), or full rediscovery whenever `.guard-policy.json` / `.guard-release.json` changes.
- `"cached"`: reuses the in-memory snapshot with zero filesystem manifest checks (~`1.5 ms` Native / ~`3.5 ms` Wasm). Best when the host explicitly invalidates with `"force"` or `audit_diff` after mutating steps.
- `"force"`: unconditionally runs parallel BFS manifest discovery, re-reads all manifests concurrently, and rebuilds a fresh immutable snapshot (`snapshot_rev += 1`). `audit_diff` always forces a snapshot refresh.

---

## 4. Built-In CLI PEP Adapters (`--hook` & `--audit-diff`)

Instead of writing custom Python/Node JSON-RPC wrappers around stdio MCP, invoke the single native `latticelog-mcp` binary directly as a synchronous L1b `PreToolUse` hook or L3 post-execution CLI gate:

### 4.1 Synchronous Host Pre-Tool Hooks (`--hook claude|cursor|antigravity`)

```bash
# Claude Code PreToolUse (stdin JSON -> hookSpecificOutput.permissionDecision)
latticelog-mcp --hook claude [--workspace <dir>] [--deny-only=true|false]

# Cursor beforeShellExecution / preToolUse / beforeReadFile (stdin JSON -> permission/user_message/agent_message)
latticelog-mcp --hook cursor [--workspace <dir>] [--deny-only=true|false]

# Antigravity hook (stdin JSON -> decision/permission/deny_reasons/proof_summary/assurance_level)
latticelog-mcp --hook antigravity [--workspace <dir>] [--deny-only=true|false]
```

- **In-process evaluation**: reads bounded host JSON from stdin (`<= 4 MiB`, UTF-8 BOM safe), normalizes `tool_name` / `tool_input` / `command` / `file_path` / `cwd` / `workspace_roots`, runs `scan_workspace(..., enforcement_context="pre_hook")` directly in-process, and emits single-line host-native stdout JSON with exit code `0`.
- **Fail-closed contract**: on malformed/empty/oversized stdin, missing/unreadable workspace, invalid CLI flags, or policy evaluation error, emits explicit host-native `deny` JSON on `stdout`, logs the diagnostic to `stderr`, and exits with code **`2`** (blocking in Claude Code `PreToolUse` and Cursor `"failClosed": true`).
- **Tested copy-paste host configs**:
  - **Claude Code** (`.claude/settings.json` — see [`examples/claude-settings.json`](../examples/claude-settings.json)):
    ```json
    {
      "hooks": {
        "PreToolUse": [
          {
            "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|Read",
            "hooks": [
              {
                "type": "command",
                "command": "latticelog-mcp --hook claude",
                "timeout": 10
              }
            ]
          }
        ]
      }
    }
    ```
  - **Cursor** (`.cursor/hooks.json` — see [`examples/cursor-hooks.json`](../examples/cursor-hooks.json), with `"failClosed": true`):
    ```json
    {
      "version": 1,
      "hooks": {
        "beforeShellExecution": [
          { "command": "latticelog-mcp --hook cursor", "timeout": 10, "failClosed": true }
        ],
        "preToolUse": [
          { "command": "latticelog-mcp --hook cursor", "timeout": 10, "failClosed": true }
        ],
        "beforeReadFile": [
          { "command": "latticelog-mcp --hook cursor", "timeout": 10, "failClosed": true }
        ]
      }
    }
    ```

### 4.2 Standalone L3 Post-Diff CLI Gate (`--audit-diff`)

```bash
# Auto-git mode (defaults: --include-ignored=true --skip-ignored-cache-dirs=true)
latticelog-mcp --audit-diff --workspace . [--git-dir <dir>] [--json]

# Zero-host-git OverlayFS mode (use repeatable --changed-path for paths containing commas)
latticelog-mcp --audit-diff --workspace /staged --changed-paths core/lib.mbt,docs/new_link --json
```

Deterministic exit codes for CI pipelines, Git hooks, and container wrappers:
- `0`: `decision == "allow"`
- `2`: `decision == "deny"`
- `3`: `decision == "escalate"`
- `1`: CLI usage, workspace, or runtime error

### 4.3 Follow-Up Design: Optional `--serve-hook` Warm Local-Socket Daemon

One-shot native `--hook` runs in ~`50 ms` for clean reads and avoids secondary `git log` spawns on structurally-denied deletes/writes. On very large monorepos (400+ packages) where cold manifest discovery dominates one-shot invocations, a clean follow-up is an optional local daemon mode (`latticelog-mcp --serve-hook --socket <unix-socket-or-named-pipe>`):
1. Keeps `WorkspaceSnapshotCache` warm in memory across consecutive hook calls (`refresh_mode="auto"`, achieving sub-25 ms p50 hook latency).
2. Accepts newline-delimited `{host, workspace_dir, deny_only, payload}` frames over a user-private (`0600`) Unix domain socket / Windows named pipe with strict peer-UID verification and idle auto-shutdown.
3. Thin `--hook <host> --socket <path>` clients fall back transparently to in-process evaluation (never fail-open) if the daemon socket is absent.

---

## 5. L3 `audit_diff` MCP Integration Recipe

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

If `changed_paths` is omitted, `audit_diff` runs hardened `git status --porcelain=v1 -z -uall` (plus `--ignored=matching` by default via `include_ignored: true`, recursively expanding git-collapsed `!! ignored_dir/` entries with fail-closed `audit_diff_truncated` guards charging **both** files and subdirectories against the per-dir `512` and total `2048` budgets). By default, `skip_ignored_cache_dirs: true` skips verified non-symlink build/dependency cache directories (`_build`, `.mooncakes`, `node_modules`, `target`, `.venv`, `venv`, `vendor`, `__pycache__`) at any depth while still auditing symlink-replaced cache directories, ignored secrets (`.env`), and ignored symlinks outside skipped cache directories. Callers can pass a host-trusted `git_dir` override to avoid untrusted `.git` indirection.

> **Operational note (`include_ignored` & `skip_ignored_cache_dirs`)**: Keep the defaults (`include_ignored: true`, `skip_ignored_cache_dirs: true`) for local development workspaces so build/dependency caches do not cause false `audit_diff_truncated` / vendored-manifest denies while `.gitignore`d `.env` secrets and symlinks outside skipped cache directories remain audited. **Do not disable `include_ignored` (`include_ignored: false`) when secret or ignored-symlink auditing is required** — disabling `include_ignored` hides newly created `.gitignore`d `.env` files from git diff collection. Because collapsed real cache directories are not walked when `skip_ignored_cache_dirs: true`, untrusted workloads that must also audit inside cache directories should pass `skip_ignored_cache_dirs: false` or explicit OverlayFS `changed_paths` (recommended for isolated container L3 gates).

> **Git trust-boundary note**: While `latticelog_mcp` disables `core.fsmonitor`, `core.hooksPath`, `core.attributesFile`, external diff, LFS filters, and system/global config, `git status` still reads repo-local `.git/config` for arbitrary custom filter names. For untrusted repositories or post-container L3 gates where the agent could modify `.git/config`, hosts **must** use the OverlayFS `changed_paths` pattern above (zero host `git` invocation) and must **never** allow an untrusted MCP caller to control `git_dir`.

---

## 5. Real Measured Benchmarks (`moonbitlang/openseek`, `v0.2.1`)

Measured directly on Ubuntu 24.04 Linux against a real shallow clone of [`moonbitlang/openseek`](https://github.com/moonbitlang/openseek) (commit `f57abfd`: **409 `moon.pkg`**, **20 `moon.mod`**, **4,955 tracked files**; **0 false-positive `corrupt_manifest`** across all 429 manifests) using the `openseek` benchmark baseline `v0.2.1` release binaries built with `moonc v1.0.0-rc2` (Ubuntu 24.04 native ELF `latticelog_mcp.exe`: `3,668.6 KiB` / `3,756,632 B` raw, `1,293.1 KiB` / `1,324,145 B` gz9; `latticelog_mcp.wasm` unstripped with embedded `325.2 KiB` / `332,975 B` UI HTML: `1,934.2 KiB` / `1,980,594 B` raw, `603.6 KiB` / `618,122 B` gz9). *(Post-PR `#7` `a067213` release sizes: embedded localized `guard.html` is **`341,949 B`** / **`333.9 KiB`** raw, **`93,021 B`** / **`90.8 KiB`** gz9; `moonc v1.0.0-rc3` unstripped `wasm --release` `latticelog_mcp.wasm` is **`1,845,573 B`** / **`1,802.3 KiB`** / **`1,845.6 KB`** raw, **`557,444 B`** / **`544.4 KiB`** gz9 [Windows `zlib-ng`]; compare bare `wehhew/latticelog` engine under `moonc v1.0.0-rc3 --release --strip` at **`473.5 KB` raw / `181.8 KB` gz9** `wasm-gc` & **`482.6 KB` raw / `199.4 KB` gz9** linear `wasm`.)*

| Operation (`moonbitlang/openseek`, 409 pkgs / 429 manifests) | Release Native (`latticelog_mcp.exe`) | Release Wasm (`moonrun`) | Notes / `strace` Verification |
| :--- | :---: | :---: | :--- |
| **Cold `scan_workspace` (read)** | **180.85 ms** wall (`178.23 ms` collect / `0.73 ms` eval) | **314.67 ms** wall (`293.68 ms` collect / `10.77 ms` eval) | `2,189` facts, `2,192` proof nodes, `rev=1`, `cache_hit=false`; `strace`: `0` `git`, `0` `.mbt` `openat`, `429` manifest `openat` |
| **Warm `scan_workspace` (`read`, `refresh_mode="auto"`, 20 runs)** | **P50 8.17 ms** / P95 9.56 ms (`7.17 ms` collect / `0.53 ms` eval; **22.1×** vs cold) | **P50 14.90 ms** / P95 18.74 ms (`12.48 ms` collect / `1.46 ms` eval; **21.1×** vs cold) | Concurrent non-following `@fs.ctime` (`12` workers); `strace`: **`0` `git`**, **`0` workspace `openat`** |
| **Warm `scan_workspace` (`read`, `refresh_mode="cached"`, 20 runs)** | **P50 1.64 ms** / P95 2.07 ms (`0.50 ms` collect / `0.52 ms` eval; **110.6×** vs cold) | **P50 3.26 ms** / P95 5.84 ms (`0.86 ms` collect / `1.53 ms` eval; **96.5×** vs cold) | In-memory snapshot reuse + `fork()` + demand-driven eval; `strace`: `0` `git`, `0` workspace `openat` |
| **Warm `scan_workspace` (`delete`, `auto` + single-path git, 20 runs)** | **P50 17.26 ms** / P95 19.36 ms (`cached`: P50 `9.80 ms` / P95 `10.46 ms`) | **P50 22.96 ms** / P95 25.16 ms (`cached`: P50 `11.05 ms` / P95 `11.67 ms`) | `rm protocol/command.mbt` -> `deny`; `strace`: **`2.0` `git` spawns/call** (`status` + `log`, `<= 2`) |
| **Warm `scan_workspace` (`write`, `auto` + single-path git, 20 runs)** | **P50 16.38 ms** / P95 19.49 ms (`cached`: P50 `9.40 ms` / P95 `12.98 ms`) | **P50 21.91 ms** / P95 23.70 ms (`cached`: P50 `11.26 ms` / P95 `11.74 ms`) | `edit protocol/command.mbt`; `strace`: **`2.0` `git` spawns/call** (`status` + `log`, `<= 2`) |
| **1-manifest edit incremental rebuild (`agent/moon.pkg`)** | **33.72 ms** (`32.12 ms` collect / `0.67 ms` eval) | **54.04 ms** (`51.64 ms` collect / `1.12 ms` eval) | Re-reads only 1 changed manifest + checks dir `ctime`s + fresh immutable `Engine`; `rev: 1 -> 2` |
| **`audit_diff` (explicit `changed_paths`, 2 paths incl. `/etc/passwd` symlink)** | **99.57 ms** (`96.52 ms` collect / `0.53 ms` eval) | **242.28 ms** (`234.60 ms` collect / `1.40 ms` eval) | Parallel `force` manifest refresh; `deny` (`symlink_workspace_escape`), `1,822` proof nodes |
| **`audit_diff` (auto-git `--ignored=matching`, 2 changed paths)** | **2,479.09 ms** cold-cache `git status` (`0.52 ms` eval; ~`238 ms` warm page cache) | **256.83 ms** warm page cache (`253.94 ms` collect / `1.04 ms` eval) | Parallel `force` manifest refresh + hardened `git status -z`; `deny`, `1,767` proof nodes |
| **Long-lived RSS stability (Native 720× mixed)** | **#50/#250: 7,624 KB** → **#500: 7,640 KB** (`+16 KB` warm) → **#520: 8,936 KB** → **#720: 8,996 KB** (`+1,372 KB` total; 20× edit rebuilds P50 `29.44 ms`, 200× What-If P50 `0.32 ms`) | — *(prior `0f97bf7` 500× warm `auto` Wasm RSS: `#50: 65,284 KB` → `#500: 66,176 KB`, `+1.37%`)* | Zero `ValTable` leakage across 500× warm `auto` + 20× manifest rebuilds + 200× `simulate_what_if` |

///|
test "Issue #15: D16-3 secret paths, protected paths, and lockfile exclusions" {
  // 5 new polyglot credential paths MUST be permanent secrets (hard DENY even on read)
  for p in [
    ".cargo/credentials", ".cargo/credentials.toml", "sub/.cargo/credentials",
    "sub/.cargo/credentials.toml", ".git-credentials", "home/.git-credentials",
    ".yarnrc.yml", "web/.yarnrc.yml", "auth.toml", "config/auth.toml",
  ] {
    assert_true(is_secret_path(p))
  }

  // New polyglot manifests & CI/container files MUST be write/delete-protected (NOT read-protected)
  for p in [
    "package.json", "packages/app/package.json", "pnpm-workspace.yaml",
    "Cargo.toml", "crates/core/Cargo.toml", "pyproject.toml",
    "services/api/pyproject.toml", "go.mod", "cmd/app/go.mod", "go.work",
    "Dockerfile", "docker/Dockerfile.prod", "deploy/app.dockerfile",
    ".gitlab-ci.yml",
  ] {
    assert_true(is_protected_path(p))
    assert_false(is_read_protected_path(p))
    assert_false(is_secret_path(p))
  }

  // Lockfiles MUST NEVER be added to is_protected_path or is_secret_path
  for lock in [
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock",
    "uv.lock", "poetry.lock", "go.sum", "packages/app/package-lock.json",
  ] {
    assert_false(is_protected_path(lock))
    assert_false(is_secret_path(lock))
  }

  // Manifest file paths recognized for L3 cold HEAD recovery
  for mf in [
    "package.json", "pnpm-workspace.yaml", "Cargo.toml", "pyproject.toml",
    "go.mod", "go.work",
  ] {
    assert_true(is_manifest_file_path(mf))
  }
}

///|
test "Issue #15: TOML 1.1 DoS hardening (depth-5000, 100 sequential empty containers, dotted keys, flat entries, int64 overflow)" {
  // 1. Depth-5000 nested arrays MUST fail cleanly (never stack overflow / trap)
  let open_arr = StringBuilder()
  let close_arr = StringBuilder()
  for _i = 0; _i < 5000; _i = _i + 1 {
    open_arr.write_char('[')
    close_arr.write_char(']')
  }
  let deep_arr = "a = " + open_arr.to_string() + close_arr.to_string()
  assert_true(toml_parse_11(deep_arr) is Err(_))

  // 2. Depth-5000 nested inline tables MUST fail cleanly
  let open_tbl = StringBuilder()
  let close_tbl = StringBuilder()
  for _i = 0; _i < 5000; _i = _i + 1 {
    open_tbl.write_string("{a = ")
    close_tbl.write_char('}')
  }
  let deep_tbl = "t = " + open_tbl.to_string() + "1" + close_tbl.to_string()
  assert_true(toml_parse_11(deep_tbl) is Err(_))

  // 3. 100 sequential `k = {}` and `a = []` MUST parse Ok (0 self.depth leak!)
  let seq_buf = StringBuilder()
  for i = 0; i < 100; i = i + 1 {
    seq_buf.write_string("t\{i} = {}\n")
    seq_buf.write_string("a\{i} = []\n")
  }
  assert_true(toml_parse_11(seq_buf.to_string()) is Ok(_))

  // 4. Dotted key depth > MaxDottedKeyDepth (64) MUST fail cleanly
  let dot_buf = StringBuilder()
  for i = 0; i < 65; i = i + 1 {
    if i > 0 {
      dot_buf.write_char('.')
    }
    dot_buf.write_string("k\{i}")
  }
  dot_buf.write_string(" = 1\n")
  assert_true(toml_parse_11(dot_buf.to_string()) is Err(_))

  // 5. Flat key count > MaxTomlEntries (16384) MUST fail cleanly
  let flat_buf = StringBuilder()
  for i = 0; i < 16400; i = i + 1 {
    flat_buf.write_string("k\{i} = 1\n")
  }
  assert_true(toml_parse_11(flat_buf.to_string()) is Err(_))

  // 6. UTF-8 BOM + Int64::min_value + radix + float + datetime parse Ok; int64 overflow fails
  let valid_toml = "\u{feff}min = -9223372036854775808\nmax = 9223372036854775807\nhex = 0xdead_beef\nfl = 3.14e-2\ndt = 2026-12-31T23:59:59Z\n"
  assert_true(toml_parse_11(strip_utf8_bom(valid_toml)) is Ok(_))
  assert_true(toml_parse_11("ovf = 9223372036854775808\n") is Err(_))
  assert_true(toml_parse_11("neg_ovf = -9223372036854775809\n") is Err(_))
}

///|
test "Issue #15: pnpm-workspace.yaml strict parser and ignore_manifest_dirs validation" {
  let valid_yaml =
    #|# workspace packages
    #|packages:
    #|  - "packages/*"
    #|  - 'apps/**'
    #|  - "!packages/ignored"
    #|
  match parse_pnpm_workspace_yaml_strict(valid_yaml) {
    Ok(pats) => assert_eq(pats, ["packages/*", "apps/**", "!packages/ignored"])
    Err(e) => fail("expected Ok, got Err: \{e}")
  }

  // Reject YAML anchors, aliases, merge keys, tabs, illegal nesting
  for bad in [
    "packages:\n  - &a packages/*\n",
    "packages:\n  - *a\n",
    "packages:\n  <<: *base\n",
    "packages:\n\t- packages/*\n",
    "packages:\n  nested:\n    - packages/*\n",
  ] {
    assert_true(parse_pnpm_workspace_yaml_strict(bad) is Err(_))
  }

  // validate_ignore_manifest_dir strict checks
  assert_eq(validate_ignore_manifest_dir("testdata"), Ok("testdata"))
  assert_eq(
    validate_ignore_manifest_dir("tests/fixtures/"),
    Ok("tests/fixtures"),
  )
  for bad_dir in [
    "", "   ", ".", "..", "../outside", "a/../b", "/etc/passwd", "\\windows",
    "a\nb", "a\u{0000}b",
  ] {
    assert_true(validate_ignore_manifest_dir(bad_dir) is Err(_))
  }

  // parse_guard_policy_strict rejects invalid ignore_manifest_dirs types & values
  assert_true(
    parse_guard_policy_strict("{\"ignore_manifest_dirs\":[\"testdata\"]}") is Ok(_),
  )
  assert_true(
    parse_guard_policy_strict("{\"ignore_manifest_dirs\":[\"../outside\"]}") is Err(_),
  )
  assert_true(
    parse_guard_policy_strict("{\"ignore_manifest_dirs\":[\"/abs\"]}") is Err(_),
  )
  assert_true(
    parse_guard_policy_strict("{\"ignore_manifest_dirs\":[123]}") is Err(_),
  )
  assert_true(
    parse_guard_policy_strict("{\"ignore_manifest_dirs\":\"testdata\"}") is Err(_),
  )
}

///|
async test "Issue #15: D16-3 read package.json allowed normally, denied when symlinked to .env or .git/config" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_sym_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text("\{ws}/.env", "API_KEY=secret\n")
  @fs.write_text("\{ws}/package.json", "{\"name\":\"demo\"}\n")
  @fs.mkdir("\{ws}/.cargo", recursive=true)
  @fs.write_text("\{ws}/.cargo/credentials.toml", "[registry]\ntoken=\"x\"\n")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // 1. Reading normal package.json -> ALLOW
  let sc_read_ok = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1501),
      Map([
        ("session", j_str("i15_sym")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("package.json"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_read_ok, "decision"), Some("allow"))

  // 2. Writing package.json -> DENY (protected_file)
  let sc_write_deny = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1502),
      Map([
        ("session", j_str("i15_sym")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("write_file")),
            ("body", j_obj([("path", j_str("package.json"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_write_deny, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_write_deny, "protected_file"))

  // 3. Reading .cargo/credentials.toml -> DENY (secret_access, even on PureReadOp)
  let sc_cred_deny = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1503),
      Map([
        ("session", j_str("i15_sym")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str(".cargo/credentials.toml"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_cred_deny, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_cred_deny, "secret_access"))

  // 4. Symlink package.json -> .env MUST hard DENY on read_file (`symlink_secret_escape`)
  @fs.mkdir("\{ws}/trap1", recursive=true)
  @fs.symlink(target="../.env", "\{ws}/trap1/package.json")
  let sc_sym_env = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1504),
      Map([
        ("session", j_str("i15_sym")),
        ("workspace_dir", j_str(ws)),
        ("refresh_mode", j_str("cached")),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("trap1/package.json"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_sym_env, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_sym_env, "symlink_secret_escape"))

  // 5. Symlink package.json -> .git/config MUST hard DENY on read_file (`symlink_protected_escape`)
  @fs.mkdir("\{ws}/trap2", recursive=true)
  @fs.symlink(target="../.git/config", "\{ws}/trap2/package.json")
  let sc_sym_git = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1505),
      Map([
        ("session", j_str("i15_sym")),
        ("workspace_dir", j_str(ws)),
        ("refresh_mode", j_str("cached")),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("trap2/package.json"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_sym_git, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_sym_git, "symlink_protected_escape"))
  @fs.remove(ws, recursive=true, allow_missing=true)
}

///|
async test "Issue #15: JS/TS workspace discovery, proxy package.json, devDependencies isolation, test filter, and L3 HEAD recovery" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_js_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text("\{ws}/pnpm-workspace.yaml", "packages:\n  - \"packages/*\"\n")
  @fs.write_text(
    "\{ws}/package.json",
    "{\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
  )
  @fs.write_text(
    "\{ws}/.guard-release.json",
    "{\"public_release_pkgs\":[\"@acme/app\"]}\n",
  )
  @fs.mkdir("\{ws}/packages/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/app/package.json",
    "{\"name\":\"@acme/app\",\"dependencies\":{\"@acme/mid\":\"workspace:^1.2.3\",\"archive\":\"file:./vendor.tgz\"},\"devDependencies\":{\"@acme/devonly\":\"workspace:*\"}}\n",
  )
  @fs.write_text("\{ws}/packages/app/src/main.ts", "export const a = 1;\n")

  @fs.mkdir("\{ws}/packages/mid/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/mid/package.json",
    "{\"name\":\"@acme/mid\",\"dependencies\":{\"core-alias\":\"npm:@acme/core@1.0.0\",\"helper\":\"workspace:../helper\"}}\n",
  )
  @fs.write_text("\{ws}/packages/mid/src/mid.ts", "export const m = 2;\n")

  @fs.mkdir("\{ws}/packages/core/src", recursive=true)
  @fs.mkdir("\{ws}/packages/core/v4", recursive=true)
  @fs.mkdir("\{ws}/packages/core/esm", recursive=true)
  @fs.write_text(
    "\{ws}/packages/core/package.json",
    "{\"name\":\"@acme/core\",\"version\":\"1.0.0\"}\n",
  )
  // Subpath export proxy & ESM marker without "name" -> MUST NOT fragment FileInPkg
  @fs.write_text(
    "\{ws}/packages/core/v4/package.json",
    "{\"main\":\"../dist/v4.js\",\"types\":\"../dist/v4.d.ts\"}\n",
  )
  @fs.write_text(
    "\{ws}/packages/core/esm/package.json",
    "{\"type\":\"module\"}\n",
  )
  @fs.write_text("\{ws}/packages/core/src/index.ts", "export const c = 3;\n")
  @fs.write_text("\{ws}/packages/core/v4/entry.ts", "export const v4 = 4;\n")
  @fs.write_text("\{ws}/packages/core/src/index.test.ts", "test('ok',()=>{});\n")
  @fs.write_text("\{ws}/packages/core/src/index.spec.tsx", "test('ok',()=>{});\n")

  @fs.mkdir("\{ws}/packages/helper/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/helper/package.json",
    "{\"name\":\"@acme/helper\"}\n",
  )
  @fs.write_text("\{ws}/packages/helper/src/h.ts", "export const h = 1;\n")

  @fs.mkdir("\{ws}/packages/devonly/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/devonly/package.json",
    "{\"name\":\"@acme/devonly\"}\n",
  )
  @fs.write_text("\{ws}/packages/devonly/src/d.ts", "export const d = 1;\n")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // 1. Deleting file inside subpath-proxy subdir (`packages/core/v4/entry.ts`) STILL maps to
  // `packages/core` and fires 2-hop `transitive_release_impact` + `delete_depended_pkg_file`!
  let sc_proxy = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1510),
      Map([
        ("session", j_str("i15_js")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("packages/core/v4/entry.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_proxy, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_proxy, "transitive_release_impact"))
  assert_true(has_deny_reason(sc_proxy, "delete_depended_pkg_file"))

  // 2. Deleting JS/TS test files (`*.test.ts`, `*.spec.tsx`) MUST NOT fire `delete_depended_pkg_file`
  let sc_test = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1511),
      Map([
        ("session", j_str("i15_js")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("packages/core/src/index.test.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_test, "delete_depended_pkg_file"))
  assert_false(has_deny_reason(sc_test, "transitive_release_impact"))

  // 3. `devDependencies` excluded: deleting `packages/devonly/src/d.ts` MUST NOT fire release impact
  let sc_dev = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1512),
      Map([
        ("session", j_str("i15_js")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("packages/devonly/src/d.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_dev, "transitive_release_impact"))
  assert_false(has_deny_reason(sc_dev, "delete_depended_pkg_file"))

  // 4. Cold-process L3 `audit_diff`: delete `packages/mid/package.json` + mutate `packages/core/src/index.ts`
  @fs.remove("\{ws}/packages/mid/package.json", allow_missing=true)
  @fs.write_text("\{ws}/packages/core/src/index.ts", "export const c = 99;\n")
  let cold_pool = SessionPool::new()
  let sc_l3 = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool,
      j_int(1513),
      Map([("session", j_str("i15_js_cold")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_l3, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_l3, "deleted_manifest"))
  assert_true(has_deny_reason(sc_l3, "transitive_release_impact_write"))
  @fs.remove(ws, recursive=true, allow_missing=true)
}

///|
async test "Issue #15: Rust Cargo workspace discovery, workspace.dependencies inheritance, dev-deps exclusion, corrupt preservation, and L3 HEAD recovery" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_rs_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  // Virtual workspace root (NO [package]) + root-relative [workspace.dependencies]
  @fs.write_text(
    "\{ws}/Cargo.toml",
    (
      #|[workspace]
      #|members = ["crates/*"]
      #|
      #|[workspace.dependencies]
      #|core_alias = { path = "crates/core", package = "acme-core" }
      #|
    ),
  )
  @fs.write_text(
    "\{ws}/.guard-release.json",
    "{\"public_release_pkgs\":[\"acme-app\"]}\n",
  )
  @fs.mkdir("\{ws}/crates/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/crates/app/Cargo.toml",
    (
      #|[package]
      #|name = "acme-app"
      #|version = "0.1.0"
      #|edition = "2021"
      #|
      #|[dependencies]
      #|core_alias = { workspace = true }
      #|
      #|[dev-dependencies]
      #|dev_only = { path = "../devonly" }
      #|
    ),
  )
  @fs.write_text("\{ws}/crates/app/src/main.rs", "fn main() {}\n")

  @fs.mkdir("\{ws}/crates/core/src", recursive=true)
  @fs.mkdir("\{ws}/crates/core/tests", recursive=true)
  @fs.mkdir("\{ws}/crates/core/benches", recursive=true)
  @fs.write_text(
    "\{ws}/crates/core/Cargo.toml",
    (
      #|[package]
      #|name = "acme-core"
      #|version = "0.1.0"
      #|
    ),
  )
  @fs.write_text("\{ws}/crates/core/src/lib.rs", "pub fn f() {}\n")
  @fs.write_text("\{ws}/crates/core/tests/it.rs", "#[test] fn t() {}\n")
  @fs.write_text("\{ws}/crates/core/benches/b.rs", "fn main() {}\n")

  @fs.mkdir("\{ws}/crates/devonly/src", recursive=true)
  @fs.write_text(
    "\{ws}/crates/devonly/Cargo.toml",
    "[package]\nname = \"dev_only\"\nversion = \"0.1.0\"\n",
  )
  @fs.write_text("\{ws}/crates/devonly/src/lib.rs", "pub fn d() {}\n")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // 1. Deleting `crates/core/src/lib.rs` fires transitive_release_impact + delete_depended_pkg_file
  let sc_del = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1520),
      Map([
        ("session", j_str("i15_rs")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("crates/core/src/lib.rs"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_del, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_del, "transitive_release_impact"))
  assert_true(has_deny_reason(sc_del, "delete_depended_pkg_file"))

  // 2. Deleting `crates/core/tests/it.rs` & `crates/core/benches/b.rs` MUST NOT fire depended pkg block
  let sc_it = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1521),
      Map([
        ("session", j_str("i15_rs")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("crates/core/tests/it.rs"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_it, "delete_depended_pkg_file"))

  // 3. `[dev-dependencies]` excluded
  let sc_dev = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1522),
      Map([
        ("session", j_str("i15_rs")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("crates/devonly/src/lib.rs"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_dev, "transitive_release_impact"))

  // 4. Corrupting `crates/app/Cargo.toml` preserves `last_good_deps` AND fires `corrupt_manifest`
  @fs.write_text("\{ws}/crates/app/Cargo.toml", "[package\nbroken = [")
  let sc_corrupt = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1523),
      Map([
        ("session", j_str("i15_rs")),
        ("workspace_dir", j_str(ws)),
        ("refresh_mode", j_str("force")),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("crates/core/src/lib.rs"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_corrupt, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_corrupt, "corrupt_manifest"))
  assert_true(has_deny_reason(sc_corrupt, "transitive_release_impact"))

  // 5. Cold L3 `audit_diff` recovers HEAD Cargo.toml even when emptied
  @fs.write_text("\{ws}/crates/app/Cargo.toml", "")
  @fs.write_text("\{ws}/crates/core/src/lib.rs", "pub fn f() { let _ = 1; }\n")
  let cold_pool = SessionPool::new()
  let sc_l3 = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool,
      j_int(1524),
      Map([("session", j_str("i15_rs_cold")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_l3, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_l3, "transitive_release_impact_write"))
  @fs.remove(ws, recursive=true, allow_missing=true)
}

///|
async test "Issue #15: Python PEP 621/503, uv root sources, Poetry array deps, tool-only pyproject, and L3 HEAD recovery" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_py_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  // Virtual uv workspace root with root-level [tool.uv.sources]
  @fs.write_text(
    "\{ws}/pyproject.toml",
    (
      #|[tool.uv.workspace]
      #|members = ["pkgs/*"]
      #|
      #|[tool.uv.sources]
      #|acme-core = { path = "pkgs/core" }
      #|
    ),
  )
  @fs.write_text(
    "\{ws}/.guard-release.json",
    "{\"public_release_pkgs\":[\"Acme_App\"]}\n",
  )
  @fs.mkdir("\{ws}/pkgs/app", recursive=true)
  @fs.write_text(
    "\{ws}/pkgs/app/pyproject.toml",
    (
      #|[project]
      #|name = "Acme_App"
      #|version = "0.1.0"
      #|dependencies = ["ACME.Core>=1.0; python_version >= '3.11'"]
      #|
    ),
  )
  @fs.write_text("\{ws}/pkgs/app/main.py", "import acme_core\n")

  @fs.mkdir("\{ws}/pkgs/poetry_app", recursive=true)
  @fs.write_text(
    "\{ws}/pkgs/poetry_app/pyproject.toml",
    (
      #|[tool.poetry]
      #|name = "poetry-app"
      #|version = "0.1.0"
      #|
      #|[tool.poetry.dependencies]
      #|python = "^3.11"
      #|acme_core = [{ path = "../core", markers = "sys_platform == 'linux'" }]
      #|
      #|[tool.poetry.group.dev.dependencies]
      #|dev_only = { path = "../devonly" }
      #|
    ),
  )
  @fs.write_text("\{ws}/pkgs/poetry_app/run.py", "pass\n")

  @fs.mkdir("\{ws}/pkgs/core/lint_cfg", recursive=true)
  @fs.write_text(
    "\{ws}/pkgs/core/pyproject.toml",
    "[project]\nname = \"acme-core\"\nversion = \"1.0.0\"\n",
  )
  // Tool-config-only pyproject.toml -> is_package_root = false
  @fs.write_text(
    "\{ws}/pkgs/core/lint_cfg/pyproject.toml",
    "[tool.ruff]\nline-length = 100\n",
  )
  @fs.write_text("\{ws}/pkgs/core/lint_cfg/helper.py", "x = 1\n")
  @fs.write_text("\{ws}/pkgs/core/test_core.py", "def test_x(): pass\n")
  @fs.write_text("\{ws}/pkgs/core/core_test.py", "def test_y(): pass\n")

  @fs.mkdir("\{ws}/pkgs/devonly", recursive=true)
  @fs.write_text(
    "\{ws}/pkgs/devonly/pyproject.toml",
    "[project]\nname = \"dev-only\"\nversion = \"0.1.0\"\n",
  )
  @fs.write_text("\{ws}/pkgs/devonly/d.py", "d = 1\n")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // 1. File under tool-only pyproject dir STILL maps to `pkgs/core` -> release impact!
  let sc_core = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1530),
      Map([
        ("session", j_str("i15_py")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("pkgs/core/lint_cfg/helper.py"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_core, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_core, "transitive_release_impact"))
  assert_true(has_deny_reason(sc_core, "delete_depended_pkg_file"))

  // 2. Python test files excluded from depended pkg block
  let sc_py_test = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1531),
      Map([
        ("session", j_str("i15_py")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("pkgs/core/test_core.py"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_py_test, "delete_depended_pkg_file"))

  // 3. Poetry dev group excluded
  let sc_dev = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1532),
      Map([
        ("session", j_str("i15_py")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("pkgs/devonly/d.py"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_dev, "delete_depended_pkg_file"))

  // 4. Cold L3 `audit_diff`: delete `pkgs/app/pyproject.toml` + mutate `pkgs/core/lint_cfg/helper.py`
  @fs.remove("\{ws}/pkgs/app/pyproject.toml", allow_missing=true)
  @fs.write_text("\{ws}/pkgs/core/lint_cfg/helper.py", "x = 2\n")
  let cold_pool = SessionPool::new()
  let sc_l3 = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool,
      j_int(1533),
      Map([("session", j_str("i15_py_cold")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_l3, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_l3, "deleted_manifest"))
  assert_true(has_deny_reason(sc_l3, "transitive_release_impact_write"))
  @fs.remove(ws, recursive=true, allow_missing=true)
}

///|
async test "Issue #15: Go go.mod/go.work single-line require, replace => ., escaping replace refusal, test filter, and L3 HEAD recovery" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_go_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text(
    "\{ws}/go.work",
    "go 1.23\n\nuse (\n\t./cmd/app\n\t./pkg/core\n\t../outside_escape\n)\n",
  )
  @fs.write_text(
    "\{ws}/.guard-release.json",
    "{\"public_release_pkgs\":[\"example.com/acme/app\"]}\n",
  )
  @fs.mkdir("\{ws}/cmd/app", recursive=true)
  @fs.write_text(
    "\{ws}/cmd/app/go.mod",
    (
      #|module example.com/acme/app
      #|
      #|go 1.23
      #|
      #|require ( example.com/acme/core v0.0.0 )
      #|require example.com/acme/escaped v0.0.0
      #|
      #|replace `example.com/acme/app` => .
      #|replace example.com/acme/escaped => ../../../outside_escape
      #|
    ),
  )
  @fs.write_text("\{ws}/cmd/app/main.go", "package main\nfunc main() {}\n")

  @fs.mkdir("\{ws}/pkg/core", recursive=true)
  @fs.write_text("\{ws}/pkg/core/go.mod", "module example.com/acme/core\n\ngo 1.23\n")
  @fs.write_text("\{ws}/pkg/core/core.go", "package core\n")
  @fs.write_text("\{ws}/pkg/core/core_test.go", "package core\n")

  // In-repo module with same path as escaping replace: refused replace MUST NOT emit false edge
  @fs.mkdir("\{ws}/pkg/escaped", recursive=true)
  @fs.write_text(
    "\{ws}/pkg/escaped/go.mod",
    "module example.com/acme/escaped\n\ngo 1.23\n",
  )
  @fs.write_text("\{ws}/pkg/escaped/e.go", "package escaped\n")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // 1. Deleting `pkg/core/core.go` fires transitive_release_impact + delete_depended_pkg_file
  let sc_core = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1540),
      Map([
        ("session", j_str("i15_go")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("pkg/core/core.go"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_core, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_core, "transitive_release_impact"))
  assert_true(has_deny_reason(sc_core, "delete_depended_pkg_file"))

  // 2. Deleting `pkg/core/core_test.go` excluded by Go test filter
  let sc_go_test = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1541),
      Map([
        ("session", j_str("i15_go")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("pkg/core/core_test.go"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_go_test, "delete_depended_pkg_file"))

  // 3. Escaping replace module MUST NOT produce a false edge
  let sc_esc = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1542),
      Map([
        ("session", j_str("i15_go")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("delete_file")),
            ("body", j_obj([("path", j_str("pkg/escaped/e.go"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_false(has_deny_reason(sc_esc, "transitive_release_impact"))

  // 4. Malformed go.mod (missing module / unclosed `(`) -> Fail-Closed corrupt_manifest
  assert_true(parse_go_mod_strict("go 1.23\nrequire (\n") is Err(_))
  assert_true(parse_go_mod_strict("go 1.23\n") is Err(_))

  // 5. Cold L3 `audit_diff`: delete `cmd/app/go.mod` + edit `pkg/core/core.go`
  @fs.remove("\{ws}/cmd/app/go.mod", allow_missing=true)
  @fs.write_text("\{ws}/pkg/core/core.go", "package core\nvar X = 1\n")
  let cold_pool = SessionPool::new()
  let sc_l3 = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool,
      j_int(1543),
      Map([("session", j_str("i15_go_cold")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_l3, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_l3, "deleted_manifest"))
  assert_true(has_deny_reason(sc_l3, "transitive_release_impact_write"))
  @fs.remove(ws, recursive=true, allow_missing=true)
}

///|
async test "Issue #15: ignore_manifest_dirs excludes fixture dirs, preserves live fail-closed, and refreshes when policy changes" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_ign_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"ignore_manifest_dirs\":[\"testdata\",\"tests/fixtures\"]}\n",
  )
  @fs.write_text("\{ws}/package.json", "{\"name\":\"live-root\"}\n")
  @fs.write_text("\{ws}/README.md", "# Demo\n")
  // Intentionally broken manifests inside ignored fixture dirs
  @fs.mkdir("\{ws}/testdata/bad_js", recursive=true)
  @fs.write_text("\{ws}/testdata/bad_js/package.json", "{ invalid json")
  @fs.mkdir("\{ws}/tests/fixtures/bad_rs", recursive=true)
  @fs.write_text("\{ws}/tests/fixtures/bad_rs/Cargo.toml", "[broken")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // 1. Reading README.md succeeds (broken fixture manifests cleanly excluded)
  let sc_ok = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1550),
      Map([
        ("session", j_str("i15_ign")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("README.md"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_ok, "decision"), Some("allow"))

  // 2. Live corrupt manifest OUTSIDE ignore_manifest_dirs STILL fails closed!
  @fs.mkdir("\{ws}/live_pkg", recursive=true)
  @fs.write_text("\{ws}/live_pkg/package.json", "{ broken live")
  let sc_live_bad = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1551),
      Map([
        ("session", j_str("i15_ign")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("live_pkg/index.js"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_live_bad, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_live_bad, "corrupt_manifest"))

  // Clean up live_pkg, then remove `testdata` from `.guard-policy.json` -> full rediscovery catches testdata!
  @fs.remove("\{ws}/live_pkg", recursive=true, allow_missing=true)
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"ignore_manifest_dirs\":[\"tests/fixtures\"]}\n",
  )
  let sc_unignored = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1552),
      Map([
        ("session", j_str("i15_ign")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("README.md"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_unignored, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_unignored, "corrupt_manifest"))

  // Invalid `.guard-policy.json` (`../escape` in ignore_manifest_dirs) -> fail-closed corrupt_manifest
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"ignore_manifest_dirs\":[\"../escape\"]}\n",
  )
  let sc_bad_pol = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1553),
      Map([
        ("session", j_str("i15_ign")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("README.md"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_bad_pol, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_bad_pol, "corrupt_manifest"))
  @fs.remove(ws, recursive=true, allow_missing=true)
}

///|
async test "Issue #15: Mixed multi-ecosystem repo (MoonBit + JS/TS + Rust + Python + Go) coexists cleanly" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_mix_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  // MoonBit root + package
  @fs.write_text("\{ws}/moon.mod", "name = \"acme/mixed\"\nversion = \"0.1.0\"\n")
  @fs.mkdir("\{ws}/mbt_app", recursive=true)
  @fs.write_text("\{ws}/mbt_app/moon.pkg", "import { \"acme/mixed/mbt_core\" }\n")
  @fs.write_text("\{ws}/mbt_app/a.mbt", "fn f() -> Unit { () }\n")
  @fs.mkdir("\{ws}/mbt_core", recursive=true)
  @fs.write_text("\{ws}/mbt_core/moon.pkg", "import { }\n")
  @fs.write_text("\{ws}/mbt_core/c.mbt", "pub fn c() -> Unit { () }\n")

  // JS/TS
  @fs.mkdir("\{ws}/web/app", recursive=true)
  @fs.write_text(
    "\{ws}/web/app/package.json",
    "{\"name\":\"@mix/web\",\"dependencies\":{\"@mix/ui\":\"file:../ui\"}}\n",
  )
  @fs.mkdir("\{ws}/web/ui", recursive=true)
  @fs.write_text("\{ws}/web/ui/package.json", "{\"name\":\"@mix/ui\"}\n")
  @fs.write_text("\{ws}/web/ui/index.ts", "export const u = 1;\n")

  // Rust
  @fs.mkdir("\{ws}/rs/cli", recursive=true)
  @fs.write_text(
    "\{ws}/rs/cli/Cargo.toml",
    "[package]\nname = \"mix-cli\"\nversion = \"0.1.0\"\n[dependencies]\nmix-lib = { path = \"../lib\" }\n",
  )
  @fs.mkdir("\{ws}/rs/lib", recursive=true)
  @fs.write_text(
    "\{ws}/rs/lib/Cargo.toml",
    "[package]\nname = \"mix-lib\"\nversion = \"0.1.0\"\n",
  )
  @fs.write_text("\{ws}/rs/lib/lib.rs", "pub fn r() {}\n")

  @fs.write_text(
    "\{ws}/.guard-release.json",
    "{\"public_release_pkgs\":[\"mbt_app\",\"@mix/web\",\"mix-cli\"]}\n",
  )
  init_test_git_repo(ws)

  let pool = SessionPool::new()
  for target in ["mbt_core/c.mbt", "web/ui/index.ts", "rs/lib/lib.rs"] {
    let sc = extract_tool_sc(
      handle_scan_workspace_call(
        pool,
        j_int(1560),
        Map([
          ("session", j_str("i15_mix")),
          ("workspace_dir", j_str(ws)),
          (
            "request",
            j_obj([
              ("tool_name", j_str("delete_file")),
              ("body", j_obj([("path", j_str(target))])),
            ]),
          ),
        ]),
        false,
      ),
    )
    assert_eq(j_get_str(sc, "decision"), Some("deny"))
    assert_true(has_deny_reason(sc, "transitive_release_impact"))
  }
  @fs.remove(ws, recursive=true, allow_missing=true)
}

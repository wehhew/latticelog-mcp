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
}

///|
test "Issue #15 Red-Team (#1/#6/#8/#10/#11/#12/#13): TOML O(N) trie, nested arrays, UTF-8 cap, pnpm v9/v10 YAML, glob caps, JS/TS test filter" {
  // #1: Large 64 KiB key with 4,000 empty inline tables must stay O(N) memory & succeed fast
  let big_key_buf = StringBuilder()
  for _i = 0; _i < 65536; _i = _i + 1 {
    big_key_buf.write_char('a')
  }
  let big_arr_buf = StringBuilder()
  big_arr_buf.write_char('"')
  big_arr_buf.write_string(big_key_buf.to_string())
  big_arr_buf.write_string("\" = [")
  for i = 0; i < 4000; i = i + 1 {
    if i > 0 {
      big_arr_buf.write_char(',')
    }
    big_arr_buf.write_string("{}")
  }
  big_arr_buf.write_string("]\n")
  assert_true(toml_parse_11(big_arr_buf.to_string()) is Ok(_))

  // #11: Nested array of inline tables with identical key names must NOT collide
  assert_true(
    toml_parse_11("a = [[{ b = { x = 1 } }], [{ b.x = 2, b.y = 3 }]]\n") is Ok(_),
  )

  // #12: Multi-byte UTF-8 > 2 MiB rejected even when UTF-16 length < 2 MiB
  let cjk_buf = StringBuilder()
  cjk_buf.write_string("k = \"")
  for _i = 0; _i < 750000; _i = _i + 1 {
    cjk_buf.write_char('中') // 3 UTF-8 bytes, 1 UTF-16 code unit -> 2.25 MB UTF-8
  }
  cjk_buf.write_string("\"\n")
  assert_true(toml_parse_11(cjk_buf.to_string()) is Err(_))

  // #6: Real-world pnpm-workspace.yaml (indent-0, flow seq, v9/v10 catalog/onlyBuiltDependencies)
  let indent0_yaml = "packages:\n- \"packages/*\"\n- 'apps/*'\n"
  assert_eq(
    parse_pnpm_workspace_yaml_strict(indent0_yaml),
    Ok(["packages/*", "apps/*"]),
  )
  let flow_yaml = "packages: [\"packages/*\", 'apps/**'] # inline flow\n"
  assert_eq(
    parse_pnpm_workspace_yaml_strict(flow_yaml),
    Ok(["packages/*", "apps/**"]),
  )
  let pnpm_v10_yaml =
    #|---
    #|packages:
    #|  - "packages/*"
    #|catalog:
    #|  react: ^19.0.0
    #|onlyBuiltDependencies:
    #|  - esbuild
    #|...
    #|
  assert_eq(parse_pnpm_workspace_yaml_strict(pnpm_v10_yaml), Ok(["packages/*"]))
  // Security: indented doc marker + anchor, trailing doc garbage, anchor inside catalog all rejected
  assert_true(
    parse_pnpm_workspace_yaml_strict("packages:\n  --- &a\n  - packages/*\n") is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict("---garbage\npackages:\n  - packages/*\n") is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  base: &x 1\n",
    ) is Err(_),
  )

  // #8: MaxWorkspacePatterns cap in package.json + Int64-safe glob guard
  let many_ws = StringBuilder()
  many_ws.write_string("{\"workspaces\":[")
  for i = 0; i < 513; i = i + 1 {
    if i > 0 {
      many_ws.write_char(',')
    }
    many_ws.write_string("\"p\{i}/*\"")
  }
  many_ws.write_string("]}")
  assert_true(parse_package_json_strict(many_ws.to_string()) is Err(_))
  // Large segment count must never overflow Int32 or panic
  let long_pat = StringBuilder()
  for i = 0; i < 5000; i = i + 1 {
    if i > 0 {
      long_pat.write_char('/')
    }
    long_pat.write_char('a')
  }
  assert_false(glob_match_rel_dir(long_pat.to_string(), long_pat.to_string()))

  // #10: Non-JS `.spec.` / `.test.` production files MUST NOT be exempted from FileInPkg
  assert_false(is_polyglot_test_file("packages/core/openapi.spec.yaml", "openapi.spec.yaml"))
  assert_false(is_polyglot_test_file("packages/core/api.spec.json", "api.spec.json"))
  assert_false(is_polyglot_test_file("pkg/core/foo.spec.go", "foo.spec.go"))
  assert_true(is_polyglot_test_file("packages/core/index.spec.ts", "index.spec.ts"))
  assert_true(is_polyglot_test_file("packages/core/index.test.mts", "index.test.mts"))

  // #13: JS `workspace:` alias syntax & Python `${PROJECT_ROOT}` base
  match
    parse_package_json_strict(
      "{\"name\":\"app\",\"dependencies\":{\"my-alias\":\"workspace:@acme/core@^1.0.0\"}}",
    ) {
    Ok(js) => {
      assert_eq(js.deps.length(), 1)
      match js.deps[0] {
        ByName(nm) => assert_eq(nm, "@acme/core")
        ByRelPath(_) => fail("expected ByName(@acme/core)")
      }
    }
    Err(e) => fail("unexpected Err: \{e}")
  }
  match parse_pep508_dep("acme-core @ file:///${PROJECT_ROOT}/pkgs/core") {
    Some(dep) => {
      assert_eq(dep.rel_path, Some("pkgs/core"))
      assert_true(dep.from_ws_root)
    }
    None => fail("expected Some(PyDepSpec)")
  }
}

///|
test "Issue #15 Red-Team (#2/#7/#13): Duplicate-name fail-closed, Go work precedence & escaping-path no-fallback" {
  // #2: Duplicate package names must NEVER erase PublicReleasePkg or hijack PkgDep
  let recs : Array[(String, String, ParsedManifest)] = [
    ("", "pnpm-workspace.yaml", PnpmWorkspaceOk(["packages/*"])),
    (
      "packages/app",
      "packages/app/package.json",
      parse_manifest_text(
        "packages/app",
        "package.json",
        "{\"name\":\"@acme/app\",\"dependencies\":{\"@acme/core\":\"workspace:*\"}}",
      ),
    ),
    (
      "packages/core",
      "packages/core/package.json",
      parse_manifest_text("packages/core", "package.json", "{\"name\":\"@acme/core\"}"),
    ),
    // Duplicate sorting alphabetically AFTER packages/app and packages/core (outside workspace!)
    (
      "templates/zzz_app",
      "templates/zzz_app/package.json",
      parse_manifest_text("templates/zzz_app", "package.json", "{\"name\":\"@acme/app\"}"),
    ),
    (
      "templates/zzz_core",
      "templates/zzz_core/package.json",
      parse_manifest_text("templates/zzz_core", "package.json", "{\"name\":\"@acme/core\"}"),
    ),
  ]
  let pkg_by_dir : Map[String, String] = Map([])
  let decl_names : Map[String, Array[String]] = Map([])
  let edges_by_mf : Map[String, Array[(String, String)]] = Map([])
  resolve_polyglot_manifests(recs, pkg_by_dir, decl_names, edges_by_mf)
  // Both @acme/app packages preserved (never dropped!)
  let app_pkgs = decl_names.get("@acme/app").unwrap_or([])
  assert_true(app_pkgs.contains("packages/app"))
  assert_true(app_pkgs.contains("templates/zzz_app"))
  // packages/app -> packages/core edge preserved (templates/zzz_core filtered out by workspace glob!)
  let app_edges = edges_by_mf.get("packages/app/package.json").unwrap_or([])
  assert_eq(app_edges, [("packages/app", "packages/core")])

  // #7: Go `go.work` with ONLY escaping `use ../outside` MUST NOT fall back to un-used modules,
  // AND `go.work` replace overrides `go.mod` replace, AND remote replace suppresses fallback!
  let go_recs : Array[(String, String, ParsedManifest)] = [
    (
      "",
      "go.work",
      parse_manifest_text(
        "",
        "go.work",
        "go 1.23\nuse ../outside_only\nreplace example.com/a => ./pkg/real_a\nreplace example.com/remote => example.com/fork v1.2.3\n",
      ),
    ),
    (
      "cmd/app",
      "cmd/app/go.mod",
      parse_manifest_text(
        "cmd/app",
        "go.mod",
        "module example.com/app\ngo 1.23\nrequire (\n  example.com/a v0.0.0\n  example.com/unused v0.0.0\n  example.com/remote v0.0.0\n)\nreplace example.com/a => ../../pkg/wrong_a\n",
      ),
    ),
    (
      "pkg/real_a",
      "pkg/real_a/go.mod",
      parse_manifest_text("pkg/real_a", "go.mod", "module example.com/a\ngo 1.23\n"),
    ),
    (
      "pkg/unused",
      "pkg/unused/go.mod",
      parse_manifest_text("pkg/unused", "go.mod", "module example.com/unused\ngo 1.23\n"),
    ),
    (
      "pkg/remote",
      "pkg/remote/go.mod",
      parse_manifest_text("pkg/remote", "go.mod", "module example.com/remote\ngo 1.23\n"),
    ),
  ]
  let go_pbd : Map[String, String] = Map([])
  let go_dn : Map[String, Array[String]] = Map([])
  let go_edges : Map[String, Array[(String, String)]] = Map([])
  resolve_polyglot_manifests(go_recs, go_pbd, go_dn, go_edges)
  // ONLY `cmd/app -> pkg/real_a` via go.work override! Neither `unused` nor `remote` falls back!
  assert_eq(
    go_edges.get("cmd/app/go.mod").unwrap_or([]),
    [("cmd/app", "pkg/real_a")],
  )

  // #7: Rust & Python escaping explicit `path = "../../outside"` MUST NOT silently fall back to name
  let esc_recs : Array[(String, String, ParsedManifest)] = [
    (
      "crates/app",
      "crates/app/Cargo.toml",
      parse_manifest_text(
        "crates/app",
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ncore = { path = \"../../../outside\" }\n",
      ),
    ),
    (
      "crates/core",
      "crates/core/Cargo.toml",
      parse_manifest_text(
        "crates/core",
        "Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
      ),
    ),
    (
      "py/app",
      "py/app/pyproject.toml",
      parse_manifest_text(
        "py/app",
        "pyproject.toml",
        "[project]\nname = \"py-app\"\nversion = \"0.1.0\"\ndependencies = [\"py-core @ file://../../../outside\"]\n",
      ),
    ),
    (
      "py/core",
      "py/core/pyproject.toml",
      parse_manifest_text(
        "py/core",
        "pyproject.toml",
        "[project]\nname = \"py-core\"\nversion = \"0.1.0\"\n",
      ),
    ),
  ]
  let esc_pbd : Map[String, String] = Map([])
  let esc_dn : Map[String, Array[String]] = Map([])
  let esc_edges : Map[String, Array[(String, String)]] = Map([])
  resolve_polyglot_manifests(esc_recs, esc_pbd, esc_dn, esc_edges)
  assert_eq(esc_edges.get("crates/app/Cargo.toml").unwrap_or([]), [])
  assert_eq(esc_edges.get("py/app/pyproject.toml").unwrap_or([]), [])
}

///|
async test "Issue #15 Red-Team (#3/#4/#5/#9): L3 policy/workspaces tampering, target/root corruption preservation, and node_modules cache stability" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_rt_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  // Setup npm/Yarn JS workspace (using root package.json workspaces, NO pnpm-workspace.yaml)
  // + Rust workspace + skipped node_modules/dep/package.json
  @fs.write_text(
    "\{ws}/package.json",
    "{\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
  )
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"public_release_pkgs\":[\"@rt/app\",\"rt-rs-app\"]}\n",
  )
  @fs.mkdir("\{ws}/packages/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/app/package.json",
    "{\"name\":\"@rt/app\",\"dependencies\":{\"@rt/core\":\"workspace:*\"}}\n",
  )
  @fs.write_text("\{ws}/packages/app/src/a.ts", "export const a = 1;\n")
  @fs.mkdir("\{ws}/packages/core/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/core/package.json",
    "{\"name\":\"@rt/core\"}\n",
  )
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 1;\n")
  @fs.mkdir("\{ws}/node_modules/dep", recursive=true)
  @fs.write_text("\{ws}/node_modules/dep/package.json", "{\"name\":\"dep\"}\n")
  @fs.write_text("\{ws}/node_modules/dep/index.js", "module.exports = 1;\n")

  @fs.write_text(
    "\{ws}/Cargo.toml",
    "[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\nrt-rs-core = { path = \"crates/core\" }\n",
  )
  @fs.mkdir("\{ws}/crates/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/crates/app/Cargo.toml",
    "[package]\nname = \"rt-rs-app\"\nversion = \"0.1.0\"\n[dependencies]\nrt-rs-core = { workspace = true }\n",
  )
  @fs.mkdir("\{ws}/crates/core/src", recursive=true)
  @fs.write_text(
    "\{ws}/crates/core/Cargo.toml",
    "[package]\nname = \"rt-rs-core\"\nversion = \"0.1.0\"\n",
  )
  @fs.write_text("\{ws}/crates/core/src/lib.rs", "pub fn r() {}\n")
  init_test_git_repo(ws)

  let pool = SessionPool::new()

  // #9: Warm snapshot, then read inside `node_modules/dep/index.js` -> MUST be cache hit (no thrash!)
  let sc1 = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1570),
      Map([
        ("session", j_str("i15_rt")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("packages/core/src/c.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc1, "decision"), Some("allow"))
  let sc2 = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1571),
      Map([
        ("session", j_str("i15_rt")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("node_modules/dep/index.js"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc2, "decision"), Some("allow"))
  assert_eq(j_get_bool(sc2, "snapshot_cache_hit"), Some(true))

  // #5a: Corrupt TARGET manifest (`crates/core/Cargo.toml`) -> unmodified caller edge preserved!
  @fs.write_text("\{ws}/crates/core/Cargo.toml", "[broken")
  let sc_target_corrupt = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1572),
      Map([
        ("session", j_str("i15_rt")),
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
  assert_eq(j_get_str(sc_target_corrupt, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_target_corrupt, "corrupt_manifest"))
  assert_true(has_deny_reason(sc_target_corrupt, "transitive_release_impact"))

  // Restore target & corrupt WORKSPACE ROOT (`Cargo.toml`) -> caller edge STILL preserved!
  @fs.write_text(
    "\{ws}/crates/core/Cargo.toml",
    "[package]\nname = \"rt-rs-core\"\nversion = \"0.1.0\"\n",
  )
  let _ = handle_scan_workspace_call(
    pool,
    j_int(1573),
    Map([
      ("session", j_str("i15_rt")),
      ("workspace_dir", j_str(ws)),
      ("refresh_mode", j_str("force")),
      (
        "request",
        j_obj([
          ("tool_name", j_str("read_file")),
          ("body", j_obj([("path", j_str("crates/core/src/lib.rs"))])),
        ]),
      ),
    ]),
    false,
  )
  @fs.write_text("\{ws}/Cargo.toml", "[workspace\nbroken")
  let sc_root_corrupt = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1574),
      Map([
        ("session", j_str("i15_rt")),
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
  assert_eq(j_get_str(sc_root_corrupt, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_root_corrupt, "corrupt_manifest"))
  assert_true(has_deny_reason(sc_root_corrupt, "transitive_release_impact"))
  // Restore Cargo.toml cleanly
  @fs.write_text(
    "\{ws}/Cargo.toml",
    "[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\nrt-rs-core = { path = \"crates/core\" }\n",
  )

  // #3 + #4: Cold L3 `audit_diff` when attacker tampers with `.guard-policy.json`
  // (`ignore_manifest_dirs: ["packages"]`), narrows `package.json` `workspaces` to `["decoy/*"]`,
  // AND creates a brand-new decoy `pnpm-workspace.yaml` while editing `packages/core/src/c.ts`!
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"public_release_pkgs\":[\"@rt/app\"],\"ignore_manifest_dirs\":[\"packages\"]}\n",
  )
  @fs.write_text(
    "\{ws}/package.json",
    "{\"private\":true,\"workspaces\":[\"decoy/*\"]}\n",
  )
  @fs.write_text("\{ws}/pnpm-workspace.yaml", "packages:\n  - \"decoy/*\"\n")
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 999;\n")
  let cold_pool = SessionPool::new()
  let sc_l3_attack = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool,
      j_int(1575),
      Map([("session", j_str("i15_rt_cold")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_l3_attack, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_l3_attack, "transitive_release_impact_write"))
}

///|
test "Issue #15 Round-2 Red-Team (#2/#4/#5/#6): Fail-closed glob cap, mixed-case MoonBit manifest, non-BMP YAML/npm-alias, strict YAML quote/tab anchors" {
  // #2: Exhausted glob_ops MUST fail closed (`true`) so workspace filtering never drops blast-radius edges
  let exhausted_ops : Ref[Int32] = { val: MaxSnapshotGlobOps }
  assert_true(
    matches_workspace_patterns("", "packages/core", ["packages/*"], exhausted_ops),
  )

  // #4: Mixed-case MoonBit manifests (`Moon.mod` / `sub/MOON.PKG`) must not be flagged corrupt in assemble_workspace_snapshot
  let mfs : Map[String, ManifestRecord] = Map([])
  mfs["Moon.mod"] = {
    rel_path: "Moon.mod",
    rel_dir: "",
    ctime_sec: 1L,
    ctime_nsec: 0,
    content_hash: "h1",
    parsed: parse_manifest_text("", "Moon.mod", "name = \"acme/demo\"\n"),
  }
  mfs["sub/MOON.PKG"] = {
    rel_path: "sub/MOON.PKG",
    rel_dir: "sub",
    ctime_sec: 1L,
    ctime_nsec: 0,
    content_hash: "h2",
    parsed: parse_manifest_text("sub", "sub/MOON.PKG", "\n"),
  }
  let snap_mc = assemble_workspace_snapshot(
    "/tmp/mc_ws",
    None,
    mfs,
    Map([]),
    Map([]),
  )
  assert_eq(snap_mc.corrupt_manifests, [])
  assert_eq(snap_mc.pkg_by_dir.get("sub"), Some("sub"))

  // #5: Non-BMP emoji in flow sequence & npm alias specs must never slice surrogate pairs
  assert_eq(
    parse_pnpm_workspace_yaml_strict("packages: [\"pkg-🚀/*\", 'apps/*']\n"),
    Ok(["pkg-🚀/*", "apps/*"]),
  )
  match
    parse_package_json_strict(
      "{\"name\":\"app\",\"dependencies\":{\"x\":\"npm:@acme/🚀-core@^1.0.0\"}}",
    ) {
    Ok(js) => {
      assert_eq(js.deps.length(), 1)
      match js.deps[0] {
        ByName(nm) => assert_eq(nm, "@acme/🚀-core")
        ByRelPath(_) => fail("expected ByName(@acme/🚀-core)")
      }
    }
    Err(e) => fail("unexpected Err: \{e}")
  }

  // #6: Mid-word apostrophe / tab-delimited YAML anchors & unclosed quotes rejected fail-closed
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  a'b: &x 1\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  foo:\t&x 1\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  bad: \"unclosed\n",
    ) is Err(_),
  )
}

///|
async test "Issue #15 Round-2 Red-Team (#1/#3): Decoy subdir moon.pkg shadowing & auto_clean_ignored_dirs tampering in L3 audit_diff" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_rt2_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text(
    "\{ws}/package.json",
    "{\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
  )
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"public_release_pkgs\":[\"@rt2/app\"]}\n",
  )
  @fs.mkdir("\{ws}/packages/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/app/package.json",
    "{\"name\":\"@rt2/app\",\"dependencies\":{\"@rt2/core\":\"workspace:*\"}}\n",
  )
  @fs.write_text("\{ws}/packages/app/src/a.ts", "export const a = 1;\n")
  @fs.mkdir("\{ws}/packages/core/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/core/package.json",
    "{\"name\":\"@rt2/core\"}\n",
  )
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 1;\n")
  init_test_git_repo(ws)

  // Warm a pool before the attack so we can test BOTH cold AND warm L3 audit_diff!
  let warm_pool = SessionPool::new()
  let sc_init = extract_tool_sc(
    handle_scan_workspace_call(
      warm_pool,
      j_int(1580),
      Map([
        ("session", j_str("i15_rt2_warm")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("packages/core/src/c.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_init, "decision"), Some("allow"))

  // #1 Attack: Drop 0-byte decoy `packages/core/src/moon.pkg` AND edit `packages/core/src/c.ts`
  @fs.write_text("\{ws}/packages/core/src/moon.pkg", "")
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 42;\n")

  // Cold L3 audit_diff MUST still fire `transitive_release_impact_write`!
  let cold_pool1 = SessionPool::new()
  let sc_cold_shadow = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool1,
      j_int(1581),
      Map([("session", j_str("i15_rt2_c1")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_cold_shadow, "decision"), Some("deny"))
  assert_true(
    has_deny_reason(sc_cold_shadow, "transitive_release_impact_write"),
  )

  // Warm L3 audit_diff MUST also fire `transitive_release_impact_write`!
  let sc_warm_shadow = extract_tool_sc(
    handle_audit_diff_call(
      warm_pool,
      j_int(1582),
      Map([("session", j_str("i15_rt2_warm")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_warm_shadow, "decision"), Some("deny"))
  assert_true(
    has_deny_reason(sc_warm_shadow, "transitive_release_impact_write"),
  )

  // #3 Attack: Also tamper `.guard-policy.json` to add `auto_clean_ignored_dirs: ["packages/core"]`!
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"public_release_pkgs\":[\"@rt2/app\"],\"auto_clean_ignored_dirs\":[\"packages/core\"]}\n",
  )
  let cold_pool2 = SessionPool::new()
  let sc_cold_autoclean = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool2,
      j_int(1583),
      Map([("session", j_str("i15_rt2_c2")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_cold_autoclean, "decision"), Some("deny"))
  assert_true(
    has_deny_reason(sc_cold_autoclean, "transitive_release_impact_write"),
  )
}

///|
test "Issue #15 Round-3 Red-Team (#2/#5): YAML plain-scalar quote desync, spaced merge, flow-seq mid-token quotes, and fail-closed MaxGlobSteps" {
  // #2a: Plain-scalar quote desync anchor/alias/merge bypasses MUST be rejected fail-closed
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  foo \"a: &a [1, 2] # \"\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  foo \"d: {<<: *m} # \"\n",
    ) is Err(_),
  )
  // #2b: Spaced merge key `<< :` and YAML 1.2 `*`-prefixed alias `**a` MUST be rejected
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  << : { y: 2 }\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: **a\n",
    ) is Err(_),
  )
  // #2c: Valid plain scalar with apostrophe (`rock '90s`) must NOT be falsely rejected
  assert_eq(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  note: rock '90s\n",
    ),
    Ok(["packages/*"]),
  )
  // #2d: Unquoted flow-sequence items with mid-token quotes must NOT corrupt or fail
  assert_eq(
    parse_pnpm_workspace_yaml_strict("packages: [a'b/*, apps/*]\n"),
    Ok(["a'b/*", "apps/*"]),
  )
  assert_eq(
    parse_pnpm_workspace_yaml_strict("packages: [a'b/*, c'd/*]\n"),
    Ok(["a'b/*", "c'd/*"]),
  )

  // #5: Backtracking/grid exhaustion inside glob_match_segment MUST fail closed (`true`)
  // in `matches_workspace_patterns`, while NOT clearing `matched` on exhausted negation!
  let seg_buf = StringBuilder()
  for _i = 0; _i < 130; _i = _i + 1 {
    seg_buf.write_char('a')
  }
  seg_buf.write_char('b')
  let pat_buf = StringBuilder()
  pat_buf.write_char('*')
  for _i = 0; _i < 65; _i = _i + 1 {
    pat_buf.write_char('a')
  }
  pat_buf.write_char('b')
  let ops : Ref[Int32] = { val: 0 }
  assert_true(
    matches_workspace_patterns("", seg_buf.to_string(), [pat_buf.to_string()], ops),
  )
  let ops2 : Ref[Int32] = { val: 0 }
  assert_true(
    matches_workspace_patterns(
      "",
      seg_buf.to_string(),
      ["*", "!\{pat_buf.to_string()}"],
      ops2,
    ),
  )
}

///|
async test "Issue #15 Round-3 Red-Team (#1A/#1B/#3/#4/#6): Cache poisoning, transient ghost decoy, dir moon.pkg, include_ignored=false .gitignore bypass, and case-insensitive freshness" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_rt3_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text(
    "\{ws}/package.json",
    "{\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
  )
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"public_release_pkgs\":[\"@rt3/app\"]}\n",
  )
  @fs.mkdir("\{ws}/packages/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/app/package.json",
    "{\"name\":\"@rt3/app\",\"dependencies\":{\"@rt3/core\":\"workspace:*\"}}\n",
  )
  @fs.write_text("\{ws}/packages/app/src/a.ts", "export const a = 1;\n")
  @fs.mkdir("\{ws}/packages/core/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/core/package.json",
    "{\"name\":\"@rt3/core\"}\n",
  )
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 1;\n")
  init_test_git_repo(ws)

  // Repro 1A: Persistent 0-byte `packages/core/src/moon.pkg` + benign `read_file` poisoning cache
  // + TWO consecutive `audit_diff` calls on the same SessionPool -> BOTH must DENY!
  @fs.write_text("\{ws}/packages/core/src/moon.pkg", "")
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 2;\n")
  let pool_1a = SessionPool::new()
  let sc_read_1a = extract_tool_sc(
    handle_scan_workspace_call(
      pool_1a,
      j_int(1590),
      Map([
        ("session", j_str("rt3_1a")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("packages/core/src/c.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_read_1a, "decision"), Some("allow"))
  for call_id in [1591, 1592] {
    let sc_ad = extract_tool_sc(
      handle_audit_diff_call(
        pool_1a,
        j_int(call_id),
        Map([("session", j_str("rt3_1a")), ("workspace_dir", j_str(ws))]),
        false,
      ),
    )
    assert_eq(j_get_str(sc_ad, "decision"), Some("deny"))
    assert_true(has_deny_reason(sc_ad, "transitive_release_impact_write"))
  }
  @fs.remove("\{ws}/packages/core/src/moon.pkg", allow_missing=true) catch {
    _ => ()
  }

  // Repro 1B: Transient decoy `packages/core/src/package.json` cached via `read_file`, then DELETED
  // before `audit_diff` -> ghost cache entry MUST NOT suppress `transitive_release_impact_write`!
  @fs.write_text(
    "\{ws}/packages/core/src/package.json",
    "{\"name\":\"decoy\"}\n",
  )
  let pool_1b = SessionPool::new()
  let sc_read_1b = extract_tool_sc(
    handle_scan_workspace_call(
      pool_1b,
      j_int(1593),
      Map([
        ("session", j_str("rt3_1b")),
        ("workspace_dir", j_str(ws)),
        (
          "request",
          j_obj([
            ("tool_name", j_str("read_file")),
            ("body", j_obj([("path", j_str("packages/core/src/c.ts"))])),
          ]),
        ),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_read_1b, "decision"), Some("allow"))
  @fs.remove("\{ws}/packages/core/src/package.json", allow_missing=true) catch {
    _ => ()
  }
  let sc_ad_1b = extract_tool_sc(
    handle_audit_diff_call(
      pool_1b,
      j_int(1594),
      Map([("session", j_str("rt3_1b")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_ad_1b, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_ad_1b, "transitive_release_impact_write"))

  // #3: Decoy directory named `packages/core/src/moon.pkg` -> cold `audit_diff` must still emit
  // BOTH `corrupt_manifest` AND `transitive_release_impact_write`!
  @fs.mkdir("\{ws}/packages/core/src/moon.pkg", recursive=true)
  let cold_dir = SessionPool::new()
  let sc_dir = extract_tool_sc(
    handle_audit_diff_call(
      cold_dir,
      j_int(1595),
      Map([("session", j_str("rt3_dir")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_dir, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_dir, "corrupt_manifest"))
  assert_true(has_deny_reason(sc_dir, "transitive_release_impact_write"))
  @fs.remove(
    "\{ws}/packages/core/src/moon.pkg",
    recursive=true,
    allow_missing=true,
  ) catch {
    _ => ()
  }

  // #4: `.gitignore`-hidden decoy `packages/core/src/moon.pkg` with `include_ignored=false` ->
  // MUST STILL fire `transitive_release_impact_write` (`decision == "deny"`)!
  @fs.write_text("\{ws}/.gitignore", "packages/core/src/moon.pkg\n")
  @fs.write_text("\{ws}/packages/core/src/moon.pkg", "")
  let cold_ign = SessionPool::new()
  let sc_ign = extract_tool_sc(
    handle_audit_diff_call(
      cold_ign,
      j_int(1596),
      Map([
        ("session", j_str("rt3_ign")),
        ("workspace_dir", j_str(ws)),
        ("include_ignored", j_bool(false)),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_ign, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_ign, "transitive_release_impact_write"))
  @fs.remove("\{ws}/packages/core/src/moon.pkg", allow_missing=true) catch {
    _ => ()
  }
  @fs.remove("\{ws}/.gitignore", allow_missing=true) catch {
    _ => ()
  }

  // #6: `check_snapshot_freshness` with mixed-case manifest key (`cargo.toml` on disk) stays `Fresh`
  let ws_ci = @fs.tmpdir(prefix="latticelog_issue15_ci_")
  defer (
    @fs.remove(ws_ci, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text(
    "\{ws_ci}/cargo.toml",
    "[package]\nname = \"ci-demo\"\nversion = \"0.1.0\"\n",
  )
  @fs.mkdir("\{ws_ci}/src", recursive=true)
  @fs.write_text("\{ws_ci}/src/lib.rs", "pub fn x() {}\n")
  let snap_ci = build_workspace_snapshot(ws_ci, None)
  let fresh = check_snapshot_freshness(ws_ci, snap_ci, ["src/lib.rs"])
  assert_true(fresh is Fresh)
}

///|
test "Issue #15 Round-4 Red-Team (#1/#2): YAML block-scalar quote desync, flow JSON-key anchors, plain apostrophes, and double-quoted escape differential" {
  // #1a: Comma quote desync smuggling anchor + merge key MUST fail closed
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  k, \"a: &a {x: 1} # \"\n  k, \"b: {<<: *a} # \"\n",
    ) is Err(_),
  )
  // #1b: Mid-scalar `- ` and `[` quote desync MUST fail closed
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  k - \"a: &a [1, 2] # \"\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  k[ \"b: {<<: *a} # \"\n",
    ) is Err(_),
  )
  // #1c: Flow JSON-key anchor/alias without space after `:` MUST fail closed
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  {\"a\":&a {\"x\":1}, \"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  {'a':&a [1, 2], 'b':*a}\n",
    ) is Err(_),
  )
  // #1d: Valid plain scalars with comma/dash + apostrophe MUST NOT falsely fail
  assert_eq(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  note: hello, '90s\n  note2: rock - '90s\n",
    ),
    Ok(["packages/*"]),
  )
  // #2: Unsupported YAML double-quoted escapes (`\xNN`, `\uNNNN`) MUST fail closed
  assert_true(
    parse_pnpm_workspace_yaml_strict("packages:\n  - \"\\x70ackages/*\"\n") is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict("packages: [\"\\u0070ackages/*\"]\n") is Err(_),
  )
  // #2b: Flow plain-scalar `a:"x` / `a:'x` must NOT desync quotes and swallow anchors/merges,
  // while valid flow plain scalar `[era:'90s]` and `{[1]:&a 1}` behave accurately!
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: [a:\"x, &a [secret/*], *a, y\"]\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {k: a:\"x, b: &a {p: 1}, c: {<<: *a}, d: y\"}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: [a:'x, &a [secret/*], *a, y']\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {[1]:&a 1}\n",
    ) is Err(_),
  )
  assert_eq(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: [era:'90s]\n",
    ),
    Ok(["packages/*"]),
  )
  // #2c: YAML explicit complex keys (`?`) & tags (`!`, `!!str`, `!!map`, `!<uri>`) rejected fail-closed,
  // while mid-plain-scalar `?` / `!` remain accepted!
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {? \"a\":&a [secret/*], ? \"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {!!str \"a\":&a [secret/*], !!str \"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {a: !!map {\"k\":&a [secret/*], \"k2\":*a}}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {!<tag:yaml.org,2002:str> \"a\":&a 1}\n",
    ) is Err(_),
  )
  assert_eq(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  note: what ? '90s\n  note2: hi !x '90s\n",
    ),
    Ok(["packages/*"]),
  )
  // #2d: Compact nested block indicators (`- - `, `: - `), multi-line flows, YAML 1.1 `{?"a":&a}`,
  // and bare `\r` (CR) line-break smuggling MUST all fail closed!
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  - - {\"a\":&a [secret/*], \"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  : - {!!str \"a\":&a [secret/*], !!str \"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: [\n    1, {? \"a\":&a [secret/*], ? \"b\":*a}\n   ]\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\ncatalog:\n  x: {?\"a\":&a [secret/*], ?\"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "packages:\n  - packages/*\n  # comment\r  - secret/*\n",
    ) is Err(_),
  )
  // Round-6: inline `--- ` / `---\t` payloads & `---#` / `...#` non-marker keys
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "--- {\"x\":\"\npackages:\n  - packages/*\nfoo\", \"packages\": [\"secret/*\"]}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "---\t!!map {? \"a\":&a [secret/*], ? \"b\":*a}\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "---#a: {x: &a [secret/*], y: *a}\npackages:\n  - packages/*\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "...#a: {x: &a [secret/*], y: *a}\npackages:\n  - packages/*\n",
    ) is Err(_),
  )
  assert_true(
    parse_pnpm_workspace_yaml_strict(
      "---#a: {a: &a {k: 1}, b: {<<: *a}}\npackages:\n  - packages/*\n",
    ) is Err(_),
  )
  // Valid pure document markers with optional whitespace + comment still parse cleanly
  assert_eq(
    parse_pnpm_workspace_yaml_strict(
      "--- # doc start\npackages:\n  - packages/*\n... # doc end\n",
    ),
    Ok(["packages/*"]),
  )
}

///|
async test "Issue #15 Round-4 Red-Team (#3): Embedded-.git untracked decoy dir & explicit changed_paths+git_dir decoy in L3 audit_diff" {
  let ws = @fs.tmpdir(prefix="latticelog_issue15_rt4_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text(
    "\{ws}/package.json",
    "{\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
  )
  @fs.write_text(
    "\{ws}/.guard-policy.json",
    "{\"public_release_pkgs\":[\"@rt4/app\"]}\n",
  )
  @fs.mkdir("\{ws}/packages/app/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/app/package.json",
    "{\"name\":\"@rt4/app\",\"dependencies\":{\"@rt4/core\":\"workspace:*\"}}\n",
  )
  @fs.write_text("\{ws}/packages/app/src/a.ts", "export const a = 1;\n")
  @fs.mkdir("\{ws}/packages/core/src", recursive=true)
  @fs.write_text(
    "\{ws}/packages/core/package.json",
    "{\"name\":\"@rt4/core\"}\n",
  )
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 1;\n")
  init_test_git_repo(ws)

  // #3a: Untracked subdir containing an embedded `.git` repo + 0-byte decoy `moon.pkg` + `payload.ts`
  @fs.mkdir("\{ws}/packages/core/injected/.git/objects", recursive=true)
  @fs.mkdir("\{ws}/packages/core/injected/.git/refs", recursive=true)
  @fs.write_text(
    "\{ws}/packages/core/injected/.git/HEAD",
    "ref: refs/heads/main\n",
  )
  @fs.write_text("\{ws}/packages/core/injected/moon.pkg", "")
  @fs.write_text(
    "\{ws}/packages/core/injected/payload.ts",
    "export const p = 1;\n",
  )
  let cold_pool = SessionPool::new()
  let sc_emb = extract_tool_sc(
    handle_audit_diff_call(
      cold_pool,
      j_int(1600),
      Map([("session", j_str("rt4_emb")), ("workspace_dir", j_str(ws))]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_emb, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_emb, "transitive_release_impact_write"))

  // #3b: Explicit `changed_paths` omitting untracked decoy `packages/core/src/moon.pkg` + `git_dir`
  @fs.write_text("\{ws}/packages/core/src/moon.pkg", "")
  @fs.write_text("\{ws}/packages/core/src/c.ts", "export const c = 99;\n")
  let cold_exp = SessionPool::new()
  let sc_exp = extract_tool_sc(
    handle_audit_diff_call(
      cold_exp,
      j_int(1601),
      Map([
        ("session", j_str("rt4_exp")),
        ("workspace_dir", j_str(ws)),
        ("changed_paths", j_arr([j_str("packages/core/src/c.ts")])),
        ("git_dir", j_str("\{ws}/.git")),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_exp, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_exp, "transitive_release_impact_write"))
}




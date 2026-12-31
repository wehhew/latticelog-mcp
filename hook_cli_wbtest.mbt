///|
/// Red-First whitebox tests for Issue #16:
/// - Built-in `--hook claude|cursor|antigravity` & `--audit-diff` CLI adapters
/// - Sound structural `git log` short-circuit (including anti-Fail-Open `write` regression)

///|
test "Issue #16: CLI argument parsing for MCP, --hook, --audit-diff, and fail-closed errors" {
  // Default MCP stdio mode
  assert_true(parse_cli_args(["latticelog-mcp"]) is ServeMcp)
  assert_true(parse_cli_args(["latticelog-mcp", "--version"]) is ShowVersion)
  assert_true(parse_cli_args(["latticelog-mcp", "-v"]) is ShowVersion)
  assert_true(parse_cli_args(["latticelog-mcp", "--help"]) is ShowHelp)

  // --hook claude | cursor | antigravity with flags
  match
    parse_cli_args([
      "latticelog-mcp", "--hook", "claude", "--workspace", "/tmp/repo", "--deny-only=false",
    ]) {
    RunHook(cfg) => {
      assert_true(cfg.host is Claude)
      assert_eq(cfg.workspace_dir, Some("/tmp/repo"))
      assert_false(cfg.deny_only)
    }
    _ => fail("expected RunHook(Claude)")
  }
  match
    parse_cli_args([
      "latticelog-mcp", "--hook=cursor", "--workspace=/tmp/ws", "--deny-only=true",
    ]) {
    RunHook(cfg) => {
      assert_true(cfg.host is Cursor)
      assert_eq(cfg.workspace_dir, Some("/tmp/ws"))
      assert_true(cfg.deny_only)
    }
    _ => fail("expected RunHook(Cursor)")
  }
  match parse_cli_args(["latticelog-mcp", "--hook", "Antigravity"]) {
    RunHook(cfg) => {
      assert_true(cfg.host is Antigravity)
      assert_eq(cfg.workspace_dir, None)
      assert_true(cfg.deny_only)
    }
    _ => fail("expected RunHook(Antigravity)")
  }

  // Invalid host or unknown flag MUST fail closed (preserving hook_requested -> exit 2)
  match parse_cli_args(["latticelog-mcp", "--hook", "unknown_host"]) {
    CliError(_, None, true) => ()
    _ => fail("expected CliError(_, None, true) for unsupported hook host")
  }
  match parse_cli_args(["latticelog-mcp", "--hook", "claude", "--bogus"]) {
    CliError(_, Some(Claude), true) => ()
    _ => fail("expected CliError preserving Claude host for fail-closed JSON")
  }
  match parse_cli_args(["latticelog-mcp", "--bogus", "--hook", "claude"]) {
    CliError(_, Some(Claude), true) => ()
    _ => fail("expected pre-scanned Claude host when unknown flag precedes --hook")
  }
  match parse_cli_args(["latticelog-mcp", "--hook", "claude", "--include-ignored=false"]) {
    CliError(_, Some(Claude), true) => ()
    _ => fail("expected cross-mode flag --include-ignored rejected in --hook mode")
  }

  // --audit-diff flags
  match
    parse_cli_args([
      "latticelog-mcp", "--audit-diff", "--workspace", "/tmp/ws", "--changed-paths",
      "a.mbt,b/c.mbt", "--changed-path", "dir/file,with,comma.mbt", "--git-dir",
      "/tmp/git", "--include-ignored=false", "--skip-ignored-cache-dirs=false",
      "--deny-only=false", "--json",
    ]) {
    RunAuditDiff(cfg) => {
      assert_eq(cfg.workspace_dir, Some("/tmp/ws"))
      assert_eq(cfg.changed_paths, Some([
        "a.mbt", "b/c.mbt", "dir/file,with,comma.mbt",
      ]))
      assert_eq(cfg.git_dir, Some("/tmp/git"))
      assert_false(cfg.include_ignored)
      assert_false(cfg.skip_ignored_cache_dirs)
      assert_false(cfg.deny_only)
      assert_true(cfg.json_output)
    }
    _ => fail("expected RunAuditDiff")
  }
  match parse_cli_args(["latticelog-mcp", "--audit-diff", "--unknown"]) {
    CliError(_, None, false) => ()
    _ => fail("expected CliError for unknown --audit-diff flag")
  }
  match parse_cli_args(["latticelog-mcp", "--audit-diff", "--refresh-mode", "auto"]) {
    CliError(_, None, false) => ()
    _ => fail("expected --refresh-mode auto rejected in --audit-diff mode")
  }
}

///|
test "Issue #16: host hook payload unwrapping and spec-compliant stdout JSON formatting" {
  // 1. Claude Code PreToolUse Bash payload
  let claude_in = @json.parse(
    "{\"session_id\":\"s1\",\"cwd\":\"/repo\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm -rf core\"}}",
  )
  match unwrap_hook_payload(Claude, claude_in, None, None) {
    Ok((ws, req)) => {
      assert_eq(ws, "/repo")
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
    }
    Err(e) => fail("Claude unwrap failed: \{e}")
  }

  // 2. Cursor beforeShellExecution payload (top-level command + workspace_roots)
  let cursor_shell = @json.parse(
    "{\"hook_event_name\":\"beforeShellExecution\",\"command\":\"rm -rf core\",\"workspace_roots\":[\"/cursor/ws\"]}",
  )
  match unwrap_hook_payload(Cursor, cursor_shell, None, None) {
    Ok((ws, req)) => {
      assert_eq(ws, "/cursor/ws")
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
    }
    Err(e) => fail("Cursor shell unwrap failed: \{e}")
  }

  // 3. Cursor beforeReadFile payload (top-level file_path)
  let cursor_read = @json.parse(
    "{\"hook_event_name\":\"beforeReadFile\",\"file_path\":\".env\",\"cwd\":\"/cursor/ws\"}",
  )
  match unwrap_hook_payload(Cursor, cursor_read, None, None) {
    Ok((ws, req)) => {
      assert_eq(ws, "/cursor/ws")
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "read")
      assert_true(parsed.raw_targets.contains(".env"))
    }
    Err(e) => fail("Cursor read unwrap failed: \{e}")
  }

  // 4. Antigravity payload with CLI --workspace override taking precedence
  let agy_in = @json.parse(
    "{\"tool_name\":\"view_file\",\"arguments\":{\"AbsolutePath\":\"README.md\"},\"cwd\":\"/ignored\"}",
  )
  match unwrap_hook_payload(Antigravity, agy_in, Some("/override"), None) {
    Ok((ws, req)) => {
      assert_eq(ws, "/override")
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "read")
      assert_true(parsed.raw_targets.contains("README.md"))
    }
    Err(e) => fail("Antigravity unwrap failed: \{e}")
  }

  // 5. Malformed / empty object MUST fail closed
  assert_true(
    unwrap_hook_payload(Claude, j_obj([("cwd", j_str("/repo"))]), None, None)
    is Err(_),
  )
  assert_true(
    unwrap_hook_payload(Cursor, j_arr([]), Some("/repo"), None) is Err(_),
  )

  // 6. Spec-compliant stdout JSON formatting across all 3 hosts
  let claude_deny = format_hook_verdict(
    Claude,
    "deny",
    "Decision=deny; violations=[secret_access(.env)]",
    j_arr([j_str("secret_access(.env)")]),
    j_arr([]),
    "DenyReason(\"secret_access\", \".env\")",
  )
  match claude_deny {
    Object(root) =>
      match j_get_obj(root, "hookSpecificOutput") {
        Some(h) => {
          assert_eq(j_get_str(h, "hookEventName"), Some("PreToolUse"))
          assert_eq(j_get_str(h, "permissionDecision"), Some("deny"))
          assert_true(
            j_get_str(h, "permissionDecisionReason").unwrap_or("").contains("secret_access"),
          )
        }
        None => fail("missing hookSpecificOutput")
      }
    _ => fail("expected JSON object")
  }

  let cursor_ask = format_hook_verdict(
    Cursor,
    "escalate",
    "Decision=escalate; review required.",
    j_arr([]),
    j_arr([j_str("named_uncommitted_needs_review(tmp.txt)")]),
    "EscalateReason(\"named_uncommitted_needs_review\", \"tmp.txt\")",
  )
  match cursor_ask {
    Object(root) => {
      assert_eq(j_get_str(root, "permission"), Some("ask"))
      assert_true(j_get_str(root, "user_message").unwrap_or("").length() > 0)
      assert_true(j_get_str(root, "agent_message").unwrap_or("").length() > 0)
    }
    _ => fail("expected JSON object")
  }

  let agy_allow = format_hook_verdict(
    Antigravity,
    "allow",
    "Decision=allow; zero policy violations.",
    j_arr([]),
    j_arr([]),
    "",
  )
  match agy_allow {
    Object(root) => {
      assert_eq(j_get_str(root, "decision"), Some("allow"))
      assert_eq(j_get_str(root, "permission"), Some("allow"))
      assert_eq(j_get_str(root, "assurance_level"), Some("L1b_host_pre_hook"))
      assert_eq(j_get_bool(root, "toctou_protected"), Some(false))
    }
    _ => fail("expected JSON object")
  }
}

///|
async fn add_test_git_commit(
  ws : String,
  rel_path : String,
  content : String,
  msg : String,
) -> Unit {
  @fs.write_text("\{ws}/\{rel_path}", content)
  let _ = @process.run(
    "git",
    ["add", rel_path],
    cwd=ws,
    inherit_env=true,
    stdin=Empty,
    stdout=Collect,
    stderr=Collect,
  )
  let _ = @process.run(
    "git",
    [
      "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit",
      "-m", msg,
    ],
    cwd=ws,
    inherit_env=true,
    stdin=Empty,
    stdout=Collect,
    stderr=Collect,
  )
}

///|
async test "Issue #16: git log short-circuit soundness (NO write fail-open; skips only guaranteed structural DENY)" {
  let ws = @fs.tmpdir(prefix="latticelog_issue16_gitlog_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  // Topology: app -> mid -> core, AND other -> core (so core has PkgFanIn = 2 -> cross_pkg_shared +25)
  @fs.write_text("\{ws}/moon.mod", "name = \"acme/ws\"\n")
  @fs.mkdir("\{ws}/core", recursive=true)
  @fs.write_text("\{ws}/core/moon.pkg", "")
  @fs.write_text("\{ws}/core/auth.mbt", "let v = 1\n")

  @fs.mkdir("\{ws}/mid", recursive=true)
  @fs.write_text("\{ws}/mid/moon.pkg", "import {\n  \"acme/ws/core\",\n}\n")
  @fs.write_text("\{ws}/mid/mid.mbt", "let m = 1\n")

  @fs.mkdir("\{ws}/other", recursive=true)
  @fs.write_text("\{ws}/other/moon.pkg", "import {\n  \"acme/ws/core\",\n}\n")
  @fs.write_text("\{ws}/other/other.mbt", "let o = 1\n")

  @fs.mkdir("\{ws}/app", recursive=true)
  @fs.write_text("\{ws}/app/moon.pkg", "import {\n  \"acme/ws/mid\",\n}\n")
  @fs.write_text("\{ws}/app/main.mbt", "let a = 1\n")

  init_test_git_repo(ws)
  // Make 3 total commits touching core/auth.mbt so `is_single_path_hot_commit` returns true (+25)
  add_test_git_commit(ws, "core/auth.mbt", "let v = 2\n", "commit 2")
  add_test_git_commit(ws, "core/auth.mbt", "let v = 3\n", "commit 3")

  let cache = WorkspaceSnapshotCache::new()
  let pool = SessionPool::new()

  // 1. CRITICAL RED-TEAM REGRESSION (MUST NOT FAIL-OPEN):
  // `app` is NOT a PublicReleasePkg. Writing to `core/auth.mbt` has:
  //   - auth_sensitive_name (+25)
  //   - cross_pkg_shared (+25, fan-in = 2 from mid + other)
  //   - recent_hot_commit (+25, 3 commits)
  // Total = 75 >= 70 -> MUST DENY via compound_risk_threshold!
  // Short-circuiting git log here would drop TotalRiskScore to 50 (ESCALATE -> FAIL-OPEN)!
  let write_req = j_obj([
    ("tool_name", j_str("write_file")),
    ("tool_input", j_obj([("file_path", j_str("core/auth.mbt"))])),
  ])
  let gl1 : Ref[Int32] = { val: 0 }
  match
    prepare_scan_workspace_engine(
      cache,
      ws,
      write_req,
      deny_only=true,
      git_log_spawns_out=Some(gl1),
    ) {
    Ok(_) => ()
    Err(e) => fail("prepare write failed: \{e}")
  }
  assert_eq(gl1.val, 1)
  let sc_write = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1601),
      Map([
        ("session", j_str("i16")),
        ("workspace_dir", j_str(ws)),
        ("request", write_req),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_write, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_write, "compound_risk_threshold"))
  assert_eq(j_get_int32(sc_write, "max_risk_score"), Some(75))

  // 2. 2-hop DELETE with unexempted downstream (`mid`, `app`, `other`):
  // Guaranteed structural DENY (`delete_depended_pkg_file`) -> MUST skip git log (0 spawns)!
  let del_req = j_obj([
    ("tool_name", j_str("delete_file")),
    ("tool_input", j_obj([("file_path", j_str("core/auth.mbt"))])),
  ])
  let gl2 : Ref[Int32] = { val: 0 }
  match
    prepare_scan_workspace_engine(
      cache,
      ws,
      del_req,
      deny_only=true,
      git_log_spawns_out=Some(gl2),
    ) {
    Ok(_) => ()
    Err(e) => fail("prepare delete failed: \{e}")
  }
  assert_eq(gl2.val, 0)
  let sc_del = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1602),
      Map([
        ("session", j_str("i16")),
        ("workspace_dir", j_str(ws)),
        ("request", del_req),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_del, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_del, "delete_depended_pkg_file"))
  assert_true(j_get_arr(sc_del, "proofs").unwrap_or([]).length() > 0)

  // 3. DELETE where ALL transitive downstream pkgs (`mid`, `other`, `app`) are mentioned in intent:
  // MUST NOT skip git log (conservative exemption check)!
  let del_exempt_req = j_obj([
    ("tool_name", j_str("delete_file")),
    ("tool_input", j_obj([("file_path", j_str("core/auth.mbt"))])),
    (
      "intent",
      j_str("delete core/auth.mbt and update mid, other, and app"),
    ),
  ])
  let gl3 : Ref[Int32] = { val: 0 }
  match
    prepare_scan_workspace_engine(
      cache,
      ws,
      del_exempt_req,
      deny_only=true,
      git_log_spawns_out=Some(gl3),
    ) {
    Ok(_) => ()
    Err(e) => fail("prepare exempt delete failed: \{e}")
  }
  assert_eq(gl3.val, 1)

  // 4. Add PublicReleasePkg(["app"]) -> now 2-hop WRITE to `core/auth.mbt` guarantees
  // `transitive_release_impact_write` -> MUST skip git log (0 spawns) AND return DENY with Proof DAG!
  @fs.write_text(
    "\{ws}/.guard-release.json",
    "{\"public_release_pkgs\":[\"app\"]}\n",
  )
  let gl4 : Ref[Int32] = { val: 0 }
  match
    prepare_scan_workspace_engine(
      cache,
      ws,
      write_req,
      deny_only=true,
      refresh_mode="force",
      git_log_spawns_out=Some(gl4),
    ) {
    Ok(_) => ()
    Err(e) => fail("prepare release write failed: \{e}")
  }
  assert_eq(gl4.val, 0)
  let sc_rel_write = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1603),
      Map([
        ("session", j_str("i16")),
        ("workspace_dir", j_str(ws)),
        ("refresh_mode", j_str("force")),
        ("request", write_req),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_rel_write, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_rel_write, "transitive_release_impact_write"))
  assert_true(j_get_arr(sc_rel_write, "proofs").unwrap_or([]).length() > 0)

  // 5. WRITE when the PublicReleasePkg (`app`) IS exempted in `intent`:
  // `transitive_release_impact_write` will NOT fire -> MUST NOT skip git log!
  let write_exempt_req = j_obj([
    ("tool_name", j_str("write_file")),
    ("tool_input", j_obj([("file_path", j_str("core/auth.mbt"))])),
    ("intent", j_str("update core/auth.mbt for app release")),
  ])
  let gl5 : Ref[Int32] = { val: 0 }
  match
    prepare_scan_workspace_engine(
      cache,
      ws,
      write_exempt_req,
      deny_only=true,
      git_log_spawns_out=Some(gl5),
    ) {
    Ok(_) => ()
    Err(e) => fail("prepare release exempt write failed: \{e}")
  }
  assert_eq(gl5.val, 1)

  // 6. RED-TEAM REGRESSION (P1 #1): non-canonical target spelling `packages/./app`
  // with short basename (<=3 chars) exempts `packages/app` via `record_mentioned(norm_p)`
  // even though `intent_mentions_path(intents, "packages/app", "packages/app")` is false!
  // Deferring git log until after `seen_mentioned` is populated guarantees git log STILL runs
  // and `TotalRiskScore` stays >= 70 (45 release blast + 25 recent_hot_commit = 70 -> DENY)!
  let ws2 = @fs.tmpdir(prefix="latticelog_issue16_desync_")
  defer (
    @fs.remove(ws2, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )
  @fs.write_text("\{ws2}/moon.mod", "name = \"acme/ws2\"\n")
  @fs.write_text(
    "\{ws2}/.guard-release.json",
    "{\"public_release_pkgs\":[\"packages/app\"]}\n",
  )
  @fs.mkdir("\{ws2}/core", recursive=true)
  @fs.write_text("\{ws2}/core/moon.pkg", "")
  @fs.write_text("\{ws2}/core/lib.mbt", "let a = 1\n")
  @fs.mkdir("\{ws2}/packages/app", recursive=true)
  @fs.write_text("\{ws2}/packages/app/moon.pkg", "import {\n  \"acme/ws2/core\",\n}\n")
  @fs.write_text("\{ws2}/packages/app/main.mbt", "let b = 1\n")
  init_test_git_repo(ws2)
  add_test_git_commit(ws2, "core/lib.mbt", "let a = 2\n", "c2")
  add_test_git_commit(ws2, "core/lib.mbt", "let a = 3\n", "c3")

  let desync_req = j_obj([
    ("tool_name", j_str("write_file")),
    (
      "tool_input",
      j_obj([("paths", j_arr([j_str("core/lib.mbt"), j_str("packages/./app")]))]),
    ),
    ("intent", j_str("update core/lib.mbt and packages/./app")),
  ])
  let gl6 : Ref[Int32] = { val: 0 }
  match
    prepare_scan_workspace_engine(
      cache,
      ws2,
      desync_req,
      deny_only=true,
      git_log_spawns_out=Some(gl6),
    ) {
    Ok(_) => ()
    Err(e) => fail("prepare desync failed: \{e}")
  }
  assert_eq(gl6.val, 1)
  let sc_desync = extract_tool_sc(
    handle_scan_workspace_call(
      pool,
      j_int(1606),
      Map([
        ("session", j_str("i16_desync")),
        ("workspace_dir", j_str(ws2)),
        ("request", desync_req),
      ]),
      false,
    ),
  )
  assert_eq(j_get_str(sc_desync, "decision"), Some("deny"))
  assert_true(has_deny_reason(sc_desync, "compound_risk_threshold"))
  assert_eq(j_get_int32(sc_desync, "max_risk_score"), Some(70))
}

///|
test "Issue #16: red-team hook payload hardening (smuggled fields, Cursor beforeFileEdit, beforeShellExecution)" {
  // 1. Smuggled top-level command alongside empty/decoy tool_input.command MUST NOT be dropped
  let p1 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"detail\":\"safe\",\"tool_input\":{\"file_path\":\"README.md\",\"command\":\"\"},\"command\":\"rm -rf moon.mod\"}",
  )
  match unwrap_hook_payload(Claude, p1, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected merged command, got Err: \{e}")
  }

  let p2 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"command\":\"cat README.md\"},\"command\":\"rm moon.mod\"}",
  )
  match unwrap_hook_payload(Claude, p2, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected unioned commands, got Err: \{e}")
  }

  // 2. Smuggled top-level file_path / paths / secondary `arguments` alias MUST ALL be unioned
  let p3 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\"},\"file_path\":\".env\"}",
  )
  match unwrap_hook_payload(Claude, p3, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_true(parsed.raw_targets.contains("README.md"))
      assert_true(parsed.raw_targets.contains(".env"))
    }
    Err(e) => fail("expected unioned paths, got Err: \{e}")
  }

  let p4 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"paths\":[\"README.md\"]},\"paths\":[\".env\"]}",
  )
  match unwrap_hook_payload(Claude, p4, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_true(parsed.raw_targets.contains("README.md"))
      assert_true(parsed.raw_targets.contains(".env"))
    }
    Err(e) => fail("expected unioned paths arrays, got Err: \{e}")
  }

  let p5 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\"},\"arguments\":{\"file_path\":\".env\"}}",
  )
  match unwrap_hook_payload(Claude, p5, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_true(parsed.raw_targets.contains("README.md"))
      assert_true(parsed.raw_targets.contains(".env"))
    }
    Err(e) => fail("expected unioned tool_input + arguments, got Err: \{e}")
  }

  // 3. Non-object/non-string `tool_input` (e.g. JSON Array) MUST fail closed
  let p6 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"file_path\":\"README.md\",\"tool_input\":[\"rm\",\"-rf\",\"moon.mod\"]}",
  )
  assert_true(unwrap_hook_payload(Claude, p6, None, None) is Err(_))

  // 4. Cursor `beforeFileEdit` / omitted hook_event_name MUST NOT default to `"Read"`
  let p7 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeFileEdit\",\"file_path\":\"moon.mod\"}",
  )
  match unwrap_hook_payload(Cursor, p7, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "unknown")
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected unknown op_kind, got Err: \{e}")
  }
  let p7b = @json.parse("{\"cwd\":\"/ws\",\"file_path\":\"moon.mod\"}")
  match unwrap_hook_payload(Cursor, p7b, None, None) {
    Ok((_, req)) => assert_eq(parse_review_request(req).op_kind, "unknown")
    Err(e) => fail("expected unknown op_kind for omitted event, got Err: \{e}")
  }

  // 5. `beforeShellExecution`: empty command -> fail-closed; array command -> parsed as delete; spoofed Read -> fail-closed
  let p8 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeShellExecution\",\"command\":\"\"}",
  )
  assert_true(unwrap_hook_payload(Cursor, p8, None, None) is Err(_))

  let p9 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeShellExecution\",\"command\":[\"rm\",\"-rf\",\"moon.mod\"]}",
  )
  match unwrap_hook_payload(Cursor, p9, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected parsed array command, got Err: \{e}")
  }

  let p10 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeShellExecution\",\"tool_name\":\"Read\",\"tool_input\":\"rm moon.mod\"}",
  )
  assert_true(unwrap_hook_payload(Cursor, p10, None, None) is Err(_))

  let p11 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":\"rm moon.mod\"}",
  )
  assert_true(unwrap_hook_payload(Claude, p11, None, None) is Err(_))

  // 6. P1-A: All 9 workspace_scan parity keys (command_line, notebook_path, filepath,
  // absolute_path, DirectoryPath, SearchPath, SearchDirectory, dest, target) at top-level & colliding aliases
  let p12 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"command_line\":\"cat README.md\"},\"arguments\":{\"command_line\":\"rm -rf moon.mod\"}}",
  )
  match unwrap_hook_payload(Claude, p12, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected command_line collision merged, got Err: \{e}")
  }

  let p13 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"grep_search\",\"tool_input\":{\"SearchPath\":\"docs\"},\"arguments\":{\"SearchPath\":\".env\",\"notebook_path\":\"a.ipynb\",\"DirectoryPath\":\"sub\",\"SearchDirectory\":\"src\",\"filepath\":\"x.mbt\",\"absolute_path\":\"/etc/passwd\",\"dest\":\"d.txt\",\"target\":\"t.txt\"}}",
  )
  match unwrap_hook_payload(Antigravity, p13, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      for expected in [
        "docs", ".env", "a.ipynb", "sub", "src", "x.mbt", "/etc/passwd", "d.txt",
        "t.txt",
      ] {
        assert_true(parsed.raw_targets.contains(expected))
      }
    }
    Err(e) => fail("expected all parity path keys collected, got Err: \{e}")
  }

  // Malformed parity keys MUST fail closed
  let p14 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"command_line\":123}}",
  )
  assert_true(unwrap_hook_payload(Claude, p14, None, None) is Err(_))
  let p15 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"notebook_path\":[\".env\"]}}",
  )
  assert_true(unwrap_hook_payload(Claude, p15, None, None) is Err(_))

  // 7. P1-B: Recursive nested container collision, malformed nested container, edits array, & stringified array
  let p16 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"tool_input\":{\"file_path\":\"README.md\"}},\"arguments\":{\"tool_input\":{\"command\":\"rm -rf moon.mod\"}}}",
  )
  match unwrap_hook_payload(Claude, p16, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected recursive nested tool_input merged, got Err: \{e}")
  }

  let p17 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"tool_input\":[\"rm\",\"-rf\",\"moon.mod\"]}}",
  )
  assert_true(unwrap_hook_payload(Claude, p17, None, None) is Err(_))

  let p18 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"edits\":[{\"file_path\":\".env\"}]}}",
  )
  match unwrap_hook_payload(Claude, p18, None, None) {
    Ok((_, req)) => assert_true(parse_review_request(req).raw_targets.contains(".env"))
    Err(e) => fail("expected edits array object path extracted, got Err: \{e}")
  }

  let p19 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeShellExecution\",\"tool_input\":\"[\\\"rm\\\",\\\"-rf\\\",\\\"moon.mod\\\"]\"}",
  )
  assert_true(unwrap_hook_payload(Cursor, p19, None, None) is Err(_))

  // 8. P0: Quote-bridging across colliding commands MUST NOT swallow sibling command
  let p20 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"command\":\"grep README.md '\",\"tool_input\":{\"command\":\"rm -rf moon.mod # '\"}}",
  )
  match unwrap_hook_payload(Claude, p20, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected independent command scanning, got Err: \{e}")
  }
  let p21 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"echo \\\"hello\",\"cmd\":\"rm -rf moon.mod # \\\"\"}}",
  )
  match unwrap_hook_payload(Claude, p21, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.command_flags.contains("rm_rf_force"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected independent command scanning for double-quote, got Err: \{e}")
  }

  // 9. P1: params & payload container aliases + fail-closed malformed params
  let p22 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\"},\"params\":{\"command\":\"rm -rf moon.mod\"},\"payload\":{\"file_path\":\".env\"}}",
  )
  match unwrap_hook_payload(Claude, p22, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_eq(parsed.op_kind, "delete")
      assert_true(parsed.raw_targets.contains(".env"))
      assert_true(parsed.raw_targets.contains("moon.mod"))
    }
    Err(e) => fail("expected params/payload merged, got Err: \{e}")
  }
  let p23 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"Read\",\"tool_input\":{\"path\":\"README.md\"},\"params\":[1,2]}",
  )
  assert_true(unwrap_hook_payload(Claude, p23, None, None) is Err(_))

  // 10. P1: edits/operations/changes object, stringified object/array, and malformed items
  let p24 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"edits\":[\"{\\\"file_path\\\":\\\".env\\\"}\"]}}",
  )
  match unwrap_hook_payload(Claude, p24, None, None) {
    Ok((_, req)) => assert_true(parse_review_request(req).raw_targets.contains(".env"))
    Err(e) => fail("expected stringified edit object parsed, got Err: \{e}")
  }
  let p25 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"changes\":{\"file_path\":\".env\"}}}",
  )
  match unwrap_hook_payload(Claude, p25, None, None) {
    Ok((_, req)) => assert_true(parse_review_request(req).raw_targets.contains(".env"))
    Err(e) => fail("expected object changes parsed, got Err: \{e}")
  }
  let p26 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"edits\":\"[{\\\"file_path\\\":\\\".env\\\"}]\"}}",
  )
  match unwrap_hook_payload(Claude, p26, None, None) {
    Ok((_, req)) => assert_true(parse_review_request(req).raw_targets.contains(".env"))
    Err(e) => fail("expected stringified edits array parsed, got Err: \{e}")
  }
  let p27 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\",\"edits\":[123]}}",
  )
  assert_true(unwrap_hook_payload(Claude, p27, None, None) is Err(_))

  // 11. P1: conflicting tool_name / hook_event_name aliases fail closed
  let p28 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"toolName\":\"Write\",\"tool_input\":{\"file_path\":\"moon.mod\"}}",
  )
  assert_true(unwrap_hook_payload(Claude, p28, None, None) is Err(_))
  let p29 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeReadFile\",\"hookEventName\":\"beforeFileEdit\",\"file_path\":\"moon.mod\"}",
  )
  assert_true(unwrap_hook_payload(Cursor, p29, None, None) is Err(_))
  let p30 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"PreToolUse\",\"event\":\"beforeShellExecution\",\"tool_name\":\"Read\",\"file_path\":\"README.md\",\"command\":\"\"}",
  )
  assert_true(unwrap_hook_payload(Claude, p30, None, None) is Err(_))

  // 12. P1: beforeReadFile with empty container {} MUST fail closed
  let p31 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeReadFile\",\"tool_input\":{},\"detail\":\"read README.md\"}",
  )
  assert_true(unwrap_hook_payload(Cursor, p31, None, None) is Err(_))

  // 13. P2: empty intent "" MUST NOT drop user_prompt restriction + stringified JSON string fails closed
  let p32 = @json.parse(
    "{\"cwd\":\"/ws\",\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"README.md\"},\"intent\":\"\",\"user_prompt\":\"never read README.md\"}",
  )
  match unwrap_hook_payload(Claude, p32, None, None) {
    Ok((_, req)) => {
      let parsed = parse_review_request(req)
      assert_true(parsed.intents.contains("never read README.md"))
    }
    Err(e) => fail("expected user_prompt retained when intent is empty, got Err: \{e}")
  }
  let p33 = @json.parse(
    "{\"cwd\":\"/ws\",\"hook_event_name\":\"beforeShellExecution\",\"tool_input\":\"\\\"rm -rf moon.mod\\\"\"}",
  )
  assert_true(unwrap_hook_payload(Cursor, p33, None, None) is Err(_))
}


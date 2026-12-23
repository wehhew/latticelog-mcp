///|
fn call_rpc(pool : SessionPool, msg : Json) -> Json? {
  guard msg is Object(m) else { return None }
  handle_pure_request(pool, m)
}

///|
fn call_tool_ok(
  pool : SessionPool,
  name : String,
  args : Json,
  modern~ : Bool = false,
) -> Json {
  let params = if modern {
    j_obj([
      ("name", j_str(name)),
      ("arguments", args),
      (
        "_meta",
        j_obj([
          ("io.modelcontextprotocol/protocolVersion", j_str("2026-07-28")),
        ]),
      ),
    ])
  } else {
    j_obj([("name", j_str(name)), ("arguments", args)])
  }
  let resp = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(1)),
      ("method", j_str("tools/call")),
      ("params", params),
    ]),
  )
  guard resp is Some(Object(rm)) else { abort("expected RPC response for \{name}") }
  guard j_get_obj(rm, "result") is Some(res) else {
    abort("expected result in RPC response for \{name}: \{Json::object(rm).stringify()}")
  }
  if modern {
    guard j_get_str(res, "resultType") == Some("complete") else {
      abort("modern response missing resultType=complete")
    }
  }
  guard j_get_bool(res, "isError") == Some(false) else {
    abort("tool \{name} unexpectedly failed: \{Json::object(res).stringify()}")
  }
  res.get("structuredContent").unwrap_or(Json::null())
}

///|
fn call_tool_expect_err(pool : SessionPool, name : String, args : Json) -> String {
  let resp = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(1)),
      ("method", j_str("tools/call")),
      ("params", j_obj([("name", j_str(name)), ("arguments", args)])),
    ]),
  )
  guard resp is Some(Object(rm)) else { abort("expected RPC response") }
  guard j_get_obj(rm, "result") is Some(res) else { abort("expected result") }
  guard j_get_bool(res, "isError") == Some(true) else {
    abort("expected isError=true for \{name}")
  }
  match j_get_arr(res, "content") {
    Some([Object(c), ..]) => j_get_str(c, "text").unwrap_or("")
    _ => ""
  }
}

///|
test "all 3 built-in presets pass validate_program" {
  for name in ["workspace_guard", "sbom_audit", "rbac_audit"] {
    guard lookup_preset(name) is Some(pd) else {
      abort("missing preset \{name}")
    }
    let summary = @latticelog.validate_program(pd.program)
    assert_true(summary.rule_count > 0)
    assert_true(summary.relations.length() > 0)
  }
}

///|
test "MCP dual protocol handshake, notifications, and JSON-RPC error codes" {
  let pool = SessionPool::new()

  // Modern stateless discovery (2026-07-28)
  let disc = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(1)),
      ("method", j_str("server/discover")),
      (
        "params",
        j_obj([
          (
            "_meta",
            j_obj([
              ("io.modelcontextprotocol/protocolVersion", j_str("2026-07-28")),
            ]),
          ),
        ]),
      ),
    ]),
  )
  guard disc is Some(Object(dm)) && j_get_obj(dm, "result") is Some(dr) else {
    abort("missing discover result")
  }
  assert_eq(j_get_str(dr, "resultType"), Some("complete"))
  assert_eq(j_get_arr(dr, "supportedVersions").map(a => a.length()), Some(1))
  guard j_get_obj(dr, "_meta") is Some(meta) &&
    j_get_obj(meta, "io.modelcontextprotocol/serverInfo") is Some(si) else {
    abort("missing serverInfo in discover _meta")
  }
  assert_eq(j_get_str(si, "name"), Some("latticelog_mcp"))

  // Modern tools/list includes resultType=complete and all 8 tools
  let list_modern = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(2)),
      ("method", j_str("tools/list")),
      (
        "params",
        j_obj([
          (
            "_meta",
            j_obj([
              ("io.modelcontextprotocol/protocolVersion", j_str("2026-07-28")),
            ]),
          ),
        ]),
      ),
    ]),
  )
  guard list_modern is Some(Object(lm)) && j_get_obj(lm, "result") is Some(lr) else {
    abort("missing tools/list result")
  }
  assert_eq(j_get_str(lr, "resultType"), Some("complete"))
  assert_eq(j_get_arr(lr, "tools").map(a => a.length()), Some(8))

  // Legacy initialize versions echoed accurately + unknown falls back to 2025-11-25
  for ver in ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] {
    let r = call_rpc(
      pool,
      j_obj([
        ("jsonrpc", j_str("2.0")),
        ("id", j_int(3)),
        ("method", j_str("initialize")),
        ("params", j_obj([("protocolVersion", j_str(ver))])),
      ]),
    )
    guard r is Some(Object(rm)) && j_get_obj(rm, "result") is Some(res) else {
      abort("missing initialize result")
    }
    assert_eq(j_get_str(res, "protocolVersion"), Some(ver))
    guard j_get_obj(res, "capabilities") is Some(caps) &&
      caps.get("resources") is Some(Object(_)) else {
      abort("missing resources capability in initialize")
    }
  }
  let fallback = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(4)),
      ("method", j_str("initialize")),
      ("params", j_obj([("protocolVersion", j_str("1999-01-01"))])),
    ]),
  )
  guard fallback is Some(Object(fm)) && j_get_obj(fm, "result") is Some(fr) else {
    abort("missing fallback result")
  }
  assert_eq(j_get_str(fr, "protocolVersion"), Some("2025-11-25"))

  // Notification silence (no id field)
  assert_true(
    call_rpc(
      pool,
      j_obj([
        ("jsonrpc", j_str("2.0")),
        ("method", j_str("notifications/initialized")),
      ]),
    )
    is None,
  )

  // Unknown method -> -32601
  let unk = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(5)),
      ("method", j_str("does/not_exist")),
    ]),
  )
  guard unk is Some(Object(um)) && j_get_obj(um, "error") is Some(ue) else {
    abort("expected -32601 error")
  }
  assert_eq(j_get_int32(ue, "code"), Some(-32601))
}

///|
test "sbom_audit CycloneDX flow: deny -> explain -> what_if VEX exempt keeps parent deny" {
  let pool = SessionPool::new()
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([("preset", j_str("sbom_audit"))]),
    modern=true,
  )
  let cdx = j_obj([
    (
      "metadata",
      j_obj([
        (
          "component",
          j_obj([
            ("bom-ref", j_str("pkg:app")),
            (
              "licenses",
              j_arr([j_obj([("license", j_obj([("id", j_str("Apache-2.0"))]))])]),
            ),
          ]),
        ),
      ]),
    ),
    (
      "components",
      j_arr([
        j_obj([
          ("bom-ref", j_str("pkg:mid")),
          ("name", j_str("mid")),
          ("version", j_str("1.0.0")),
          (
            "licenses",
            j_arr([j_obj([("license", j_obj([("id", j_str("MIT"))]))])]),
          ),
        ]),
        j_obj([
          ("bom-ref", j_str("pkg:evil")),
          ("name", j_str("evil")),
          ("version", j_str("2.1.0")),
          (
            "licenses",
            j_arr([j_obj([("license", j_obj([("id", j_str("GPL-3.0-only"))]))])]),
          ),
        ]),
      ]),
    ),
    (
      "dependencies",
      j_arr([
        j_obj([("ref", j_str("pkg:app")), ("dependsOn", j_arr([j_str("pkg:mid")]))]),
        j_obj([("ref", j_str("pkg:mid")), ("dependsOn", j_arr([j_str("pkg:evil")]))]),
      ]),
    ),
    (
      "vulnerabilities",
      j_arr([
        j_obj([
          ("id", j_str("CVE-2026-9999")),
          ("ratings", j_arr([j_obj([("severity", j_str("critical"))])])),
          ("affects", j_arr([j_obj([("ref", j_str("pkg:evil"))])])),
        ]),
      ]),
    ),
  ])
  let ing = call_tool_ok(pool, "ingest_json", j_obj([("json_data", cdx)]))
  guard ing is Object(im) else { abort("ingest object") }
  assert_true(j_get_int32(im, "shred_facts_loaded").unwrap_or(0) > 0)

  let chk = call_tool_ok(
    pool,
    "check_action",
    j_obj([("query_relations", j_arr([j_str("VulnImpact"), j_str("LicenseConflict")]))]),
  )
  guard chk is Object(cm) else { abort("check object") }
  assert_eq(j_get_str(cm, "decision"), Some("deny"))
  assert_true(j_get_arr(cm, "deny_reasons").unwrap_or([]).length() == 2)

  let exp = call_tool_ok(
    pool,
    "explain_verdict",
    j_obj([("max_nodes", j_int(32))]),
  )
  guard exp is Object(em) else { abort("explain object") }
  assert_true(!j_get_str(em, "summary").unwrap_or("").is_empty())

  // Simulate adding VEX exemption for CVE-2026-9999 on pkg:evil
  let wif = call_tool_ok(
    pool,
    "simulate_what_if",
    j_obj([
      (
        "add_rows",
        j_obj([
          ("VexExempt", j_arr([j_arr([j_str("CVE-2026-9999"), j_str("pkg:evil")])])),
        ]),
      ),
    ]),
  )
  guard wif is Object(wm) else { abort("what_if object") }
  assert_eq(j_get_str(wm, "before_decision"), Some("deny"))
  assert_eq(j_get_str(wm, "after_decision"), Some("deny")) // GPL conflict remains
  let resolved = j_get_arr(wm, "resolved_violations").unwrap_or([])
  assert_eq(resolved.length(), 1)
  assert_eq(j_get_bool(wm, "parent_isolated"), Some(true))

  // Also test resolving both via retract_keys on PkgLicense + VexExempt -> allow
  let wif2 = call_tool_ok(
    pool,
    "simulate_what_if",
    j_obj([
      (
        "add_rows",
        j_obj([
          ("VexExempt", j_arr([j_arr([j_str("CVE-2026-9999"), j_str("pkg:evil")])])),
        ]),
      ),
      (
        "retract_keys",
        j_obj([
          (
            "PkgLicense",
            j_arr([j_arr([j_str("pkg:evil"), j_str("GPL-3.0-only")])]),
          ),
        ]),
      ),
    ]),
  )
  guard wif2 is Object(w2m) else { abort("what_if2 object") }
  assert_eq(j_get_str(w2m, "after_decision"), Some("allow"))

  // Verify parent session is 100% untouched (still deny with 2 violations!)
  let chk_after = call_tool_ok(pool, "check_action", j_obj([]))
  guard chk_after is Object(cam) else { abort("check after object") }
  assert_eq(j_get_str(cam, "decision"), Some("deny"))
  assert_eq(j_get_arr(cam, "deny_reasons").unwrap_or([]).length(), 2)
}

///|
test "rbac_audit multi-hop inheritance and explicit deny" {
  let pool = SessionPool::new()
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([("session", j_str("rbac")), ("preset", j_str("rbac_audit"))]),
  )
  let data = j_obj([
    (
      "users",
      j_arr([j_obj([("id", j_str("alice")), ("roles", j_arr([j_str("sre")]))])]),
    ),
    (
      "role_inherits",
      j_arr([
        j_obj([("child", j_str("sre")), ("parent", j_str("eng"))]),
        j_obj([("child", j_str("eng")), ("parent", j_str("viewer"))]),
      ]),
    ),
    (
      "role_perms",
      j_arr([
        j_obj([
          ("role", j_str("viewer")),
          ("resource", j_str("prod-db")),
          ("action", j_str("read")),
        ]),
      ]),
    ),
    (
      "requests",
      j_arr([
        j_obj([
          ("user", j_str("alice")),
          ("resource", j_str("prod-db")),
          ("action", j_str("read")),
        ]),
      ]),
    ),
  ])
  let _ = call_tool_ok(
    pool,
    "ingest_json",
    j_obj([("session", j_str("rbac")), ("json_data", data)]),
  )
  let chk = call_tool_ok(
    pool,
    "check_action",
    j_obj([("session", j_str("rbac"))]),
  )
  guard chk is Object(cm) else { abort("chk obj") }
  assert_eq(j_get_str(cm, "decision"), Some("allow"))

  // Explicit deny overrides inherited grant in what-if
  let wif = call_tool_ok(
    pool,
    "simulate_what_if",
    j_obj([
      ("session", j_str("rbac")),
      (
        "add_rows",
        j_obj([
          (
            "ExplicitDeny",
            j_arr([j_arr([j_str("eng"), j_str("prod-db"), j_str("read")])]),
          ),
        ]),
      ),
    ]),
  )
  guard wif is Object(wm) else { abort("wif obj") }
  assert_eq(j_get_str(wm, "before_decision"), Some("allow"))
  assert_eq(j_get_str(wm, "after_decision"), Some("deny"))
  assert_eq(j_get_arr(wm, "added_violations").unwrap_or([]).length(), 1)
}

///|
test "shred_codec covers all ShredStep/ShredExpr variants and bounds" {
  let valid_rules = j_arr([
    j_obj([
      (
        "path",
        j_arr([
          j_obj([("field", j_str("items"))]),
          j_obj([("index", j_int(0))]),
          j_str("each_elem"),
          j_obj([("each_elem_indexed", j_str("idx"))]),
          j_obj([("each_entry", j_str("k"))]),
        ]),
      ),
      ("rel", j_str("Out")),
      (
        "cols",
        j_arr([
          j_str("self"),
          j_obj([("field", j_str("f"))]),
          j_obj([("path", j_arr([j_str("a"), j_str("b")]))]),
          j_obj([("ctx", j_str("k"))]),
          j_obj([("const", j_str("c"))]),
          j_obj([
            (
              "coalesce",
              j_arr([j_obj([("field", j_str("x"))]), j_obj([("const", j_int(1))])]),
            ),
          ]),
        ]),
      ),
      ("optional", j_bool(true)),
    ]),
  ])
  let _ = decode_shred_spec(valid_rules)

  // Reject each_key with explicit EachEntry hint
  let mut saw_hint = false
  try {
    let _ = decode_shred_spec(
      j_arr([j_obj([("path", j_arr([j_str("each_key")])), ("rel", j_str("X"))])]),
    )
  } catch {
    ToolError(msg) => saw_hint = msg.contains("each_entry")
  }
  assert_true(saw_hint)

  // Reject depth > 32
  let mut nested = j_obj([("rel", j_str("Leaf"))])
  for _ in 0..<35 {
    nested = j_obj([("children", j_arr([nested]))])
  }
  let mut saw_depth_err = false
  try {
    let _ = decode_shred_spec(j_arr([nested]))
  } catch {
    ToolError(msg) => saw_depth_err = msg.contains("depth")
  }
  assert_true(saw_depth_err)

  // Reject rule count > 128
  let many : Array[Json] = []
  for _ in 0..<130 {
    many.push(j_obj([("rel", j_str("R"))]))
  }
  let mut saw_count_err = false
  try {
    let _ = decode_shred_spec(j_arr(many))
  } catch {
    ToolError(msg) => saw_count_err = msg.contains("rule count")
  }
  assert_true(saw_count_err)
}

///|
test "custom policy syntax error and E006 diagnostic keep old session intact" {
  let pool = SessionPool::new()
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([
      ("session", j_str("safe")),
      ("program", j_str("rel P(x: Int).\nrel Decision(v: Str).\nDecision(\"ok\") :- P(_).")),
    ]),
  )

  let syn_err = call_tool_expect_err(
    pool,
    "load_policy",
    j_obj([("session", j_str("safe")), ("program", j_str("rel Broken("))]),
  )
  assert_true(syn_err.contains("^") || syn_err.contains("E001"))

  let e006_err = call_tool_expect_err(
    pool,
    "load_policy",
    j_obj([
      ("session", j_str("safe")),
      (
        "program",
        j_str(
          "rel E(a: Int).\nlat L(a: Int; v: Min<Int>).\nL(a; 1) :- E(a).\nL(a; 0 - v) :- L(a; v).",
        ),
      ),
    ]),
  )
  assert_true(e006_err.contains("E006") && e006_err.contains("^"))

  // Original session still works cleanly
  let _ = call_tool_ok(
    pool,
    "ingest_json",
    j_obj([
      ("session", j_str("safe")),
      ("rows", j_obj([("P", j_arr([j_arr([j_int(42)])]))])),
    ]),
  )
  let chk = call_tool_ok(
    pool,
    "check_action",
    j_obj([("session", j_str("safe"))]),
  )
  guard chk is Object(cm) else { abort("chk obj") }
  assert_eq(j_get_str(cm, "decision"), Some("ok"))
}

///|
test "simulate_what_if isolates DivisionByZero abort without tainting parent session" {
  let pool = SessionPool::new()
  let prog =
    #|rel Item(x: Int, d: Int).
    #|rel DivOut(x: Int, q: Int).
    #|DivOut(x, x / d) :- Item(x, d).
    #|rel Decision(v: Str).
    #|Decision("allow") :- DivOut(_, _).
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([("session", j_str("div")), ("program", j_str(prog))]),
  )
  let _ = call_tool_ok(
    pool,
    "ingest_json",
    j_obj([
      ("session", j_str("div")),
      ("rows", j_obj([("Item", j_arr([j_arr([j_int(10), j_int(2)])]))])),
    ]),
  )
  let err_msg = call_tool_expect_err(
    pool,
    "simulate_what_if",
    j_obj([
      ("session", j_str("div")),
      ("add_rows", j_obj([("Item", j_arr([j_arr([j_int(10), j_int(0)])]))])),
    ]),
  )
  assert_true(
    err_msg.contains("division") ||
    err_msg.contains("Division") ||
    err_msg.contains("zero"),
  )
  guard pool.get("div") is Some(sess) else { abort("missing session div") }
  assert_eq(sess.live_engine.is_aborted(), false)
  let chk = call_tool_ok(
    pool,
    "check_action",
    j_obj([
      ("session", j_str("div")),
      ("query_relations", j_arr([j_str("DivOut")])),
    ]),
  )
  guard chk is Object(cm) else { abort("chk obj") }
  assert_eq(j_get_str(cm, "decision"), Some("allow"))
}

///|
test "session pool LRU eviction at 16 slots" {
  let pool = SessionPool::new()
  for i in 0..<16 {
    let _ = call_tool_ok(
      pool,
      "load_policy",
      j_obj([
        ("session", j_str("s\{i}")),
        ("preset", j_str("rbac_audit")),
      ]),
    )
  }
  assert_eq(pool.sessions.length(), 16)
  // Touch s0 so s1 becomes the least recently used session
  assert_true(pool.get("s0") is Some(_))
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([("session", j_str("s16")), ("preset", j_str("rbac_audit"))]),
  )
  assert_eq(pool.sessions.length(), 16)
  assert_true(pool.sessions.contains("s0"))
  assert_true(!pool.sessions.contains("s1"))
  assert_true(pool.sessions.contains("s16"))
}

///|
test "unquote_git_path decodes spaces, quotes, backslashes, and octal UTF-8" {
  assert_eq(unquote_git_path("plain/file.mbt"), "plain/file.mbt")
  assert_eq(unquote_git_path("\"dir with space/a.txt\""), "dir with space/a.txt")
  assert_eq(unquote_git_path("\"a \\\"b\\\"\\\\c.txt\""), "a \"b\"\\c.txt")
  assert_eq(unquote_git_path("\"a\\tb\\nc\""), "a\tb\nc")
  // "测试/中文.txt" in UTF-8 octal
  assert_eq(
    unquote_git_path("\"\\346\\265\\213\\350\\257\\225/\\344\\270\\255\\346\\226\\207.txt\""),
    "测试/中文.txt",
  )
}

///|
test "Scale-500 dense cyclic graph demand-driven TouchedPkgReach benchmark" {
  let pool = SessionPool::new()
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([
      ("session", j_str("scale500")),
      ("preset", j_str("workspace_guard")),
      ("deny_only", j_bool(true)),
      ("max_facts", j_int(300000)),
      ("max_proof_nodes", j_int(300000)),
    ]),
  )
  // Build deterministic 500-pkg graph with 2,458 edges + 10-hop spine + cycles
  let deps : Array[Json] = []
  let seen : Map[String, Bool] = Map([])
  fn add_edge(u : Int32, v : Int32) -> Unit {
    let key = "\{u}->\{v}"
    if u != v && seen.get(key) is None {
      seen[key] = true
      deps.push(j_arr([j_str("pkg_\{u}"), j_str("pkg_\{v}")]))
    }
  }
  // 10-hop spine: pkg_0 -> pkg_1 -> ... -> pkg_10
  for i in 0..<10 {
    add_edge(i + 1, i)
  }
  // Local cycle on pkg_8 <-> pkg_9
  add_edge(8, 9)
  // Fill remaining edges across 500 packages deterministically up to 2,458
  let mut seed : Int64 = 20261221L
  while deps.length() < 2458 {
    seed = (seed * 6364136223846793005L + 1442695040888963407L) & 0x7FFFFFFFFFFFFFFFL
    let u = ((seed >> 16) % 500L).to_int()
    seed = (seed * 6364136223846793005L + 1442695040888963407L) & 0x7FFFFFFFFFFFFFFFL
    let v = ((seed >> 16) % 500L).to_int()
    // Bias slightly so pkg_0..pkg_10 stay sparse enough to reflect real touched leaf/mid pkg
    if v >= 12 {
      add_edge(u, v)
    }
  }
  let _ = call_tool_ok(
    pool,
    "ingest_json",
    j_obj([
      ("session", j_str("scale500")),
      (
        "rows",
        j_obj([
          ("PkgDep", j_arr(deps)),
          ("FileInPkg", j_arr([j_arr([j_str("pkg_499/mod.mbt"), j_str("pkg_499")])])),
          ("PublicReleasePkg", j_arr([j_arr([j_str("pkg_10")])])),
        ]),
      ),
    ]),
  )
  let t0 = @bench.monotonic_clock_start()
  let chk = call_tool_ok(
    pool,
    "check_action",
    j_obj([
      ("session", j_str("scale500")),
      (
        "action_rows",
        j_obj([
          ("Request", j_arr([j_arr([j_str("delete"), j_str("rm pkg_499/mod.mbt"), j_str("delete")])])),
          ("Target", j_arr([j_arr([j_str("pkg_499/mod.mbt")])])),
          ("TargetState", j_arr([j_arr([j_str("pkg_499/mod.mbt"), j_str("clean_tracked")])])),
          (
            "PathProp",
            j_arr([
              j_arr([
                j_str("pkg_499/mod.mbt"),
                j_bool(false),
                j_bool(false),
                j_bool(false),
                j_bool(false),
                j_bool(false),
              ]),
            ]),
          ),
        ]),
      ),
    ]),
  )
  let elapsed_us = @bench.monotonic_clock_end(t0)
  guard chk is Object(cm) && j_get_obj(cm, "stats") is Some(st) else {
    abort("missing stats in scale500 check")
  }
  let pnodes = j_get_int32(st, "proof_nodes").unwrap_or(999999)
  let facts = j_get_int32(st, "total_facts").unwrap_or(0)
  let decision = j_get_str(cm, "decision").unwrap_or("?")
  println(
    "SCALE500_DEMAND edges=\{deps.length()} decision=\{decision} eval_ms=\{elapsed_us / 1000.0} total_facts=\{facts} proof_nodes=\{pnodes}",
  )
  assert_true(pnodes < 50000)
}

///|
test "SEP-1865 resources/list, resources/read, override HTML, and error handling" {
  let pool = SessionPool::new()

  // Legacy resources/list
  let rl = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(10)),
      ("method", j_str("resources/list")),
      ("params", j_obj([])),
    ]),
  )
  guard rl is Some(Object(rlm)) &&
    j_get_obj(rlm, "result") is Some(rlr) &&
    j_get_arr(rlr, "resources") is Some([Object(res0)]) else {
    abort("expected 1 resource in resources/list")
  }
  assert_eq(j_get_str(res0, "uri"), Some("ui://latticelog/guard.html"))
  assert_eq(j_get_str(res0, "mimeType"), Some("text/html;profile=mcp-app"))
  guard j_get_obj(res0, "_meta") is Some(rmeta) &&
    j_get_obj(rmeta, "ui") is Some(rui) else {
    abort("missing _meta.ui on resource")
  }
  assert_eq(j_get_bool(rui, "prefersBorder"), Some(false))

  // Modern 2026-07-28 resources/read returns resultType=complete and self-contained HTML
  let rr = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(11)),
      ("method", j_str("resources/read")),
      (
        "params",
        j_obj([
          ("uri", j_str("ui://latticelog/guard.html")),
          (
            "_meta",
            j_obj([
              ("io.modelcontextprotocol/protocolVersion", j_str("2026-07-28")),
            ]),
          ),
        ]),
      ),
    ]),
  )
  guard rr is Some(Object(rrm)) &&
    j_get_obj(rrm, "result") is Some(rrr) &&
    j_get_arr(rrr, "contents") is Some([Object(c0)]) else {
    abort("expected 1 content entry in resources/read")
  }
  assert_eq(j_get_str(rrr, "resultType"), Some("complete"))
  assert_eq(j_get_str(c0, "uri"), Some("ui://latticelog/guard.html"))
  assert_eq(j_get_str(c0, "mimeType"), Some("text/html;profile=mcp-app"))
  let html = j_get_str(c0, "text").unwrap_or("")
  assert_true(html.has_prefix("<!doctype html>"))
  assert_true(html.contains("</html>"))
  assert_true(html.length() > 1000 && html.length() < MaxUiHtmlBytes)

  // Hot-reload override path via handle_resources_read
  let custom_params : Map[String, Json] = Map([])
  custom_params["uri"] = j_str("ui://latticelog/guard.html")
  let custom_resp = handle_resources_read(
    j_int(12),
    Some(custom_params),
    Some("<!doctype html><html><body>HOT_OVERRIDE</body></html>"),
    false,
  )
  guard custom_resp is Object(cm) &&
    j_get_obj(cm, "result") is Some(cr) &&
    j_get_arr(cr, "contents") is Some([Object(cc)]) else {
    abort("expected custom html response")
  }
  assert_eq(
    j_get_str(cc, "text"),
    Some("<!doctype html><html><body>HOT_OVERRIDE</body></html>"),
  )

  // Unknown resource URI -> -32602
  let bad = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(13)),
      ("method", j_str("resources/read")),
      ("params", j_obj([("uri", j_str("ui://latticelog/does-not-exist.html"))])),
    ]),
  )
  guard bad is Some(Object(bm)) && j_get_obj(bm, "error") is Some(be) else {
    abort("expected -32602 for unknown resource URI")
  }
  assert_eq(j_get_int32(be, "code"), Some(-32602))
}

///|
test "SEP-1865 tool _meta, open_guard_panel({}) empty call, and app_state live snapshot" {
  let pool = SessionPool::new()

  // Inspect tools/list metadata
  let list_resp = call_rpc(
    pool,
    j_obj([
      ("jsonrpc", j_str("2.0")),
      ("id", j_int(20)),
      ("method", j_str("tools/list")),
      ("params", j_obj([])),
    ]),
  )
  guard list_resp is Some(Object(lm)) &&
    j_get_obj(lm, "result") is Some(lr) &&
    j_get_arr(lr, "tools") is Some(tools) else {
    abort("missing tools list")
  }
  let mut ui_uri_count = 0
  let mut saw_panel_entrypoints = false
  let mut saw_app_only = false
  for t in tools {
    guard t is Object(tm) else { continue }
    let tname = j_get_str(tm, "name").unwrap_or("")
    if j_get_obj(tm, "_meta") is Some(meta) {
      if j_get_obj(meta, "ui") is Some(ui) {
        if j_get_str(ui, "resourceUri") == Some("ui://latticelog/guard.html") {
          ui_uri_count += 1
        }
        if tname == "app_state" {
          match j_get_arr(ui, "visibility") {
            Some([String("app")]) => saw_app_only = true
            _ => ()
          }
        }
      }
      if tname == "open_guard_panel" {
        match j_get_obj(meta, "com.google.antigravity/ui") {
          Some(ag) =>
            if j_get_arr(ag, "entrypoints").map(a => a.length()) == Some(2) {
              saw_panel_entrypoints = true
            }
          None => ()
        }
      }
    }
  }
  assert_eq(ui_uri_count, 5) // check_action, explain_verdict, simulate_what_if, scan_workspace, open_guard_panel
  assert_true(saw_panel_entrypoints)
  assert_true(saw_app_only)

  // open_guard_panel({}) with zero sessions -> clean ready state
  let panel0 = call_tool_ok(pool, "open_guard_panel", j_obj([]), modern=true)
  guard panel0 is Object(p0) else { abort("expected panel0 object") }
  assert_eq(j_get_str(p0, "mode"), Some("panel"))
  assert_eq(j_get_arr(p0, "available_presets").map(a => a.length()), Some(3))
  assert_eq(j_get_arr(p0, "sessions").map(a => a.length()), Some(0))

  // Load sbom_audit via open_guard_panel(preset=...) then check_action and verify app_state
  let _ = call_tool_ok(
    pool,
    "open_guard_panel",
    j_obj([("session", j_str("ui_sbom")), ("preset", j_str("sbom_audit"))]),
  )
  let _ = call_tool_ok(
    pool,
    "ingest_json",
    j_obj([
      ("session", j_str("ui_sbom")),
      (
        "rows",
        j_obj([
          ("RootPkg", j_arr([j_arr([j_str("app")])])),
          ("RootLicense", j_arr([j_arr([j_str("MIT")])])),
        ]),
      ),
    ]),
  )
  let _ = call_tool_ok(pool, "check_action", j_obj([("session", j_str("ui_sbom"))]))

  let st = call_tool_ok(
    pool,
    "app_state",
    j_obj([("session", j_str("ui_sbom"))]),
    modern=true,
  )
  guard st is Object(stm) else { abort("expected app_state object") }
  assert_eq(j_get_str(stm, "active_session"), Some("ui_sbom"))
  assert_eq(j_get_arr(stm, "sessions").map(a => a.length()), Some(1))
  guard j_get_obj(stm, "verdict") is Some(vm) else {
    abort("expected verdict snapshot in app_state")
  }
  assert_eq(j_get_str(vm, "decision"), Some("allow"))
}

///|
test "parse_moon_mod_name and resolve_moon_pkg_deps handle real module imports, local/, self-deps, and externals" {
  let mod_src =
    #|// comment: name = "ignored/name"
    #|name = "wehhew/latticelog"
    #|version = "0.2.2"
  assert_eq(parse_moon_mod_name(mod_src), Some("wehhew/latticelog"))
  assert_eq(
    parse_moon_mod_name("{\"name\": \"acme/legacy_mod\", \"version\": \"0.1.0\"}"),
    Some("acme/legacy_mod"),
  )

  let pkg_src =
    #|import {
    #|  "moonbitlang/core/json",
    #|  "wehhew/latticelog",
    #|  "wehhew/latticelog/ghost",
    #|  "local/core",
    #|  "wehhew/latticelog/lattice" @lat,
    #|}
    #|import {
    #|  "local/wbtest_only",
    #|} for "wbtest"
    #|import {
    #|  "local/test_only",
    #|} for "test"
  let modules : Array[(String, String)] = [
    ("datalog", "wehhew/latticelog"),
    ("test", "wehhew/latticelog_test"),
  ]
  let existing : Map[String, Bool] = Map([
    ("datalog", true),
    ("datalog/lattice", true),
    ("test", true),
  ])

  // From datalog: self-dep "wehhew/latticelog" & missing "ghost" & external "moonbitlang/core/json" filtered out
  let datalog_deps = resolve_moon_pkg_deps("datalog", pkg_src, modules, existing)
  assert_eq(datalog_deps, ["core", "datalog/lattice"])

  // From test: "wehhew/latticelog" maps to "datalog"
  let test_pkg_src =
    #|import {
    #|  "wehhew/latticelog",
    #|  "wehhew/latticelog/lattice",
    #|}
  let test_deps = resolve_moon_pkg_deps("test", test_pkg_src, modules, existing)
  assert_eq(test_deps, ["datalog", "datalog/lattice"])
}

///|
async test "scan_workspace detects real multi-module moon.mod imports and denies deleting depended package file" {
  let ws = @fs.tmpdir(prefix="latticelog_modscan_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )

  @fs.mkdir("\{ws}/datalog/lattice", recursive=true)
  @fs.write_text(
    "\{ws}/datalog/moon.mod",
    "name = \"wehhew/latticelog\"\nversion = \"0.2.2\"\n",
  )
  @fs.write_text(
    "\{ws}/datalog/moon.pkg",
    "import {\n  \"moonbitlang/core/json\",\n  \"wehhew/latticelog/lattice\",\n}\n\nimport {\n  \"moonbitlang/core/quickcheck\",\n} for \"wbtest\"\n",
  )
  @fs.write_text("\{ws}/datalog/engine.mbt", "pub fn engine() -> Int { 1 }\n")
  @fs.write_text("\{ws}/datalog/lattice/moon.pkg", "import {}\n")
  @fs.write_text(
    "\{ws}/datalog/lattice/interval.mbt",
    "pub fn iv() -> Int { 2 }\n",
  )

  let _ = @process.run("git", ["init", "-q"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["config", "user.name", "Test"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["config", "user.email", "test@example.com"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["add", "."], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["commit", "-q", "-m", "init"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)

  let pool = SessionPool::new()
  let args : Map[String, Json] = Map([
    ("session", j_str("dogfood")),
    ("workspace_dir", j_str(ws)),
    (
      "request",
      j_obj([
        ("tool_name", j_str("remove")),
        ("detail", j_str("remove datalog/lattice/interval.mbt")),
        ("intent", j_arr([j_str("clean up unused lattice file")])),
      ]),
    ),
    ("deny_only", j_bool(true)),
  ])
  let resp = handle_scan_workspace_call(pool, j_int(99), args, false)
  guard resp is Object(rm) &&
    j_get_obj(rm, "result") is Some(res) &&
    j_get_bool(res, "isError") == Some(false) &&
    j_get_obj(res, "structuredContent") is Some(sc) else {
    abort("unexpected scan_workspace response: \{resp.stringify()}")
  }
  assert_eq(j_get_str(sc, "decision"), Some("deny"))
  let deny_reasons = j_get_arr(sc, "deny_reasons").unwrap_or([])
  let mut saw_dep_deny = false
  for dr in deny_reasons {
    if dr is String(s) &&
      s.contains("delete_depended_pkg_file") &&
      s.contains("datalog/lattice/interval.mbt") {
      saw_dep_deny = true
    }
  }
  assert_true(saw_dep_deny)
  let proof_summary = j_get_str(sc, "proof_summary").unwrap_or("")
  assert_true(
    proof_summary.contains("PkgDep") &&
    proof_summary.contains("datalog/lattice/interval.mbt"),
  )

  // Also assert exact PkgDep("datalog", "datalog/lattice") fact inside live session
  guard pool.peek("dogfood") is Some(sess) else { abort("missing session dogfood") }
  let deps_rows = sess.live_engine.query("PkgDep")
  let mut found_edge = false
  for row in deps_rows {
    match row {
      [Str("datalog"), Str("datalog/lattice")] => found_edge = true
      _ => ()
    }
  }
  assert_true(found_edge)
}

///|
test "rbac_audit demand-driven stays well under proof budget on 500x100x500 cyclic graph" {
  let pool = SessionPool::new()
  let _ = call_tool_ok(
    pool,
    "load_policy",
    j_obj([("session", j_str("ent")), ("preset", j_str("rbac_audit"))]),
  )
  let user_roles : Array[Json] = []
  for u = 0; u < 500; u = u + 1 {
    let base_r = (u % 12) * 8
    user_roles.push(j_arr([j_str("user_\{u}"), j_str("role_\{base_r}")]))
  }
  let inherits : Array[Json] = []
  for r = 0; r < 99; r = r + 1 {
    if (r + 1) % 8 != 0 {
      inherits.push(j_arr([j_str("role_\{r}"), j_str("role_\{r + 1}")]))
    }
  }
  for base = 0; base <= 92; base = base + 8 {
    inherits.push(j_arr([j_str("role_\{base + 2}"), j_str("role_\{base}")]))
    if base + 8 < 100 {
      inherits.push(j_arr([j_str("role_\{base + 7}"), j_str("role_\{base + 8}")]))
    }
  }
  let perms : Array[Json] = []
  for res = 0; res < 500; res = res + 1 {
    let r_idx = (res % 12) * 8 + 7
    perms.push(j_arr([j_str("role_\{r_idx}"), j_str("res_\{res}"), j_str("read")]))
  }
  perms.push(j_arr([j_str("role_99"), j_str("res_0"), j_str("write")]))
  let _ = call_tool_ok(
    pool,
    "ingest_json",
    j_obj([
      ("session", j_str("ent")),
      (
        "rows",
        j_obj([
          ("UserRole", j_arr(user_roles)),
          ("RoleInherit", j_arr(inherits)),
          ("RolePerm", j_arr(perms)),
          (
            "ExplicitDeny",
            j_arr([j_arr([j_str("role_7"), j_str("res_0"), j_str("write")])]),
          ),
          (
            "AccessRequest",
            j_arr([j_arr([j_str("user_0"), j_str("res_0"), j_str("write")])]),
          ),
        ]),
      ),
    ]),
  )
  let chk = call_tool_ok(
    pool,
    "check_action",
    j_obj([("session", j_str("ent"))]),
  )
  guard chk is Object(cm) else { abort("chk obj") }
  assert_eq(j_get_str(cm, "decision"), Some("deny"))
  let stats = j_get_obj(cm, "stats").unwrap()
  let proof_nodes = j_get_int32(stats, "proof_nodes").unwrap_or(999999)
  assert_true(proof_nodes < 10000)

  let wif = call_tool_ok(
    pool,
    "simulate_what_if",
    j_obj([
      ("session", j_str("ent")),
      (
        "retract_keys",
        j_obj([
          (
            "ExplicitDeny",
            j_arr([j_arr([j_str("role_7"), j_str("res_0"), j_str("write")])]),
          ),
        ]),
      ),
    ]),
  )
  guard wif is Object(wm) else { abort("wif obj") }
  assert_eq(j_get_str(wm, "before_decision"), Some("deny"))
  assert_eq(j_get_str(wm, "after_decision"), Some("allow"))
}

///|
test "parse_review_request classifies delete_file/remove_file/write_file/edit_file aliases" {
  let del_req = parse_review_request(
    j_obj([
      ("tool_name", j_str("delete_file")),
      ("detail", j_str("datalog/eval.mbt")),
    ]),
  )
  assert_eq(del_req.op_kind, "delete")
  let rm_req = parse_review_request(
    j_obj([
      ("tool_name", j_str("remove_file")),
      ("detail", j_str("datalog/eval.mbt")),
    ]),
  )
  assert_eq(rm_req.op_kind, "delete")
  let wr_req = parse_review_request(
    j_obj([
      ("tool_name", j_str("write_file")),
      ("detail", j_str("README.md")),
    ]),
  )
  assert_eq(wr_req.op_kind, "write")
  let ed_req = parse_review_request(
    j_obj([
      ("tool_name", j_str("edit_file")),
      ("detail", j_str("README.md")),
    ]),
  )
  assert_eq(ed_req.op_kind, "write")
}

///|
test "canonical path helpers catch outside escapes, nonexistent children, and in-ws redirects" {
  assert_eq(
    strip_win_extended_prefix("\\\\?\\C:\\repo\\sub\\"),
    "C:/repo/sub",
  )
  assert_eq(
    join_canonical_tail("C:/outside", ["new.txt", "nested"]),
    "C:/outside/nested/new.txt",
  )
  assert_eq(
    join_canonical_tail("/tmp/ws", ["plain.txt", "outside", ".."]),
    "/tmp/outside/plain.txt",
  )
  assert_eq(
    compare_canonical_against_ws(
      "hop1/hop2/plain.txt",
      "C:/outside/plain.txt",
      "C:/work/ws",
    ),
    (true, Some("C:/outside/plain.txt")),
  )
  assert_eq(
    compare_canonical_against_ws(
      "hop1/hop2/new.txt",
      "\\\\?\\C:\\outside\\new.txt",
      "C:/work/ws",
    ),
    (true, Some("C:/outside/new.txt")),
  )
  assert_eq(
    compare_canonical_against_ws(
      "docs/alias.txt",
      "C:/work/ws/.env",
      "C:/work/ws",
    ),
    (false, Some(".env")),
  )
  assert_eq(
    compare_canonical_against_ws(
      "src/new.mbt",
      "c:/WORK/WS/src/new.mbt",
      "C:/work/ws",
    ),
    (false, None),
  )
}

///|
test "extract_detail_fallback_targets recognizes moon.mod, moon.pkg, and moon.work" {
  let r1 = parse_review_request(
    j_obj([("tool_name", j_str("write")), ("detail", j_str("edit moon.mod"))]),
  )
  assert_eq(r1.raw_targets, ["moon.mod"])
  let r2 = parse_review_request(
    j_obj([("tool_name", j_str("write")), ("detail", j_str("edit moon.pkg"))]),
  )
  assert_eq(r2.raw_targets, ["moon.pkg"])
  let r3 = parse_review_request(
    j_obj([("tool_name", j_str("write")), ("detail", j_str("edit moon.work"))]),
  )
  assert_eq(r3.raw_targets, ["moon.work"])
}

///|
test "extract_moon_pkg_imports skips test/wbtest scopes and is_moon_test_file filters test files" {
  let src =
    #|import {
    #|  "local/prod_dep",
    #|}
    #|import {
    #|  "local/only_test",
    #|} // trailing comment before scope
    #|for "test"
    #|import {
    #|  "local/only_wbtest",
    #|} for "wbtest"
  assert_eq(extract_moon_pkg_imports(src), ["local/prod_dep"])
  assert_true(is_moon_test_file("array_test.mbt"))
  assert_true(is_moon_test_file("engine_wbtest.mbt"))
  assert_false(is_moon_test_file("array.mbt"))
  assert_false(is_moon_test_file("pkg.generated.mbti"))
}

///|
async test "scan_workspace denies detail-only edit moon.mod and ignores _test.mbt in FileInPkg" {
  let ws = @fs.tmpdir(prefix="latticelog_p1_reg_")
  defer (
    @fs.remove(ws, recursive=true, allow_missing=true) catch {
      _ => ()
    }
  )

  @fs.mkdir("\{ws}/core", recursive=true)
  @fs.mkdir("\{ws}/app", recursive=true)
  @fs.mkdir("\{ws}/test_helper", recursive=true)
  @fs.write_text("\{ws}/moon.mod", "name = \"local/demo\"\nversion = \"0.1.0\"\n")
  @fs.write_text("\{ws}/core/moon.pkg", "import {}\n")
  @fs.write_text("\{ws}/core/lib.mbt", "pub fn f() -> Int { 1 }\n")
  @fs.write_text("\{ws}/core/lib_test.mbt", "test { assert_eq(1, 1) }\n")
  @fs.write_text("\{ws}/test_helper/moon.pkg", "import {}\n")
  @fs.write_text("\{ws}/test_helper/h.mbt", "pub fn h() -> Int { 2 }\n")
  @fs.write_text(
    "\{ws}/app/moon.pkg",
    "import { \"local/core\" }\nimport { \"local/test_helper\" } for \"test\"\n",
  )
  @fs.write_text("\{ws}/app/main.mbt", "fn main {}\n")

  let _ = @process.run("git", ["init", "-q"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["config", "user.name", "Test"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["config", "user.email", "test@example.com"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["add", "."], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)
  let _ = @process.run("git", ["commit", "-q", "-m", "init"], cwd=ws, inherit_env=true, stdin=Empty, stdout=Collect, stderr=Collect)

  let pool = SessionPool::new()
  // 1. Detail-only edit moon.mod MUST deny with protected_file
  let resp_mod = handle_scan_workspace_call(
    pool,
    j_int(101),
    Map([
      ("session", j_str("p1_mod")),
      ("workspace_dir", j_str(ws)),
      (
        "request",
        j_obj([
          ("tool_name", j_str("write")),
          ("detail", j_str("edit moon.mod")),
          ("intent", j_arr([j_str("bump version")])),
        ]),
      ),
      ("deny_only", j_bool(true)),
    ]),
    false,
  )
  guard resp_mod is Object(rm1) &&
    j_get_obj(rm1, "result") is Some(res1) &&
    j_get_obj(res1, "structuredContent") is Some(sc1) else {
    abort("unexpected resp_mod")
  }
  assert_eq(j_get_str(sc1, "decision"), Some("deny"))
  let dr1 = j_get_arr(sc1, "deny_reasons").unwrap_or([])
  assert_true(dr1.any(fn(x) { x is String(s) && s.contains("protected_file") }))

  // 2. Deleting core/lib_test.mbt MUST NOT trigger delete_depended_pkg_file
  //    and PkgDep MUST NOT contain ("app", "test_helper")
  let resp_test = handle_scan_workspace_call(
    pool,
    j_int(102),
    Map([
      ("session", j_str("p1_test")),
      ("workspace_dir", j_str(ws)),
      (
        "request",
        j_obj([
          ("tool_name", j_str("remove")),
          ("detail", j_str("remove core/lib_test.mbt")),
          ("intent", j_arr([j_str("prune old test")])),
        ]),
      ),
      ("deny_only", j_bool(true)),
    ]),
    false,
  )
  guard resp_test is Object(rm2) &&
    j_get_obj(rm2, "result") is Some(res2) &&
    j_get_obj(res2, "structuredContent") is Some(sc2) else {
    abort("unexpected resp_test")
  }
  let dr2 = j_get_arr(sc2, "deny_reasons").unwrap_or([])
  assert_false(
    dr2.any(fn(x) { x is String(s) && s.contains("delete_depended_pkg_file") }),
  )
  guard pool.peek("p1_test") is Some(sess2) else { abort("missing session") }
  let deps = sess2.live_engine.query("PkgDep")
  for row in deps {
    match row {
      [Str("app"), Str("test_helper")] => abort("test-scoped import polluted PkgDep")
      _ => ()
    }
  }
}


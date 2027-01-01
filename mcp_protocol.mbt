///|
/// Pure Sans-IO JSON-RPC 2.0 & dual-version MCP protocol router.
/// Supports:
/// - Modern stateless MCP (`2026-07-28`): `server/discover` + `resultType: "complete"`
/// - Legacy MCP (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`)
/// - Pure in-memory tools 1-5 (`load_policy`, `ingest_json`, `check_action`,
///   `explain_verdict`, `simulate_what_if`) with zero filesystem/process IO.

///|
const ServerName = "latticelog_mcp"

///|
const ServerVersion = "0.3.0"

///|
const ModernProtocolVersion = "2026-07-28"

///|
const PreferredLegacyVersion = "2025-11-25"

///|
const GuardUiResourceUri = "ui://latticelog/guard.html"

///|
const GuardUiMimeType = "text/html;profile=mcp-app"

///|
const MaxUiHtmlBytes : Int32 = 10 * 1024 * 1024

///|
const ServerInstructions = "Neuro-symbolic policy & guardrail server powered by wehhew/latticelog. Use load_policy -> ingest_json -> check_action / explain_verdict / simulate_what_if, or open_guard_panel for the interactive UI. Pure in-memory tools are 100% fork-isolated; scan_workspace uses an immutable manifest snapshot cache with demand-driven local collection, and audit_diff performs L3 post-execution workspace diff auditing."

///|
fn is_supported_legacy_version(v : String) -> Bool {
  v == "2025-11-25" ||
  v == "2025-06-18" ||
  v == "2025-03-26" ||
  v == "2024-11-05"
}

///|
fn request_is_modern(msg : Map[String, Json]) -> Bool {
  match j_get_obj(msg, "params") {
    Some(params) =>
      match j_get_obj(params, "_meta") {
        Some(meta) =>
          j_get_str(meta, "io.modelcontextprotocol/protocolVersion") ==
          Some(ModernProtocolVersion)
        None => false
      }
    None => false
  }
}

///|
fn jsonrpc_result(id : Json, result : Json) -> Json {
  j_obj([("jsonrpc", j_str("2.0")), ("id", id), ("result", result)])
}

///|
fn jsonrpc_error(id : Json, code : Int32, message : String) -> Json {
  j_obj([
    ("jsonrpc", j_str("2.0")),
    ("id", id),
    ("error", j_obj([("code", j_int(code)), ("message", j_str(message))])),
  ])
}

///|
fn with_modern_complete(result : Json, is_modern : Bool) -> Json {
  if !is_modern {
    return result
  }
  match result {
    Object(m) => {
      let out : Map[String, Json] = Map([])
      out["resultType"] = j_str("complete")
      for k, v in m {
        if k != "resultType" {
          out[k] = v
        }
      }
      Json::object(out)
    }
    _ => result
  }
}

///|
fn mcp_tool_ok(
  summary : String,
  structured : Json,
  is_modern : Bool,
) -> Json {
  let text = "\{summary}\n\{structured.stringify()}"
  let base = j_obj([
    (
      "content",
      j_arr([j_obj([("type", j_str("text")), ("text", j_str(text))])]),
    ),
    ("structuredContent", structured),
    ("isError", j_bool(false)),
  ])
  with_modern_complete(base, is_modern)
}

///|
fn mcp_tool_ok_compact(
  summary : String,
  structured : Json,
  is_modern : Bool,
) -> Json {
  let base = j_obj([
    (
      "content",
      j_arr([j_obj([("type", j_str("text")), ("text", j_str(summary))])]),
    ),
    ("structuredContent", structured),
    ("isError", j_bool(false)),
  ])
  with_modern_complete(base, is_modern)
}

///|
fn mcp_tool_ok_for_session(
  summary : String,
  structured : Json,
  is_modern : Bool,
  compact : Bool,
) -> Json {
  if compact {
    mcp_tool_ok_compact(summary, structured, is_modern)
  } else {
    mcp_tool_ok(summary, structured, is_modern)
  }
}

///|
fn mcp_tool_err(message : String, is_modern : Bool) -> Json {
  let base = j_obj([
    (
      "content",
      j_arr([j_obj([("type", j_str("text")), ("text", j_str(message))])]),
    ),
    ("isError", j_bool(true)),
  ])
  with_modern_complete(base, is_modern)
}

///|
fn tool_annotations(
  read_only~ : Bool,
  destructive~ : Bool,
  idempotent~ : Bool,
  open_world~ : Bool,
) -> Json {
  j_obj([
    ("readOnlyHint", j_bool(read_only)),
    ("destructiveHint", j_bool(destructive)),
    ("idempotentHint", j_bool(idempotent)),
    ("openWorldHint", j_bool(open_world)),
  ])
}

///|
fn ui_bound_tool_meta() -> Json {
  j_obj([
    ("ui", j_obj([("resourceUri", j_str(GuardUiResourceUri))])),
    ("ui/resourceUri", j_str(GuardUiResourceUri)),
  ])
}

///|
fn guard_ui_resource_meta() -> Json {
  j_obj([
    (
      "ui",
      j_obj([
        ("prefersBorder", j_bool(false)),
        ("csp", j_obj([])),
        (
          "availableDisplayModes",
          j_arr([j_str("inline"), j_str("fullscreen")]),
        ),
      ]),
    ),
  ])
}

///|
fn build_tools_list() -> Json {
  let session_prop = j_obj([
    ("type", j_str("string")),
    ("description", j_str("Named policy session (default: \"default\", max 16 LRU slots).")),
  ])
  let shred_rules_prop = j_obj([
    (
      "description",
      j_str(
        "Optional canonical ShredSpec v1 JSON ({rules, maxDepth?: Int32 >= 1, default 256}) with op steps (field/index/eachElem/eachElemIndexed/eachEntry), op exprs (self/field/path/ctx/const/coalesce), and bind [[name, expr]]; MCP enforces AST caps (depth<=32, rules<=128, exprs<=4096, path/coalesce<=32). Legacy aliases (kind/snake_case/max_depth/object bind/top-level array) also accepted.",
      ),
    ),
  ])
  j_arr([
    j_obj([
      ("name", j_str("load_policy")),
      (
        "description",
        j_str(
          "编译并加载神经符号 Datalog 策略（内置 workspace_guard / sbom_audit / rbac_audit 预设或自定义 .dl） | Compile and load a neuro-symbolic Datalog policy into a session from a built-in preset (workspace_guard | sbom_audit | rbac_audit) or custom .dl program. Provenance is always enabled; invalid programs return formatted diagnostics without disturbing existing sessions.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=false,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              (
                "preset",
                j_obj([
                  ("type", j_str("string")),
                  ("enum", j_arr([j_str("workspace_guard"), j_str("sbom_audit"), j_str("rbac_audit")])),
                ]),
              ),
              ("program", j_obj([("type", j_str("string")), ("description", j_str("Custom latticelog Datalog program."))])),
              ("deny_only", j_obj([("type", j_str("boolean")), ("description", j_str("Only for workspace_guard (default: true)."))])),
              ("max_facts", j_obj([("type", j_str("integer"))])),
              ("max_iterations", j_obj([("type", j_str("integer"))])),
              ("max_proof_nodes", j_obj([("type", j_str("integer"))])),
            ]),
          ),
        ]),
      ),
    ]),
    j_obj([
      ("name", j_str("ingest_json")),
      (
        "description",
        j_str(
          "通过 fork() 隔离事务原子摄入结构化事实或 JSON 数据（支持 rows、ShredSpec 拆表与通用 JSON 文档） | Atomically ingest facts into a session via a fork() transaction. Accepts rows ({RelName: [obj_or_positional_array]}), shredded JSON (json_data + optional shred_rules), and/or schema-less doc_json.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=false,
          destructive=false,
          idempotent=false,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              ("clear_first", j_obj([("type", j_str("boolean"))])),
              ("rows", j_obj([("type", j_str("object")), ("description", j_str("Map from relation name to array of row objects or positional arrays."))])),
              ("json_data", j_obj([("description", j_str("Structured JSON input shredded via shred_rules or the preset default ShredSpec."))])),
              ("shred_rules", shred_rules_prop),
              ("doc_json", j_obj([("description", j_str("Arbitrary JSON document loaded via Engine::load_json_doc."))])),
              ("doc_prefix", j_obj([("type", j_str("string"))])),
              ("doc_max_depth", j_obj([("type", j_str("integer"))])),
            ]),
          ),
        ]),
      ),
    ]),
    j_obj([
      ("name", j_str("check_action")),
      (
        "description",
        j_str(
          "在隔离 fork() 副本上评估操作是否放行/拦截/需复核，返回裁决、违例项、风险摘要与因果证明 | Evaluate an action against a session on an isolated fork() copy. Returns Decision, violations, risk summary, stats, assurance_level, toctou_protected=false, and optional pruned proof summary. Only updates the live session when commit=true and evaluation succeeds.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=false,
          destructive=false,
          idempotent=false,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              ("action_rows", j_obj([("type", j_str("object"))])),
              ("action_json", j_obj([("description", j_str("JSON action payload shredded via shred_rules or preset default."))])),
              ("shred_rules", shred_rules_prop),
              ("commit", j_obj([("type", j_str("boolean"))])),
              ("query_relations", j_obj([("type", j_str("array")), ("items", j_obj([("type", j_str("string"))]))])),
              ("include_proof_summary", j_obj([("type", j_str("boolean"))])),
              (
                "enforcement_context",
                j_obj([
                  ("type", j_str("string")),
                  ("enum", j_arr([j_str("mcp"), j_str("pre_hook"), j_str("l3_post_audit")])),
                  ("description", j_str("Caller enforcement context for honest assurance_level reporting (default: mcp -> L1a_advisory_mcp).")),
                ]),
              ),
            ]),
          ),
        ]),
      ),
      ("_meta", ui_bound_tool_meta()),
    ]),
    j_obj([
      ("name", j_str("explain_verdict")),
      (
        "description",
        j_str(
          "导出指定元组或全部违例/裁决的 BFS 裁剪因果证明图（Proof DAG JSON）与简明推导链 | Export a BFS-pruned Proof DAG JSON and concise causal chain explanation for a specific (relation, tuple) or automatically for all DenyReason/EscalateReason/Decision facts from the last check_action or live session.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=true,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              ("relation", j_obj([("type", j_str("string"))])),
              ("tuple", j_obj([("description", j_str("Key object {col: val} or positional array [...]."))])),
              ("max_nodes", j_obj([("type", j_str("integer"))])),
              ("max_depth", j_obj([("type", j_str("integer"))])),
            ]),
          ),
        ]),
      ),
      ("_meta", ui_bound_tool_meta()),
    ]),
    j_obj([
      ("name", j_str("simulate_what_if")),
      (
        "description",
        j_str(
          "在完全隔离的 fork() 分支上执行 What-If 反事实模拟，对比增删事实前后的裁决与违例变化且零污染父会话 | Counterfactual diff strictly isolated via fork(): compare before vs after decision, added/resolved violations (with proofs), and relation diffs without mutating or tainting the parent session even if a rule aborts.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=true,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              ("add_rows", j_obj([("type", j_str("object"))])),
              ("ingest_json", j_obj([("description", j_str("Additional JSON shredded into the counterfactual fork."))])),
              ("shred_rules", shred_rules_prop),
              ("retract_rows", j_obj([("type", j_str("object"))])),
              ("retract_keys", j_obj([("type", j_str("object"))])),
              ("watch_relations", j_obj([("type", j_str("array")), ("items", j_obj([("type", j_str("string"))]))])),
              ("explain_added", j_obj([("type", j_str("boolean"))])),
            ]),
          ),
        ]),
      ),
      ("_meta", ui_bound_tool_meta()),
    ]),
    j_obj([
      ("name", j_str("scan_workspace")),
      (
        "description",
        j_str(
          "只读审计工作区操作（不修改工作区文件，仅更新内存快照缓存与最近裁决；拦截越界软链接、受保护文件与跨包发布半径波及） | Read-only workspace auditor (never modifies workspace files; updates in-memory manifest snapshot cache and latest verdict). Uses an immutable manifest-snapshot + demand-driven local collector feeding workspace_guard, spawns zero git subprocesses on read-only ops, runs hardened single-path git checks on destructive ops, and fails closed on corrupt manifests.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=true,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          ("required", j_arr([j_str("workspace_dir"), j_str("request")])),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              ("workspace_dir", j_obj([("type", j_str("string"))])),
              (
                "request",
                j_obj([
                  ("type", j_str("object")),
                  (
                    "description",
                    j_str(
                      "OpenSeek/Claude/Cursor/Antigravity ReviewRequest: {tool_name, detail, body?, tool_input?, intent?}.",
                    ),
                  ),
                  (
                    "properties",
                    j_obj([
                      (
                        "tool_name",
                        j_obj([
                          ("type", j_str("string")),
                          (
                            "description",
                            j_str(
                              "Tool name (e.g. read_file, write_file, delete_file, Bash, Write, Edit, Shell, StrReplace, run_command, replace_file_content).",
                            ),
                          ),
                        ]),
                      ),
                      (
                        "detail",
                        j_obj([
                          ("type", j_str("string")),
                          (
                            "description",
                            j_str("Human summary or raw command string describing the action."),
                          ),
                        ]),
                      ),
                      (
                        "body",
                        j_obj([
                          (
                            "description",
                            j_str(
                              "Tool arguments object or JSON/command string (supports path/file_path/TargetFile/AbsolutePath/paths and command/CommandLine/cmd).",
                            ),
                          ),
                        ]),
                      ),
                      (
                        "tool_input",
                        j_obj([
                          (
                            "description",
                            j_str(
                              "Claude Code / Cursor hook tool_input object or JSON string (unwrapped alongside body).",
                            ),
                          ),
                        ]),
                      ),
                      (
                        "intent",
                        j_obj([
                          (
                            "oneOf",
                            j_arr([
                              j_obj([("type", j_str("string"))]),
                              j_obj([
                                ("type", j_str("array")),
                                ("items", j_obj([("type", j_str("string"))])),
                              ]),
                            ]),
                          ),
                          (
                            "description",
                            j_str(
                              "User intent or restriction string / array of strings checked for explicit target mentions and restriction keywords.",
                            ),
                          ),
                        ]),
                      ),
                    ]),
                  ),
                ]),
              ),
              ("deny_only", j_obj([("type", j_str("boolean"))])),
              ("auto_load_preset", j_obj([("type", j_str("boolean"))])),
              ("auto_check", j_obj([("type", j_str("boolean"))])),
              (
                "refresh_mode",
                j_obj([
                  ("type", j_str("string")),
                  ("enum", j_arr([j_str("auto"), j_str("force"), j_str("cached")])),
                  ("description", j_str("Manifest snapshot cache policy: auto (verify tracked manifests, root policies, and target ancestor dirs; default), force (full manifest rescan), or cached (reuse in-memory snapshot).")),
                ]),
              ),
              (
                "enforcement_context",
                j_obj([
                  ("type", j_str("string")),
                  ("enum", j_arr([j_str("mcp"), j_str("pre_hook"), j_str("l3_post_audit")])),
                  ("description", j_str("Caller enforcement context for honest assurance_level reporting (default: mcp -> L1a_advisory_mcp).")),
                ]),
              ),
            ]),
          ),
        ]),
      ),
      ("_meta", ui_bound_tool_meta()),
    ]),
    j_obj([
      ("name", j_str("audit_diff")),
      (
        "description",
        j_str(
          "L3 事后只读工作区差异审计器（不修改工作区文件，仅刷新内存快照缓存与最近裁决；审计 OverlayFS 或 hardened git status 变更路径） | Read-only L3 post-execution workspace diff auditor (never modifies workspace files; updates in-memory manifest snapshot cache and latest verdict). Force-refreshes the manifest snapshot (catching new/corrupted moon.pkg/moon.mod/policy files), audits caller-supplied OverlayFS changed_paths or hardened git status -z [--ignored=matching], and returns deterministic violations with Proof DAGs.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=true,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          ("required", j_arr([j_str("workspace_dir")])),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              ("workspace_dir", j_obj([("type", j_str("string"))])),
              (
                "changed_paths",
                j_obj([
                  ("type", j_str("array")),
                  ("items", j_obj([("type", j_str("string"))])),
                  ("description", j_str("Optional exact changed paths (e.g. from L3 OverlayFS upperdir) bypassing host git invocation.")),
                ]),
              ),
              ("git_dir", j_obj([("type", j_str("string")), ("description", j_str("Optional trusted --git-dir override when collecting diffs via git."))])),
              ("include_ignored", j_obj([("type", j_str("boolean")), ("description", j_str("Include .gitignore-matched paths via --ignored=matching when collecting diffs via git (default: true so ignored .env secrets and symlinks outside skipped cache directories are audited)."))])),
              ("skip_ignored_cache_dirs", j_obj([("type", j_str("boolean")), ("description", j_str("Skip verified non-symlink build/dependency cache directories (_build, .mooncakes, node_modules, target, .venv, venv, vendor, __pycache__) at any depth when collecting ignored git paths (default: true). Symlink-replaced cache dirs are always audited; pass false (or explicit OverlayFS changed_paths) for exhaustive auditing inside cache directories."))])),
              ("deny_only", j_obj([("type", j_str("boolean")), ("description", j_str("Evaluate in deny_only mode (default: true)."))])),
              (
                "enforcement_context",
                j_obj([
                  ("type", j_str("string")),
                  ("enum", j_arr([j_str("mcp"), j_str("pre_hook"), j_str("l3_post_audit")])),
                  ("description", j_str("Caller enforcement context for honest assurance_level reporting (default: mcp -> L1a_advisory_mcp; pass l3_post_audit from an L3 container host).")),
                ]),
              ),
            ]),
          ),
        ]),
      ),
      ("_meta", ui_bound_tool_meta()),
    ]),
    j_obj([
      ("name", j_str("open_guard_panel")),
      (
        "description",
        j_str(
          "打开 LatticeLog Guard 交互式安全护栏面板（支持会话切换、裁决展示、SVG 因果证明图与 What-If 反事实模拟，可选 lang='zh'|'en'） | Open the interactive LatticeLog Guard UI panel showing live policy sessions, latest Verdict, Why-Provenance Proof DAG, and fork-isolated What-If simulator. All parameters are optional so side-pane and global entrypoints work with {}.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=true,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          (
            "properties",
            j_obj([
              ("session", session_prop),
              (
                "preset",
                j_obj([
                  ("type", j_str("string")),
                  (
                    "enum",
                    j_arr([
                      j_str("workspace_guard"),
                      j_str("sbom_audit"),
                      j_str("rbac_audit"),
                    ]),
                  ),
                ]),
              ),
              (
                "lang",
                j_obj([
                  ("type", j_str("string")),
                  ("enum", j_arr([j_str("zh"), j_str("en")])),
                  (
                    "description",
                    j_str("Optional initial UI display language ('zh' or 'en')."),
                  ),
                ]),
              ),
            ]),
          ),
        ]),
      ),
      (
        "_meta",
        j_obj([
          (
            "ui",
            j_obj([
              ("resourceUri", j_str(GuardUiResourceUri)),
              (
                "entrypoints",
                j_arr([
                  j_obj([("type", j_str("global"))]),
                  j_obj([("type", j_str("thread"))]),
                ]),
              ),
            ]),
          ),
          ("ui/resourceUri", j_str(GuardUiResourceUri)),
          (
            "com.google.antigravity/ui",
            j_obj([
              (
                "entrypoints",
                j_arr([
                  j_obj([
                    ("type", j_str("aux_pane")),
                    ("title", j_str("LatticeLog Guard")),
                    ("hideFloatingComposer", j_bool(true)),
                  ]),
                  j_obj([
                    ("type", j_str("global")),
                    ("title", j_str("LatticeLog Guard")),
                  ]),
                ]),
              ),
            ]),
          ),
        ]),
      ),
    ]),
    j_obj([
      ("name", j_str("app_state")),
      (
        "description",
        j_str(
          "App-internal snapshot of active policy sessions and the latest verdict/proof state for the LatticeLog Guard UI.",
        ),
      ),
      (
        "annotations",
        tool_annotations(
          read_only=true,
          destructive=false,
          idempotent=true,
          open_world=false,
        ),
      ),
      (
        "inputSchema",
        j_obj([
          ("type", j_str("object")),
          ("properties", j_obj([("session", session_prop)])),
        ]),
      ),
      (
        "_meta",
        j_obj([("ui", j_obj([("visibility", j_arr([j_str("app")]))]))]),
      ),
    ]),
  ])
}

///|
fn stats_to_json(stats : @latticelog.RunStats) -> Json {
  j_obj([
    ("total_facts", j_int(stats.total_facts())),
    ("iterations", j_int(stats.iterations())),
    ("strata_evaluated", j_int(stats.strata_evaluated())),
    ("proof_nodes", j_int(stats.proof_nodes())),
    ("arena_cells", j_int(stats.arena_cells())),
    ("index_entries", j_int(stats.index_entries())),
    ("string_bytes", j_int(stats.string_bytes())),
    ("widening_applied", j_int(stats.widening_applied())),
    ("narrowing_applied", j_int(stats.narrowing_applied())),
  ])
}

///|
fn ensure_workspace_policy_mode(
  eng : @latticelog.Engine,
  sess : PolicySession,
) -> Unit {
  if sess.preset_name == Some("workspace_guard") {
    let existing = eng.query("PolicyMode") catch { _ => [] }
    if existing.is_empty() {
      let mode = if sess.deny_only { "deny_only" } else { "with_repo_allow" }
      let _ = eng.add_fact("PolicyMode", [Str(mode)]) catch { _ => false }
    }
  }
}

///|
fn require_session(
  pool : SessionPool,
  args : Map[String, Json],
) -> PolicySession raise McpToolError {
  let name = normalize_session_name(args)
  match pool.get(name) {
    Some(s) => s
    None =>
      raise ToolError(
        "Session '\{name}' not found. Call load_policy first (preset or custom program).",
      )
  }
}

///|
fn tool_load_policy(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  let name = normalize_session_name(args)
  let preset_opt = j_get_str(args, "preset")
  let program_opt = j_get_str(args, "program")
  match (preset_opt, program_opt) {
    (Some(_), Some(_)) =>
      raise ToolError("Provide either 'preset' or 'program', not both.")
    (None, None) =>
      raise ToolError("Must provide either 'preset' or 'program'.")
    _ => ()
  }
  let (max_facts, max_iterations, max_proof_nodes, cfg) = make_engine_config(
    j_get_int32(args, "max_facts"),
    j_get_int32(args, "max_iterations"),
    j_get_int32(args, "max_proof_nodes"),
  )
  let deny_only = j_get_bool(args, "deny_only").unwrap_or(true)
  let (preset_name, src, default_shred_spec, shred_hint) = match preset_opt {
    Some(p) =>
      match lookup_preset(p) {
        Some(pd) => (Some(pd.name), pd.program, Some(pd.shred_spec), Some(pd.shred_hint))
        None =>
          raise ToolError(
            "Unknown preset '\{p}'. Expected one of: workspace_guard, sbom_audit, rbac_audit.",
          )
      }
    None => (None, program_opt.unwrap_or(""), None, None)
  }
  let base_engine = @latticelog.Engine::new(config=cfg)
  base_engine.load_program(src) catch {
    err => raise ToolError(format_datalog_error(err))
  }
  let live_engine = base_engine.fork() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  let plan = base_engine.explain_plan()
  let sess : PolicySession = {
    name,
    preset_name,
    deny_only,
    base_engine,
    live_engine,
    last_checked_engine: None,
    last_verdict: None,
    default_shred_spec,
    last_used_seq: 0L,
  }
  pool.put(sess)
  let label = preset_name.unwrap_or("custom")
  let structured = j_obj([
    ("session", j_str(name)),
    ("policy", j_str(label)),
    ("deny_only", j_bool(deny_only)),
    ("rule_count", j_int(plan.rule_count)),
    ("stratum_count", j_int(plan.strata.length())),
    ("relations", plan_relations_json(plan)),
    (
      "limits",
      j_obj([
        ("max_facts", j_int(max_facts)),
        ("max_iterations", j_int(max_iterations)),
        ("max_proof_nodes", j_int(max_proof_nodes)),
      ]),
    ),
    (
      "default_shred_hint",
      match shred_hint {
        Some(h) => j_str(h)
        None => Json::null()
      },
    ),
  ])
  (
    "Loaded policy '\{label}' into session '\{name}' (\{plan.relations.length()} relations, \{plan.rule_count} rules).",
    structured,
  )
}

///|
fn tool_ingest_json(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  let sess = require_session(pool, args)
  let clear_first = j_get_bool(args, "clear_first").unwrap_or(false)
  let src_eng = if clear_first { sess.base_engine } else { sess.live_engine }
  let staged = src_eng.fork() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  let mut rows_loaded : Int32 = 0
  let mut shred_loaded : Int32 = 0
  let mut doc_loaded : Int64 = 0L
  match args.get("rows") {
    Some(Object(rows_map)) => rows_loaded = ingest_rows_into_engine(staged, rows_map)
    Some(_) => raise ToolError("'rows' must be an object mapping relation names to row arrays")
    None => ()
  }
  match args.get("json_data") {
    Some(data) =>
      shred_loaded = ingest_shredded_into_engine(
        staged,
        data,
        args.get("shred_rules"),
        sess.default_shred_spec,
      )
    None => ()
  }
  match args.get("doc_json") {
    Some(doc) => {
      let prefix = j_get_str(args, "doc_prefix")
      let max_depth = j_get_int32(args, "doc_max_depth")
      doc_loaded = (
        match (prefix, max_depth) {
          (Some(p), Some(md)) =>
            staged.load_json_doc(doc, prefix=p, max_depth=clamp_int32(md, 1, 32))
          (Some(p), None) => staged.load_json_doc(doc, prefix=p)
          (None, Some(md)) =>
            staged.load_json_doc(doc, max_depth=clamp_int32(md, 1, 32))
          (None, None) => staged.load_json_doc(doc)
        }
      ) catch {
        err => raise ToolError(format_datalog_error(err))
      }
    }
    None => ()
  }
  // Commit atomically only after all ingestion succeeded
  sess.live_engine = staged
  sess.last_checked_engine = None
  sess.last_verdict = None
  let structured = j_obj([
    ("session", j_str(sess.name)),
    ("clear_first", j_bool(clear_first)),
    ("rows_loaded", j_int(rows_loaded)),
    ("shred_facts_loaded", j_int(shred_loaded)),
    ("doc_facts_loaded", j_int64(doc_loaded)),
  ])
  (
    "Ingested facts into session '\{sess.name}' (rows=\{rows_loaded}, shred=\{shred_loaded}, doc=\{doc_loaded}).",
    structured,
  )
}

///|
fn extract_sorted_violation_list(
  eng : @latticelog.Engine,
  rel : String,
) -> (Array[String], Json) {
  let plan = eng.explain_plan()
  if !has_relation(plan, rel) {
    return ([], j_arr([]))
  }
  let rows = eng.query(rel) catch { _ => return ([], j_arr([])) }
  let labels : Array[String] = []
  for r in rows {
    labels.push(tuple_to_key_string(r[:]))
  }
  labels.sort()
  let arr : Array[Json] = labels.map(j_str)
  (labels, j_arr(arr))
}

///|
fn collect_verdict_from_engine(
  eng : @latticelog.Engine,
  sess : PolicySession,
  query_relations : Array[String],
  include_proof_summary : Bool,
) -> (String, Json) raise McpToolError {
  let plan = eng.explain_plan()
  let decision = query_decision_str(eng)
  let (deny_labels, deny_json) = extract_sorted_violation_list(eng, "DenyReason")
  let (_, esc_json) = extract_sorted_violation_list(eng, "EscalateReason")
  let mut max_score : Int64 = 0L
  let scores_out : Array[Json] = []
  if has_relation(plan, "TotalRiskScore") {
    let score_rows = eng.query("TotalRiskScore") catch { _ => [] }
    for r in score_rows {
      match r {
        [Str(p), Int(s)] => {
          if s > max_score {
            max_score = s
          }
          scores_out.push(j_obj([("path", j_str(p)), ("score", j_int64(s))]))
        }
        _ => ()
      }
    }
  }
  let tags : Array[String] = []
  if has_relation(plan, "TargetRiskTags") {
    let tag_rows = eng.query("TargetRiskTags") catch { _ => [] }
    for r in tag_rows {
      match r {
        [_, Set(items)] =>
          for it in items {
            match it {
              Str(t) => if !tags.contains(t) { tags.push(t) }
              _ => ()
            }
          }
        _ => ()
      }
    }
  }
  tags.sort()
  let queried : Map[String, Json] = Map([])
  for rel in query_relations {
    queried[rel] = query_relation_json_safe(eng, rel)
  }
  let (proof_entries, proof_summary) = if include_proof_summary {
    auto_explain_engine(eng, DefaultProofMaxNodes, DefaultProofMaxDepth)
  } else {
    ([], "")
  }
  let stats = eng.stats()
  let reason = match decision {
    "deny" => {
      let d_str = deny_labels.join(", ")
      "Decision=deny; violations=[\{d_str}]"
    }
    "escalate" => "Decision=escalate; review required."
    "allow" => "Decision=allow; zero policy violations."
    _ => "Evaluated session '\{sess.name}' (no Decision relation)."
  }
  let structured = j_obj([
    ("session", j_str(sess.name)),
    ("decision", j_str(decision)),
    ("reason", j_str(reason)),
    ("deny_reasons", deny_json),
    ("escalate_reasons", esc_json),
    ("max_risk_score", j_int64(max_score)),
    ("target_scores", j_arr(scores_out)),
    ("risk_tags", j_arr(tags.map(j_str))),
    ("queried", Json::object(queried)),
    ("proof_summary", j_str(proof_summary)),
    ("proofs", j_arr(proof_entries)),
    ("stats", stats_to_json(stats)),
  ])
  (reason, structured)
}

///|
fn attach_field(obj : Json, key : String, val : Json) -> Json {
  match obj {
    Object(m) => {
      let out : Map[String, Json] = Map([])
      for k, v in m {
        out[k] = v
      }
      out[key] = val
      Json::object(out)
    }
    _ => obj
  }
}

///|
fn tool_check_action(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  let sess = require_session(pool, args)
  let t0 = @bench.monotonic_clock_start()
  let eng = sess.live_engine.fork() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  match args.get("action_json") {
    Some(data) => {
      let _ = ingest_shredded_into_engine(
        eng,
        data,
        args.get("shred_rules"),
        sess.default_shred_spec,
      )
    }
    None => ()
  }
  match args.get("action_rows") {
    Some(Object(rows_map)) => {
      let _ = ingest_rows_into_engine(eng, rows_map)
    }
    Some(_) => raise ToolError("'action_rows' must be an object")
    None => ()
  }
  ensure_workspace_policy_mode(eng, sess)
  let _ = eng.run() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  let query_relations : Array[String] = []
  match j_get_arr(args, "query_relations") {
    Some(arr) =>
      for it in arr {
        if it is String(s) {
          query_relations.push(s)
        }
      }
    None => ()
  }
  let include_proof_summary = j_get_bool(args, "include_proof_summary").unwrap_or(
    true,
  )
  let commit = j_get_bool(args, "commit").unwrap_or(false)
  let (summary, base_structured) = collect_verdict_from_engine(
    eng,
    sess,
    query_relations,
    include_proof_summary,
  )
  let eval_us = round2(@bench.monotonic_clock_end(t0))
  let assurance_level = assurance_level_for_context(
    j_get_str(args, "enforcement_context"),
  )
  let structured = attach_field(
    attach_field(
      attach_field(
        attach_field(base_structured, "committed", j_bool(commit)),
        "eval_us",
        Json::number(eval_us),
      ),
      "assurance_level",
      j_str(assurance_level),
    ),
    "toctou_protected",
    j_bool(false),
  )
  sess.last_checked_engine = Some(eng)
  sess.last_verdict = Some(structured)
  if commit {
    sess.live_engine = eng.fork() catch {
      err => raise ToolError(format_datalog_error(err))
    }
  }
  (summary, structured)
}

///|
fn tool_explain_verdict(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  let sess = require_session(pool, args)
  let max_nodes = clamp_int32(
    j_get_int32(args, "max_nodes").unwrap_or(DefaultProofMaxNodes),
    1,
    HardProofMaxNodes,
  )
  let max_depth = clamp_int32(
    j_get_int32(args, "max_depth").unwrap_or(DefaultProofMaxDepth),
    1,
    HardProofMaxDepth,
  )
  let eng = match sess.last_checked_engine {
    Some(checked) => checked
    None => {
      let f = sess.live_engine.fork() catch {
        err => raise ToolError(format_datalog_error(err))
      }
      ensure_workspace_policy_mode(f, sess)
      let _ = f.run() catch {
        err => raise ToolError(format_datalog_error(err))
      }
      sess.last_checked_engine = Some(f)
      f
    }
  }
  match j_get_str(args, "relation") {
    Some(rel_name) => {
      guard args.get("tuple") is Some(tuple_json) else {
        raise ToolError("'tuple' is required when 'relation' is provided")
      }
      let dag_opt = eng.explain_json(rel_name, tuple_json) catch {
        err => raise ToolError(format_datalog_error(err))
      }
      let echoed_tuple = canonicalize_explain_tuple(eng, rel_name, tuple_json)
      match dag_opt {
        Some(dag) => {
          let (pruned, summary) = prune_and_render_proof(
            dag,
            max_nodes~,
            max_depth~,
          )
          let structured = j_obj([
            ("session", j_str(sess.name)),
            ("found", j_bool(true)),
            ("relation", j_str(rel_name)),
            ("tuple", echoed_tuple),
            ("summary", j_str(summary)),
            ("proof", pruned),
          ])
          (summary, structured)
        }
        None => {
          let structured = j_obj([
            ("session", j_str(sess.name)),
            ("found", j_bool(false)),
            ("relation", j_str(rel_name)),
            ("tuple", echoed_tuple),
            ("summary", j_str("Tuple not derived or absent.")),
            ("proof", Json::null()),
          ])
          ("Tuple not derived or absent.", structured)
        }
      }
    }
    None => {
      let (entries, summary) = auto_explain_engine(eng, max_nodes, max_depth)
      let msg = if summary.is_empty() {
        "No DenyReason, EscalateReason, or Decision proofs available."
      } else {
        summary
      }
      let structured = j_obj([
        ("session", j_str(sess.name)),
        ("count", j_int(entries.length())),
        ("summary", j_str(msg)),
        ("proofs", j_arr(entries)),
      ])
      (msg, structured)
    }
  }
}

///|
fn default_watch_relations(plan : @latticelog.PlanSummary) -> Array[String] {
  let candidates = [
    "Decision", "DenyReason", "EscalateReason", "VulnImpact", "LicenseConflict",
    "AllowedAccess", "DeniedByPolicy", "ReleaseImpact",
  ]
  let out : Array[String] = []
  for c in candidates {
    if has_relation(plan, c) {
      out.push(c)
    }
  }
  out
}

///|
fn snapshot_relation_keys(
  eng : @latticelog.Engine,
  rel : String,
) -> Array[String] {
  let rows = eng.query(rel) catch { _ => return [] }
  let out = rows.map(r => tuple_to_key_string(r[:]))
  out.sort()
  out
}

///|
fn diff_string_sets(
  before : Array[String],
  after : Array[String],
) -> (Array[String], Array[String]) {
  let bmap : Map[String, Bool] = Map([])
  for x in before {
    bmap[x] = true
  }
  let amap : Map[String, Bool] = Map([])
  for x in after {
    amap[x] = true
  }
  let added : Array[String] = []
  for x in after {
    if bmap.get(x) is None {
      added.push(x)
    }
  }
  let removed : Array[String] = []
  for x in before {
    if amap.get(x) is None {
      removed.push(x)
    }
  }
  (added, removed)
}

///|
fn tool_simulate_what_if(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  let sess = require_session(pool, args)
  let t0 = @bench.monotonic_clock_start()
  let plan = sess.live_engine.explain_plan()

  // Before snapshot on an isolated fork
  let before_eng = sess.live_engine.fork() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  ensure_workspace_policy_mode(before_eng, sess)
  let _ = before_eng.run() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  let before_decision = query_decision_str(before_eng)
  let before_deny_pairs = query_violation_keys(before_eng, "DenyReason")
  let before_deny_keys = before_deny_pairs.map(p => p.0)
  before_deny_keys.sort()

  let watch_rels : Array[String] = match j_get_arr(args, "watch_relations") {
    Some(arr) => {
      let out : Array[String] = []
      for it in arr {
        if it is String(s) {
          out.push(s)
        }
      }
      out
    }
    None => default_watch_relations(plan)
  }
  let before_watch : Map[String, Array[String]] = Map([])
  for r in watch_rels {
    before_watch[r] = snapshot_relation_keys(before_eng, r)
  }

  // Counterfactual snapshot on a second isolated fork
  let after_eng = sess.live_engine.fork() catch {
    err => raise ToolError(format_datalog_error(err))
  }
  match args.get("retract_rows") {
    Some(Object(rmap)) => {
      let _ = retract_rows_from_engine(after_eng, rmap)
    }
    Some(_) => raise ToolError("'retract_rows' must be an object")
    None => ()
  }
  match args.get("retract_keys") {
    Some(Object(kmap)) => {
      let _ = retract_keys_from_engine(after_eng, kmap)
    }
    Some(_) => raise ToolError("'retract_keys' must be an object")
    None => ()
  }
  match args.get("ingest_json") {
    Some(data) => {
      let _ = ingest_shredded_into_engine(
        after_eng,
        data,
        args.get("shred_rules"),
        sess.default_shred_spec,
      )
    }
    None => ()
  }
  match args.get("add_rows") {
    Some(Object(amap)) => {
      let _ = ingest_rows_into_engine(after_eng, amap)
    }
    Some(_) => raise ToolError("'add_rows' must be an object")
    None => ()
  }
  ensure_workspace_policy_mode(after_eng, sess)
  let _ = after_eng.run() catch {
    err => raise ToolError(format_datalog_error(err))
  }

  let after_decision = query_decision_str(after_eng)
  let after_deny_pairs = query_violation_keys(after_eng, "DenyReason")
  let after_deny_keys = after_deny_pairs.map(p => p.0)
  after_deny_keys.sort()

  let (added_keys, resolved_keys) = diff_string_sets(
    before_deny_keys,
    after_deny_keys,
  )
  let explain_added = j_get_bool(args, "explain_added").unwrap_or(true)
  let added_json : Array[Json] = []
  let after_map : Map[String, Array[@latticelog.Value]] = Map([])
  for pair in after_deny_pairs {
    after_map[pair.0] = pair.1
  }
  for k in added_keys {
    let proof_obj = if explain_added {
      match after_map.get(k) {
        Some(tup) => {
          let dag_opt = after_eng.explain("DenyReason", tup[:]) catch { _ => None }
          match dag_opt {
            Some(dag) => {
              let (pruned, summary) = prune_and_render_proof(
                dag,
                max_nodes=DefaultProofMaxNodes,
                max_depth=DefaultProofMaxDepth,
              )
              j_obj([("summary", j_str(summary)), ("proof", pruned)])
            }
            None => Json::null()
          }
        }
        None => Json::null()
      }
    } else {
      Json::null()
    }
    added_json.push(j_obj([("violation", j_str(k)), ("explain", proof_obj)]))
  }
  let rel_diffs : Map[String, Json] = Map([])
  for r in watch_rels {
    let b = before_watch.get(r).unwrap_or([])
    let a = snapshot_relation_keys(after_eng, r)
    let (added, removed) = diff_string_sets(b, a)
    rel_diffs[r] = j_obj([
      ("added", j_arr(added.map(j_str))),
      ("removed", j_arr(removed.map(j_str))),
    ])
  }
  let eval_us = round2(@bench.monotonic_clock_end(t0))
  let summary = "What-if diff on session '\{sess.name}': \{before_decision} -> \{after_decision} (added_violations=\{added_keys.length()}, resolved_violations=\{resolved_keys.length()})."
  let structured = j_obj([
    ("session", j_str(sess.name)),
    ("before_decision", j_str(before_decision)),
    ("after_decision", j_str(after_decision)),
    ("added_violations", j_arr(added_json)),
    ("resolved_violations", j_arr(resolved_keys.map(j_str))),
    ("relation_diffs", Json::object(rel_diffs)),
    ("parent_isolated", j_bool(!sess.live_engine.is_aborted())),
    ("eval_us", Json::number(eval_us)),
  ])
  (summary, structured)
}

///|
fn build_session_summary_json(sess : PolicySession) -> Json {
  let plan = sess.base_engine.explain_plan()
  let rel_names : Array[Json] = []
  for r in plan.relations {
    rel_names.push(j_str(r.name))
  }
  let (has_verdict, decision, deny_reasons, escalate_reasons, eval_us, total_facts) = match
    sess.last_verdict {
    Some(Object(vm)) => {
      let dec = j_get_str(vm, "decision").unwrap_or("unknown")
      let dr = vm.get("deny_reasons").unwrap_or(j_arr([]))
      let er = vm.get("escalate_reasons").unwrap_or(j_arr([]))
      let eu = vm.get("eval_us").unwrap_or(Json::null())
      let tf = match j_get_obj(vm, "stats") {
        Some(st) => st.get("total_facts").unwrap_or(j_int(0))
        None => j_int(0)
      }
      (true, dec, dr, er, eu, tf)
    }
    _ => (false, "ready", j_arr([]), j_arr([]), Json::null(), j_int(0))
  }
  j_obj([
    ("name", j_str(sess.name)),
    ("preset", j_str(sess.preset_name.unwrap_or("custom"))),
    ("relation_count", j_int(plan.relations.length())),
    ("relations", j_arr(rel_names)),
    ("has_verdict", j_bool(has_verdict)),
    ("decision", j_str(decision)),
    ("deny_reasons", deny_reasons),
    ("escalate_reasons", escalate_reasons),
    ("total_facts", total_facts),
    ("eval_us", eval_us),
  ])
}

///|
fn build_pool_state_snapshot(
  pool : SessionPool,
  requested_session : String?,
  mode : String,
) -> (String, Json) {
  let names = pool.sorted_names()
  let active_name_opt : String? = match requested_session {
    Some(req) => {
      let trimmed = req.trim().to_owned()
      if !trimmed.is_empty() && pool.peek(trimmed) is Some(_) {
        Some(trimmed)
      } else {
        pool.most_recent_name()
      }
    }
    None => pool.most_recent_name()
  }
  let sessions_json : Array[Json] = []
  for n in names {
    if pool.peek(n) is Some(s) {
      sessions_json.push(build_session_summary_json(s))
    }
  }
  let verdict_json = match active_name_opt {
    Some(an) =>
      match pool.peek(an) {
        Some(s) => s.last_verdict.unwrap_or(Json::null())
        None => Json::null()
      }
    None => Json::null()
  }
  let active_name_json = match active_name_opt {
    Some(an) => j_str(an)
    None => Json::null()
  }
  let available_presets = j_arr([
    j_str("sbom_audit"),
    j_str("rbac_audit"),
    j_str("workspace_guard"),
  ])
  let structured = j_obj([
    ("mode", j_str(mode)),
    ("active_session", active_name_json),
    ("available_presets", available_presets),
    ("sessions", j_arr(sessions_json)),
    ("verdict", verdict_json),
  ])
  let summary = match active_name_opt {
    Some(an) =>
      "LatticeLog Guard \{mode}: \{names.length()} active session(s), focused='\{an}'."
    None =>
      "LatticeLog Guard \{mode}: ready (0 active sessions; presets: sbom_audit, rbac_audit, workspace_guard)."
  }
  (summary, structured)
}

///|
fn tool_open_guard_panel(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  let requested_session = j_get_str(args, "session")
  let (summary, base_sc) = match j_get_str(args, "preset") {
    Some(p) => {
      let target_sess = match requested_session {
        Some(s) if !s.trim().is_empty() => s.trim().to_owned()
        _ => "default"
      }
      if pool.peek(target_sess) is None {
        let load_args : Map[String, Json] = Map([])
        load_args["session"] = j_str(target_sess)
        load_args["preset"] = j_str(p)
        let _ = tool_load_policy(pool, load_args)
      }
      build_pool_state_snapshot(pool, Some(target_sess), "panel")
    }
    None => build_pool_state_snapshot(pool, requested_session, "panel")
  }
  let sc = match j_get_str(args, "lang") {
    Some("zh") => attach_field(base_sc, "lang", j_str("zh"))
    Some("en") => attach_field(base_sc, "lang", j_str("en"))
    _ => base_sc
  }
  (summary, sc)
}

///|
fn tool_app_state(
  pool : SessionPool,
  args : Map[String, Json],
) -> (String, Json) {
  build_pool_state_snapshot(pool, j_get_str(args, "session"), "state")
}

///|
fn build_resources_list() -> Json {
  j_arr([
    j_obj([
      ("uri", j_str(GuardUiResourceUri)),
      ("name", j_str("LatticeLog Guard UI")),
      (
        "description",
        j_str(
          "LatticeLog Guard 交互式裁决、因果证明图（Proof DAG）与 What-If 模拟控制台 | Interactive Verdict, Proof DAG, and What-If console for wehhew/latticelog_mcp",
        ),
      ),
      ("mimeType", j_str(GuardUiMimeType)),
      ("_meta", guard_ui_resource_meta()),
    ]),
  ])
}

///|
fn handle_resources_read(
  id : Json,
  params_opt : Map[String, Json]?,
  html_override : String?,
  is_modern : Bool,
) -> Json {
  guard params_opt is Some(params) else {
    return jsonrpc_error(id, -32602, "Invalid params: expected object")
  }
  guard j_get_str(params, "uri") is Some(uri) else {
    return jsonrpc_error(id, -32602, "Invalid params: missing string 'uri'")
  }
  guard uri == GuardUiResourceUri else {
    return jsonrpc_error(id, -32602, "Unknown resource URI: \{uri}")
  }
  let html = match html_override {
    Some(custom) if !custom.is_empty() && custom.length() < MaxUiHtmlBytes =>
      custom
    _ => embedded_guard_app_html
  }
  let payload = j_obj([
    (
      "contents",
      j_arr([
        j_obj([
          ("uri", j_str(GuardUiResourceUri)),
          ("mimeType", j_str(GuardUiMimeType)),
          ("text", j_str(html)),
          ("_meta", guard_ui_resource_meta()),
        ]),
      ]),
    ),
  ])
  jsonrpc_result(id, with_modern_complete(payload, is_modern))
}

///|
/// Dispatch one of the pure in-memory tools (zero fs/process IO).
fn dispatch_pure_tool(
  pool : SessionPool,
  name : String,
  args : Map[String, Json],
) -> (String, Json) raise McpToolError {
  match name {
    "load_policy" => tool_load_policy(pool, args)
    "ingest_json" => tool_ingest_json(pool, args)
    "check_action" => tool_check_action(pool, args)
    "explain_verdict" => tool_explain_verdict(pool, args)
    "simulate_what_if" => tool_simulate_what_if(pool, args)
    "open_guard_panel" => tool_open_guard_panel(pool, args)
    "app_state" => tool_app_state(pool, args)
    _ => raise ToolError("Unknown tool '\{name}'")
  }
}

///|
fn handle_pure_request(
  pool : SessionPool,
  msg : Map[String, Json],
) -> Json? {
  let id_opt = msg.get("id")
  // Notifications (no id field) MUST stay completely silent.
  guard id_opt is Some(id) else { return None }
  guard j_get_str(msg, "method") is Some(method_name) else {
    return Some(jsonrpc_error(id, -32600, "Invalid Request: missing string 'method'"))
  }
  let is_modern = request_is_modern(msg)
  match method_name {
    "server/discover" =>
      Some(
        jsonrpc_result(
          id,
          j_obj([
            ("resultType", j_str("complete")),
            ("supportedVersions", j_arr([j_str(ModernProtocolVersion)])),
            (
              "capabilities",
              j_obj([("tools", j_obj([])), ("resources", j_obj([]))]),
            ),
            ("instructions", j_str(ServerInstructions)),
            (
              "_meta",
              j_obj([
                (
                  "io.modelcontextprotocol/serverInfo",
                  j_obj([
                    ("name", j_str(ServerName)),
                    ("version", j_str(ServerVersion)),
                  ]),
                ),
              ]),
            ),
          ]),
        ),
      )
    "initialize" => {
      let req_ver = match j_get_obj(msg, "params") {
        Some(p) => j_get_str(p, "protocolVersion").unwrap_or(PreferredLegacyVersion)
        None => PreferredLegacyVersion
      }
      let ver = if is_supported_legacy_version(req_ver) {
        req_ver
      } else {
        PreferredLegacyVersion
      }
      pool.negotiated_protocol_version = Some(ver)
      Some(
        jsonrpc_result(
          id,
          j_obj([
            ("protocolVersion", j_str(ver)),
            (
              "capabilities",
              j_obj([("tools", j_obj([])), ("resources", j_obj([]))]),
            ),
            (
              "serverInfo",
              j_obj([
                ("name", j_str(ServerName)),
                ("version", j_str(ServerVersion)),
              ]),
            ),
            ("instructions", j_str(ServerInstructions)),
          ]),
        ),
      )
    }
    "ping" => Some(jsonrpc_result(id, j_obj([])))
    "tools/list" =>
      Some(
        jsonrpc_result(
          id,
          with_modern_complete(j_obj([("tools", build_tools_list())]), is_modern),
        ),
      )
    "resources/list" =>
      Some(
        jsonrpc_result(
          id,
          with_modern_complete(
            j_obj([("resources", build_resources_list())]),
            is_modern,
          ),
        ),
      )
    "resources/read" =>
      Some(handle_resources_read(id, j_get_obj(msg, "params"), None, is_modern))
    "tools/call" => {
      guard j_get_obj(msg, "params") is Some(params) else {
        return Some(jsonrpc_error(id, -32602, "Invalid params: expected object"))
      }
      guard j_get_str(params, "name") is Some(tool_name) else {
        return Some(jsonrpc_error(id, -32602, "Invalid params: missing tool 'name'"))
      }
      let args = j_get_obj(params, "arguments").unwrap_or(Map([]))
      let res = dispatch_pure_tool(pool, tool_name, args) catch {
        ToolError(err_msg) => return Some(jsonrpc_result(id, mcp_tool_err(err_msg, is_modern)))
      }
      let use_compact = pool.supports_compact_tool_text(is_modern)
      let tool_res = mcp_tool_ok_for_session(res.0, res.1, is_modern, use_compact)
      Some(jsonrpc_result(id, tool_res))
    }
    _ => Some(jsonrpc_error(id, -32601, "Method not found: \{method_name}"))
  }
}

///|
/// Built-in Policy Enforcement Point (PEP) CLI adapters for `wehhew/latticelog_mcp`:
/// - `--hook claude|cursor|antigravity [--workspace <dir>] [--deny-only=true|false]`
/// - `--audit-diff [--workspace <dir>] [--changed-paths ...] [--changed-path <p>] [--git-dir <dir>] [--include-ignored=true|false] [--skip-ignored-cache-dirs=true|false] [--deny-only=true|false] [--json]`
///
/// Runs `scan_workspace` (`enforcement_context="pre_hook"`) or `audit_diff`
/// (`enforcement_context="l3_post_audit"`) directly in-process with zero JSON-RPC framing
/// overhead and strict fail-closed error handling.

///|
priv enum HookHost {
  Claude
  Cursor
  Antigravity
}

///|
priv struct HookConfig {
  host : HookHost
  workspace_dir : String?
  deny_only : Bool
  refresh_mode : String
}

///|
priv struct AuditDiffCliConfig {
  workspace_dir : String?
  changed_paths : Array[String]?
  git_dir : String?
  include_ignored : Bool
  skip_ignored_cache_dirs : Bool
  deny_only : Bool
  json_output : Bool
}

///|
priv enum CliCommand {
  ServeMcp
  ShowVersion
  ShowHelp
  RunHook(HookConfig)
  RunAuditDiff(AuditDiffCliConfig)
  CliError(String, HookHost?)
}

///|
fn parse_hook_host(raw : String) -> HookHost? {
  match ascii_lower(raw.trim().to_owned()) {
    "claude" | "claude-code" | "claude_code" => Some(Claude)
    "cursor" => Some(Cursor)
    "antigravity" | "agy" => Some(Antigravity)
    _ => None
  }
}

///|
fn parse_cli_bool(raw : String) -> Bool? {
  match ascii_lower(raw.trim().to_owned()) {
    "true" | "1" | "yes" => Some(true)
    "false" | "0" | "no" => Some(false)
    _ => None
  }
}

///|
fn cli_usage_text() -> String {
  (
    #|Usage:
    #|  latticelog-mcp                                  Run JSON-RPC 2.0 MCP server over stdio (default)
    #|  latticelog-mcp --version | -v                   Print server name and version
    #|  latticelog-mcp --help | -h                      Show this help message
    #|  latticelog-mcp --hook <claude|cursor|antigravity> [options]
    #|                                                  Run synchronous PreToolUse PEP hook reading host JSON from stdin
    #|    --workspace <dir>                             Override workspace root (default: payload cwd / workspace_roots / process cwd)
    #|    --deny-only[=true|false]                      Toggle deny-only mode (default: true)
    #|    --with-repo-allow                             Alias for --deny-only=false
    #|    --refresh-mode <auto|force|cached>            Snapshot refresh mode (default: auto)
    #|  latticelog-mcp --audit-diff [options]           Run L3 post-execution workspace diff audit
    #|    --workspace <dir>                             Workspace root directory (default: process cwd)
    #|    --changed-paths <p1,p2,...>                   Explicit comma-separated changed relative paths (zero host git)
    #|    --changed-path <path>                         Explicit single changed path (repeatable, safe for paths with commas)
    #|    --git-dir <dir>                               Host-trusted .git directory override for auto-git mode
    #|    --include-ignored[=true|false]                Audit .gitignore'd paths in auto-git mode (default: true)
    #|    --skip-ignored-cache-dirs[=true|false]        Skip non-symlink build/dep cache dirs in auto-git mode (default: true)
    #|    --deny-only[=true|false]                      Toggle deny-only mode (default: true)
    #|    --with-repo-allow                             Alias for --deny-only=false
    #|    --json                                        Emit structured JSON on stdout
    #|    Exit codes: 0=allow, 2=deny, 3=escalate, 1=error
    #|
  )
}

///|
fn parse_cli_args(args : Array[String]) -> CliCommand {
  if args.length() <= 1 {
    return ServeMcp
  }
  let mut mode = ""
  let mut host_opt : HookHost? = None
  let mut workspace_dir : String? = None
  let mut deny_only = true
  let mut refresh_mode = "auto"
  let mut changed_paths_acc : Array[String]? = None
  let mut git_dir : String? = None
  let mut include_ignored = true
  let mut skip_ignored_cache_dirs = true
  let mut json_output = false

  fn push_changed_path(p : String) -> Unit {
    let trimmed = p.trim().to_owned()
    if trimmed.is_empty() {
      return
    }
    match changed_paths_acc {
      Some(arr) => arr.push(trimmed)
      None => changed_paths_acc = Some([trimmed])
    }
  }

  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    i += 1
    if arg == "--version" || arg == "-v" {
      if mode.is_empty() && args.length() == 2 {
        return ShowVersion
      }
      return CliError("Unexpected '\{arg}' combined with other options", host_opt)
    } else if arg == "--help" || arg == "-h" {
      return ShowHelp
    } else if arg == "--hook" {
      if !mode.is_empty() {
        return CliError("Cannot combine --hook with another CLI mode", host_opt)
      }
      if i >= args.length() {
        return CliError("--hook requires a host value: claude, cursor, or antigravity", None)
      }
      let h_str = args[i]
      i += 1
      match parse_hook_host(h_str) {
        Some(h) => {
          mode = "hook"
          host_opt = Some(h)
        }
        None =>
          return CliError(
            "Unsupported --hook host '\{h_str}': expected claude, cursor, or antigravity",
            None,
          )
      }
    } else if arg.has_prefix("--hook=") {
      if !mode.is_empty() {
        return CliError("Cannot combine --hook with another CLI mode", host_opt)
      }
      let h_str = arg[7:].to_owned()
      match parse_hook_host(h_str) {
        Some(h) => {
          mode = "hook"
          host_opt = Some(h)
        }
        None =>
          return CliError(
            "Unsupported --hook host '\{h_str}': expected claude, cursor, or antigravity",
            None,
          )
      }
    } else if arg == "--audit-diff" {
      if !mode.is_empty() {
        return CliError("Cannot combine --audit-diff with another CLI mode", host_opt)
      }
      mode = "audit_diff"
    } else if arg == "--workspace" || arg == "--workspace-dir" {
      if i >= args.length() {
        return CliError("'\{arg}' requires a directory path", host_opt)
      }
      workspace_dir = Some(args[i])
      i += 1
    } else if arg.has_prefix("--workspace=") {
      workspace_dir = Some(arg[12:].to_owned())
    } else if arg.has_prefix("--workspace-dir=") {
      workspace_dir = Some(arg[16:].to_owned())
    } else if arg == "--deny-only" {
      deny_only = true
    } else if arg.has_prefix("--deny-only=") {
      match parse_cli_bool(arg[12:].to_owned()) {
        Some(b) => deny_only = b
        None =>
          return CliError("Invalid boolean for --deny-only: '\{arg}'", host_opt)
      }
    } else if arg == "--with-repo-allow" {
      deny_only = false
    } else if arg == "--refresh-mode" {
      if i >= args.length() {
        return CliError("--refresh-mode requires auto, force, or cached", host_opt)
      }
      refresh_mode = args[i]
      i += 1
    } else if arg.has_prefix("--refresh-mode=") {
      refresh_mode = arg[15:].to_owned()
    } else if arg == "--changed-paths" {
      if i >= args.length() {
        return CliError("--changed-paths requires a comma-separated path list", host_opt)
      }
      if changed_paths_acc is None {
        changed_paths_acc = Some([])
      }
      for part_v in args[i].split(",") {
        push_changed_path(part_v.to_owned())
      }
      i += 1
    } else if arg.has_prefix("--changed-paths=") {
      if changed_paths_acc is None {
        changed_paths_acc = Some([])
      }
      for part_v in arg[16:].split(",") {
        push_changed_path(part_v.to_owned())
      }
    } else if arg == "--changed-path" {
      if i >= args.length() {
        return CliError("--changed-path requires a path argument", host_opt)
      }
      let p = args[i]
      i += 1
      match changed_paths_acc {
        Some(arr) => arr.push(p)
        None => changed_paths_acc = Some([p])
      }
    } else if arg.has_prefix("--changed-path=") {
      let p = arg[15:].to_owned()
      match changed_paths_acc {
        Some(arr) => arr.push(p)
        None => changed_paths_acc = Some([p])
      }
    } else if arg == "--git-dir" {
      if i >= args.length() {
        return CliError("--git-dir requires a directory path", host_opt)
      }
      git_dir = Some(args[i])
      i += 1
    } else if arg.has_prefix("--git-dir=") {
      git_dir = Some(arg[10:].to_owned())
    } else if arg == "--include-ignored" {
      include_ignored = true
    } else if arg.has_prefix("--include-ignored=") {
      match parse_cli_bool(arg[18:].to_owned()) {
        Some(b) => include_ignored = b
        None =>
          return CliError("Invalid boolean for --include-ignored: '\{arg}'", host_opt)
      }
    } else if arg == "--skip-ignored-cache-dirs" {
      skip_ignored_cache_dirs = true
    } else if arg.has_prefix("--skip-ignored-cache-dirs=") {
      match parse_cli_bool(arg[26:].to_owned()) {
        Some(b) => skip_ignored_cache_dirs = b
        None =>
          return CliError(
            "Invalid boolean for --skip-ignored-cache-dirs: '\{arg}'",
            host_opt,
          )
      }
    } else if arg == "--json" {
      json_output = true
    } else {
      return CliError("Unknown CLI argument '\{arg}'", host_opt)
    }
  }

  if mode == "hook" {
    if changed_paths_acc is Some(_) || git_dir is Some(_) || json_output {
      return CliError(
        "--changed-paths, --git-dir, and --json are only valid with --audit-diff",
        host_opt,
      )
    }
    match host_opt {
      Some(host) =>
        RunHook({ host, workspace_dir, deny_only, refresh_mode })
      None => CliError("Missing --hook host", None)
    }
  } else if mode == "audit_diff" {
    if refresh_mode != "auto" {
      return CliError("--refresh-mode is only valid with --hook", None)
    }
    RunAuditDiff({
      workspace_dir,
      changed_paths: changed_paths_acc,
      git_dir,
      include_ignored,
      skip_ignored_cache_dirs,
      deny_only,
      json_output,
    })
  } else {
    CliError(
      "CLI flags require --hook <claude|cursor|antigravity> or --audit-diff (run --help for usage)",
      None,
    )
  }
}

///|
fn first_non_empty_str(candidates : Array[String?]) -> String? {
  for cand in candidates {
    match cand {
      Some(s) => {
        let trimmed = s.trim().to_owned()
        if !trimmed.is_empty() {
          return Some(trimmed)
        }
      }
      None => ()
    }
  }
  None
}

///|
fn extract_workspace_root_from_payload(
  m : Map[String, Json],
  cli_workspace : String?,
  fallback_cwd : String?,
) -> Result[String, String] {
  let ws_roots_first : String? = match m.get("workspace_roots") {
    Some(Array(arr)) => {
      let mut found : String? = None
      for item in arr {
        match item {
          String(s) if !s.trim().to_owned().is_empty() => {
            found = Some(s.trim().to_owned())
            break
          }
          _ => ()
        }
      }
      found
    }
    _ => None
  }
  match
    first_non_empty_str([
      cli_workspace,
      j_get_str(m, "workspace_dir"),
      j_get_str(m, "cwd"),
      ws_roots_first,
      j_get_str(m, "workspaceRoot"),
      j_get_str(m, "project_dir"),
      fallback_cwd,
    ]) {
    Some(ws) => Ok(ws)
    None =>
      Err(
        "Unable to determine workspace_dir (pass --workspace or provide cwd/workspace_roots in hook payload)",
      )
  }
}

///|
/// Unwrap host-native PreToolUse hook JSON (`claude`, `cursor`, or `antigravity`)
/// into `(workspace_dir, scan_workspace_request_json)`. Fail-closed on malformed payloads.
fn unwrap_hook_payload(
  host : HookHost,
  payload : Json,
  cli_workspace : String?,
  fallback_cwd : String?,
) -> Result[(String, Json), String] {
  let m = match payload {
    Object(obj) => obj
    _ => return Err("Hook stdin payload must be a JSON object")
  }
  let ws = match extract_workspace_root_from_payload(m, cli_workspace, fallback_cwd) {
    Ok(w) => w
    Err(e) => return Err(e)
  }
  let hook_event = ascii_lower(
    first_non_empty_str([
      j_get_str(m, "hook_event_name"),
      j_get_str(m, "hookEventName"),
      j_get_str(m, "event"),
    ]).unwrap_or(""),
  )

  let mut tool_name = first_non_empty_str([
    j_get_str(m, "tool_name"),
    j_get_str(m, "toolName"),
    j_get_str(m, "tool"),
    j_get_str(m, "name"),
  ]).unwrap_or("")

  let mut detail = first_non_empty_str([j_get_str(m, "detail")]).unwrap_or("")

  let mut tool_input_val : Json? = None
  for k in ["tool_input", "toolInput", "tool_arguments", "arguments", "args", "input", "parameters", "body"] {
    match m.get(k) {
      Some(Object(_) as v) | Some(String(_) as v) => {
        tool_input_val = Some(v)
        break
      }
      _ => ()
    }
  }

  // Synthesize tool_name & tool_input for Cursor / host top-level command or file hooks
  let top_cmd = first_non_empty_str([
    j_get_str(m, "command"),
    j_get_str(m, "CommandLine"),
    j_get_str(m, "cmd"),
  ])
  let top_path = first_non_empty_str([
    j_get_str(m, "file_path"),
    j_get_str(m, "filePath"),
    j_get_str(m, "path"),
    j_get_str(m, "target_file"),
    j_get_str(m, "TargetFile"),
    j_get_str(m, "AbsolutePath"),
  ])
  if tool_name.is_empty() {
    if top_cmd is Some(_) || hook_event == "beforeshellexecution" {
      tool_name = "Bash"
    } else if hook_event == "beforereadfile" || hook_event == "beforetabfileread" {
      tool_name = "Read"
    } else if top_path is Some(_) {
      tool_name = match host {
        Cursor => "Read"
        _ => "unknown"
      }
    }
  }
  if tool_name.is_empty() && tool_input_val is None && detail.is_empty() {
    return Err(
      "Hook payload missing tool_name, command, or file_path (fail-closed)",
    )
  }

  // Ensure top-level command/file_path fields are never lost even when tool_input is omitted
  let synth_input : Map[String, Json] = match tool_input_val {
    Some(Object(existing)) => {
      let copy : Map[String, Json] = Map([])
      for k, v in existing {
        copy[k] = v
      }
      copy
    }
    _ => Map([])
  }
  let mut used_synth_map = false
  match top_cmd {
    Some(c) => {
      if !synth_input.contains("command") {
        synth_input["command"] = j_str(c)
        used_synth_map = true
      }
      if detail.is_empty() {
        detail = c
      }
    }
    None => ()
  }
  match top_path {
    Some(p) => {
      if !synth_input.contains("file_path") && !synth_input.contains("path") {
        synth_input["file_path"] = j_str(p)
        used_synth_map = true
      }
    }
    None => ()
  }
  // Preserve Cursor/Claude multi-path edits or shell attachments if present at top level
  match m.get("paths") {
    Some(Array(_) as arr) if !synth_input.contains("paths") => {
      synth_input["paths"] = arr
      used_synth_map = true
    }
    _ => ()
  }

  let req_map : Map[String, Json] = Map([])
  req_map["tool_name"] = j_str(tool_name)
  if !detail.is_empty() {
    req_map["detail"] = j_str(detail)
  }
  match tool_input_val {
    Some(String(s)) if !used_synth_map => req_map["tool_input"] = j_str(s)
    Some(String(s)) => {
      req_map["body"] = j_str(s)
      req_map["tool_input"] = Json::object(synth_input)
    }
    Some(Object(_)) => req_map["tool_input"] = Json::object(synth_input)
    _ =>
      if !synth_input.is_empty() {
        req_map["tool_input"] = Json::object(synth_input)
      }
  }
  match m.get("intent") {
    Some(String(_) as v) | Some(Array(_) as v) => req_map["intent"] = v
    _ =>
      match first_non_empty_str([j_get_str(m, "user_prompt"), j_get_str(m, "prompt")]) {
        Some(p) => req_map["intent"] = j_str(p)
        None => ()
      }
  }

  Ok((ws, Json::object(req_map)))
}

///|
fn build_concise_hook_reason(
  decision : String,
  reason : String,
  proof_summary : String,
) -> String {
  if decision == "allow" {
    return "LatticeLog Guard: allow (zero policy violations)."
  }
  let base = if reason.trim().to_owned().is_empty() {
    "LatticeLog Guard: \{decision}"
  } else {
    "LatticeLog Guard: \{reason}"
  }
  let ps = collapse_ws_single_line(proof_summary)
  if ps.is_empty() {
    return base
  }
  let combined = "\{base} | Proof: \{ps}"
  if combined.length() <= 600 {
    combined
  } else {
    combined[:597].to_owned() + "..."
  }
}

///|
/// Format policy verdict into host-native stdout JSON (`claude`, `cursor`, `antigravity`).
/// Any unknown decision value fails closed to `"deny"`.
fn format_hook_verdict(
  host : HookHost,
  decision : String,
  reason : String,
  deny_reasons : Json,
  escalate_reasons : Json,
  proof_summary : String,
) -> Json {
  let norm_dec = match decision {
    "allow" => "allow"
    "escalate" => "escalate"
    _ => "deny"
  }
  let perm = match norm_dec {
    "allow" => "allow"
    "escalate" => "ask"
    _ => "deny"
  }
  let msg = build_concise_hook_reason(norm_dec, reason, proof_summary)
  match host {
    Claude =>
      j_obj([
        (
          "hookSpecificOutput",
          j_obj([
            ("hookEventName", j_str("PreToolUse")),
            ("permissionDecision", j_str(perm)),
            ("permissionDecisionReason", j_str(msg)),
          ]),
        ),
      ])
    Cursor =>
      j_obj([
        ("permission", j_str(perm)),
        ("user_message", j_str(msg)),
        ("agent_message", j_str(msg)),
      ])
    Antigravity =>
      j_obj([
        ("decision", j_str(norm_dec)),
        ("permission", j_str(perm)),
        ("reason", j_str(msg)),
        ("deny_reasons", deny_reasons),
        ("escalate_reasons", escalate_reasons),
        ("proof_summary", j_str(proof_summary)),
        ("assurance_level", j_str("L1b_host_pre_hook")),
        ("toctou_protected", j_bool(false)),
      ])
  }
}

///|
fn format_hook_fail_closed(host : HookHost, err_msg : String) -> Json {
  let full = "Fail-closed error: \{err_msg}"
  format_hook_verdict(
    host,
    "deny",
    full,
    j_arr([j_str("hook_error(\{err_msg})")]),
    j_arr([]),
    "",
  )
}

///|
fn audit_diff_exit_code(decision : String) -> Int32 {
  match decision {
    "allow" => 0
    "deny" => 2
    "escalate" => 3
    _ => 1
  }
}

///|
fn format_audit_diff_human(structured : Json) -> String {
  let sb = StringBuilder()
  match structured {
    Object(m) => {
      let dec = j_get_str(m, "decision").unwrap_or("error")
      let ws = j_get_str(m, "workspace_dir").unwrap_or("")
      let cnt = j_get_int32(m, "changed_count").unwrap_or(0)
      let reason = j_get_str(m, "reason").unwrap_or("")
      sb.write_string("Decision: \{dec}\n")
      sb.write_string("Workspace: \{ws}\n")
      sb.write_string("Changed paths: \{cnt}\n")
      if !reason.is_empty() {
        sb.write_string("Reason: \{reason}\n")
      }
      match j_get_arr(m, "deny_reasons") {
        Some(xs) if !xs.is_empty() => {
          sb.write_string("Deny reasons:\n")
          for x in xs {
            match x {
              String(s) => sb.write_string("  - \{s}\n")
              _ => ()
            }
          }
        }
        _ => ()
      }
      match j_get_arr(m, "escalate_reasons") {
        Some(xs) if !xs.is_empty() => {
          sb.write_string("Escalate reasons:\n")
          for x in xs {
            match x {
              String(s) => sb.write_string("  - \{s}\n")
              _ => ()
            }
          }
        }
        _ => ()
      }
      let ps = j_get_str(m, "proof_summary").unwrap_or("")
      if !ps.is_empty() {
        sb.write_string("Proof summary:\n\{ps}\n")
      }
    }
    _ => sb.write_string(structured.stringify() + "\n")
  }
  sb.to_string()
}

///|
async fn read_bounded_stdin_all() -> Result[String, String] {
  let out : Array[Byte] = []
  while true {
    let chunk_opt = @stdio.stdin.read() catch {
      _ => return Err("Failed to read stdin")
    }
    match chunk_opt {
      None => break
      Some(chunk) => {
        if chunk.is_empty() {
          break
        }
        if out.length() + chunk.length() > MaxLineBytes {
          return Err("Hook stdin payload exceeds 4 MiB limit")
        }
        for i = 0; i < chunk.length(); i = i + 1 {
          out.push(chunk[i])
        }
      }
    }
  }
  if out.is_empty() {
    return Err("Empty stdin payload")
  }
  let decoded = @utf8.decode(Bytes::from_array(out[:])) catch {
    _ => return Err("Invalid UTF-8 in stdin payload")
  }
  let cleaned = strip_utf8_bom(decoded).trim().to_owned()
  if cleaned.is_empty() {
    return Err("Empty stdin payload")
  }
  Ok(cleaned)
}

///|
async fn run_hook_cli(cfg : HookConfig) -> Int32 {
  async fn fail_closed(msg : String) -> Int32 {
    let out = format_hook_fail_closed(cfg.host, msg)
    @stdio.stdout.text.write(out.stringify() + "\n") catch { _ => () }
    @stdio.stderr.text.write("latticelog-mcp --hook error: \{msg}\n") catch {
      _ => ()
    }
    2
  }

  let raw_stdin = match read_bounded_stdin_all() {
    Ok(s) => s
    Err(msg) => return fail_closed(msg)
  }
  let payload = @json.parse(raw_stdin, preserve_number_repr=true) catch {
    err => return fail_closed("Malformed JSON on stdin: \{err}")
  }
  let (ws_dir, req_json) = match
    unwrap_hook_payload(
      cfg.host,
      payload,
      cfg.workspace_dir,
      @env.current_dir(),
    ) {
    Ok(pair) => pair
    Err(msg) => return fail_closed(msg)
  }

  let pool = SessionPool::new()
  let prep = match
    prepare_scan_workspace_engine(
      pool.snapshot_cache,
      ws_dir,
      req_json,
      deny_only=cfg.deny_only,
      refresh_mode=cfg.refresh_mode,
    ) {
    Ok(p) => p
    Err(msg) => return fail_closed(msg)
  }
  let sess = match
    ensure_workspace_guard_session(pool, "cli_hook", cfg.deny_only, true) {
    Ok(s) => s
    Err(msg) => return fail_closed(msg)
  }
  let eval_eng = prep.staged_engine.fork() catch {
    err => return fail_closed(format_datalog_error(err))
  }
  let _ = eval_eng.run() catch {
    err => return fail_closed(format_datalog_error(err))
  }
  let (_summary, structured) = collect_verdict_from_engine(
    eval_eng,
    sess,
    [],
    true,
  ) catch {
    ToolError(msg) => return fail_closed(msg)
  }
  let (decision, reason, deny_r, esc_r, proof_sum) = match structured {
    Object(m) =>
      (
        j_get_str(m, "decision").unwrap_or("deny"),
        j_get_str(m, "reason").unwrap_or(""),
        m.get("deny_reasons").unwrap_or(j_arr([])),
        m.get("escalate_reasons").unwrap_or(j_arr([])),
        j_get_str(m, "proof_summary").unwrap_or(""),
      )
    _ => ("deny", "Unexpected verdict object", j_arr([]), j_arr([]), "")
  }
  let host_json = format_hook_verdict(
    cfg.host,
    decision,
    reason,
    deny_r,
    esc_r,
    proof_sum,
  )
  @stdio.stdout.text.write(host_json.stringify() + "\n") catch {
    _ => return 2
  }
  0
}

///|
async fn run_audit_diff_cli(cfg : AuditDiffCliConfig) -> Int32 {
  async fn fail_err(msg : String) -> Int32 {
    if cfg.json_output {
      let err_j = j_obj([
        ("decision", j_str("error")),
        ("error", j_str(msg)),
        ("assurance_level", j_str("L3_post_audit")),
        ("toctou_protected", j_bool(false)),
      ])
      @stdio.stdout.text.write(err_j.stringify() + "\n") catch { _ => () }
    }
    @stdio.stderr.text.write("latticelog-mcp --audit-diff error: \{msg}\n") catch {
      _ => ()
    }
    1
  }

  let ws_dir = match first_non_empty_str([cfg.workspace_dir, @env.current_dir()]) {
    Some(w) => w
    None =>
      return fail_err(
        "Unable to determine workspace_dir (pass --workspace <dir>)",
      )
  }
  let pool = SessionPool::new()
  let prep = match
    prepare_audit_diff_engine(
      pool.snapshot_cache,
      ws_dir,
      cfg.changed_paths,
      cfg.git_dir,
      include_ignored=cfg.include_ignored,
      skip_ignored_cache_dirs=cfg.skip_ignored_cache_dirs,
      deny_only=cfg.deny_only,
    ) {
    Ok(p) => p
    Err(msg) => return fail_err(msg)
  }
  let sess = match
    ensure_workspace_guard_session(pool, "cli_audit_diff", cfg.deny_only, true) {
    Ok(s) => s
    Err(msg) => return fail_err(msg)
  }
  let t0 = @bench.monotonic_clock_start()
  let eval_eng = prep.staged_engine.fork() catch {
    err => return fail_err(format_datalog_error(err))
  }
  let _ = eval_eng.run() catch {
    err => return fail_err(format_datalog_error(err))
  }
  let (_summary, base_structured) = collect_verdict_from_engine(
    eval_eng,
    sess,
    [],
    true,
  ) catch {
    ToolError(msg) => return fail_err(msg)
  }
  let eval_us = round2(@bench.monotonic_clock_end(t0))

  let capped_paths : Array[Json] = []
  for i = 0; i < prep.changed_paths.length() && i < MaxAuditPathsInOutput; i = i + 1 {
    capped_paths.push(j_str(prep.changed_paths[i]))
  }
  let structured = attach_field(
    attach_field(
      attach_field(
        attach_field(
          attach_field(
            attach_field(
              attach_field(
                attach_field(
                  attach_field(base_structured, "workspace_dir", j_str(ws_dir)),
                  "changed_count",
                  j_int(prep.changed_paths.length()),
                ),
                "changed_paths",
                j_arr(capped_paths),
              ),
              "collect_us",
              Json::number(prep.collect_us),
            ),
            "eval_us",
            Json::number(eval_us),
          ),
          "snapshot_rev",
          j_int64(prep.snapshot_rev),
        ),
        "snapshot_cache_hit",
        j_bool(prep.snapshot_cache_hit),
      ),
      "assurance_level",
      j_str("L3_post_audit"),
    ),
    "toctou_protected",
    j_bool(false),
  )

  let decision = match structured {
    Object(m) => j_get_str(m, "decision").unwrap_or("error")
    _ => "error"
  }
  if cfg.json_output {
    @stdio.stdout.text.write(structured.stringify() + "\n") catch {
      _ => return 1
    }
  } else {
    @stdio.stdout.text.write(format_audit_diff_human(structured)) catch {
      _ => return 1
    }
  }
  audit_diff_exit_code(decision)
}

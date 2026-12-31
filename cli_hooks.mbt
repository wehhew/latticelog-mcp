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
  CliError(String, HookHost?, Bool)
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
  // Pre-scan for `--hook` so any flag error (even before `--hook` or with a mistyped host)
  // always exits with fail-closed hook code 2 (and emits host deny JSON if host is recognized).
  let mut hook_requested = false
  let mut prescanned_host : HookHost? = None
  for k = 1; k < args.length(); k = k + 1 {
    let a = args[k]
    if a == "--hook" {
      hook_requested = true
      if k + 1 < args.length() {
        prescanned_host = parse_hook_host(args[k + 1])
      }
    } else if a.has_prefix("--hook=") {
      hook_requested = true
      prescanned_host = parse_hook_host(a[7:].to_owned())
    }
  }

  let mut mode = ""
  let mut host_opt : HookHost? = None
  let mut workspace_dir : String? = None
  let mut deny_only = true
  let mut refresh_mode = "auto"
  let mut refresh_mode_set = false
  let mut changed_paths_acc : Array[String]? = None
  let mut git_dir : String? = None
  let mut include_ignored = true
  let mut include_ignored_set = false
  let mut skip_ignored_cache_dirs = true
  let mut skip_ignored_cache_dirs_set = false
  let mut json_output = false

  fn err_cmd(msg : String) -> CliCommand {
    let h = match host_opt {
      Some(_) => host_opt
      None => prescanned_host
    }
    CliError(msg, h, hook_requested)
  }

  fn push_changed_path(p : String) -> Unit {
    if p.is_empty() {
      return
    }
    match changed_paths_acc {
      Some(arr) => arr.push(p)
      None => changed_paths_acc = Some([p])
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
      return err_cmd("Unexpected '\{arg}' combined with other options")
    } else if arg == "--help" || arg == "-h" {
      return ShowHelp
    } else if arg == "--hook" {
      if !mode.is_empty() {
        return err_cmd("Cannot combine --hook with another CLI mode")
      }
      if i >= args.length() {
        return err_cmd(
          "--hook requires a host value: claude, cursor, or antigravity",
        )
      }
      let h_str = args[i]
      i += 1
      match parse_hook_host(h_str) {
        Some(h) => {
          mode = "hook"
          host_opt = Some(h)
        }
        None =>
          return err_cmd(
            "Unsupported --hook host '\{h_str}': expected claude, cursor, or antigravity",
          )
      }
    } else if arg.has_prefix("--hook=") {
      if !mode.is_empty() {
        return err_cmd("Cannot combine --hook with another CLI mode")
      }
      let h_str = arg[7:].to_owned()
      match parse_hook_host(h_str) {
        Some(h) => {
          mode = "hook"
          host_opt = Some(h)
        }
        None =>
          return err_cmd(
            "Unsupported --hook host '\{h_str}': expected claude, cursor, or antigravity",
          )
      }
    } else if arg == "--audit-diff" {
      if !mode.is_empty() {
        return err_cmd("Cannot combine --audit-diff with another CLI mode")
      }
      mode = "audit_diff"
    } else if arg == "--workspace" || arg == "--workspace-dir" {
      if i >= args.length() {
        return err_cmd("'\{arg}' requires a directory path")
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
        None => return err_cmd("Invalid boolean for --deny-only: '\{arg}'")
      }
    } else if arg == "--with-repo-allow" {
      deny_only = false
    } else if arg == "--refresh-mode" {
      if i >= args.length() {
        return err_cmd("--refresh-mode requires auto, force, or cached")
      }
      refresh_mode = args[i]
      refresh_mode_set = true
      i += 1
    } else if arg.has_prefix("--refresh-mode=") {
      refresh_mode = arg[15:].to_owned()
      refresh_mode_set = true
    } else if arg == "--changed-paths" {
      if i >= args.length() {
        return err_cmd("--changed-paths requires a comma-separated path list")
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
        return err_cmd("--changed-path requires a path argument")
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
        return err_cmd("--git-dir requires a directory path")
      }
      git_dir = Some(args[i])
      i += 1
    } else if arg.has_prefix("--git-dir=") {
      git_dir = Some(arg[10:].to_owned())
    } else if arg == "--include-ignored" {
      include_ignored = true
      include_ignored_set = true
    } else if arg.has_prefix("--include-ignored=") {
      match parse_cli_bool(arg[18:].to_owned()) {
        Some(b) => {
          include_ignored = b
          include_ignored_set = true
        }
        None =>
          return err_cmd("Invalid boolean for --include-ignored: '\{arg}'")
      }
    } else if arg == "--skip-ignored-cache-dirs" {
      skip_ignored_cache_dirs = true
      skip_ignored_cache_dirs_set = true
    } else if arg.has_prefix("--skip-ignored-cache-dirs=") {
      match parse_cli_bool(arg[26:].to_owned()) {
        Some(b) => {
          skip_ignored_cache_dirs = b
          skip_ignored_cache_dirs_set = true
        }
        None =>
          return err_cmd(
            "Invalid boolean for --skip-ignored-cache-dirs: '\{arg}'",
          )
      }
    } else if arg == "--json" {
      json_output = true
    } else {
      return err_cmd("Unknown CLI argument '\{arg}'")
    }
  }

  if mode == "hook" {
    if changed_paths_acc is Some(_) ||
      git_dir is Some(_) ||
      json_output ||
      include_ignored_set ||
      skip_ignored_cache_dirs_set {
      return err_cmd(
        "--changed-paths, --git-dir, --include-ignored, --skip-ignored-cache-dirs, and --json are only valid with --audit-diff",
      )
    }
    match host_opt {
      Some(host) => RunHook({ host, workspace_dir, deny_only, refresh_mode })
      None => err_cmd("Missing --hook host")
    }
  } else if mode == "audit_diff" {
    if refresh_mode_set {
      return err_cmd("--refresh-mode is only valid with --hook")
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
    err_cmd(
      "CLI flags require --hook <claude|cursor|antigravity> or --audit-diff (run --help for usage)",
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
fn push_unique_str(arr : Array[String], s : String) -> Unit {
  if !s.is_empty() && !arr.contains(s) {
    arr.push(s)
  }
}

///|
fn collect_cmd_json_value(
  key : String,
  val : Json,
  out_cmds : Array[String],
) -> Result[Unit, String] {
  match val {
    Null => Ok(())
    String(s) => {
      if !s.trim().to_owned().is_empty() {
        push_unique_str(out_cmds, s)
      }
      Ok(())
    }
    Array(arr) => {
      let parts : Array[String] = []
      for item in arr {
        match item {
          String(s) => parts.push(s)
          _ =>
            return Err(
              "Malformed hook '\{key}' array: expected only strings (fail-closed)",
            )
        }
      }
      let joined = parts.join(" ").trim().to_owned()
      if !joined.is_empty() {
        push_unique_str(out_cmds, joined)
      }
      Ok(())
    }
    _ =>
      Err(
        "Malformed hook '\{key}': expected string or string array (fail-closed)",
      )
  }
}

///|
fn collect_path_json_value(
  key : String,
  val : Json,
  out_paths : Array[String],
) -> Result[Unit, String] {
  match val {
    Null => Ok(())
    String(s) => {
      push_unique_str(out_paths, s)
      Ok(())
    }
    _ => Err("Malformed hook '\{key}': expected string path (fail-closed)")
  }
}

///|
fn collect_path_array_json_value(
  key : String,
  val : Json,
  out_paths : Array[String],
) -> Result[Unit, String] {
  match val {
    Null => Ok(())
    Array(arr) => {
      for item in arr {
        match item {
          String(s) => push_unique_str(out_paths, s)
          _ =>
            return Err(
              "Malformed hook '\{key}' array: expected only strings (fail-closed)",
            )
        }
      }
      Ok(())
    }
    _ =>
      Err(
        "Malformed hook '\{key}': expected array of path strings (fail-closed)",
      )
  }
}

///|
const MaxHookContainerDepth : Int = 4

///|
fn resolve_strict_alias_str(
  m : Map[String, Json],
  keys : Array[String],
  label : String,
) -> Result[String, String] {
  let mut chosen : String? = None
  for k in keys {
    match m.get(k) {
      None | Some(Null) => ()
      Some(String(s)) => {
        let t = s.trim().to_owned()
        if !t.is_empty() {
          match chosen {
            None => chosen = Some(t)
            Some(prev) =>
              if ascii_lower(prev) != ascii_lower(t) {
                return Err(
                  "Conflicting hook '\{label}' aliases ('\{prev}' vs '\{t}') (fail-closed)",
                )
              }
          }
        }
      }
      Some(_) =>
        return Err(
          "Malformed hook '\{k}': expected string for '\{label}' (fail-closed)",
        )
    }
  }
  Ok(chosen.unwrap_or(""))
}

///|
fn collect_edit_item_json(
  key : String,
  item : Json,
  depth : Int,
  out_cmds : Array[String],
  out_paths : Array[String],
  out_raw_strs : Array[String],
  saw_container : Ref[Bool],
) -> Result[Unit, String] {
  match item {
    Null => Ok(())
    Object(sub) =>
      collect_fields_recursive(
        sub,
        depth + 1,
        out_cmds,
        out_paths,
        out_raw_strs,
        saw_container,
      )
    String(s) => {
      let trimmed = s.trim().to_owned()
      if trimmed.is_empty() {
        return Ok(())
      }
      let parsed_opt : Json? = try Some(@json.parse(trimmed)) catch {
        _ => None
      }
      match parsed_opt {
        Some(Object(sub)) =>
          collect_fields_recursive(
            sub,
            depth + 1,
            out_cmds,
            out_paths,
            out_raw_strs,
            saw_container,
          )
        _ =>
          Err(
            "Malformed hook '\{key}' element: expected JSON object (fail-closed)",
          )
      }
    }
    _ =>
      Err("Malformed hook '\{key}' element: expected JSON object (fail-closed)")
  }
}

///|
fn collect_fields_recursive(
  m : Map[String, Json],
  depth : Int,
  out_cmds : Array[String],
  out_paths : Array[String],
  out_raw_strs : Array[String],
  saw_container : Ref[Bool],
) -> Result[Unit, String] {
  if depth > MaxHookContainerDepth {
    return Err(
      "Hook payload container nesting exceeds max depth \{MaxHookContainerDepth} (fail-closed)",
    )
  }
  for ck in ["command", "CommandLine", "command_line", "cmd"] {
    match m.get(ck) {
      Some(v) =>
        match collect_cmd_json_value(ck, v, out_cmds) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
      None => ()
    }
  }
  match m.get("commands") {
    None | Some(Null) => ()
    Some(Array(arr)) =>
      for item in arr {
        match item {
          Null => ()
          String(s) =>
            if !s.trim().to_owned().is_empty() {
              push_unique_str(out_cmds, s)
            }
          _ =>
            return Err(
              "Malformed hook 'commands' array: expected only strings (fail-closed)",
            )
        }
      }
    Some(_) =>
      return Err(
        "Malformed hook 'commands': expected array of strings (fail-closed)",
      )
  }
  for pk in [
    "path", "file_path", "filePath", "filepath", "target_file", "TargetFile",
    "AbsolutePath", "absolute_path", "notebook_path", "DirectoryPath",
    "SearchPath", "SearchDirectory", "src", "source", "from", "old_path", "dst",
    "dest", "destination", "to", "new_path", "target", "directory", "dir",
  ] {
    match m.get(pk) {
      Some(v) =>
        match collect_path_json_value(pk, v, out_paths) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
      None => ()
    }
  }
  for pak in ["paths", "files", "file_paths", "targets"] {
    match m.get(pak) {
      Some(v) =>
        match collect_path_array_json_value(pak, v, out_paths) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
      None => ()
    }
  }
  for eak in ["edits", "operations", "changes"] {
    match m.get(eak) {
      None | Some(Null) => ()
      Some(Object(sub)) =>
        match
          collect_fields_recursive(
            sub,
            depth + 1,
            out_cmds,
            out_paths,
            out_raw_strs,
            saw_container,
          ) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
      Some(Array(arr)) =>
        for item in arr {
          match
            collect_edit_item_json(
              eak, item, depth, out_cmds, out_paths, out_raw_strs, saw_container,
            ) {
            Ok(_) => ()
            Err(e) => return Err(e)
          }
        }
      Some(String(s)) => {
        let trimmed = s.trim().to_owned()
        if !trimmed.is_empty() {
          let parsed_opt : Json? = try Some(@json.parse(trimmed)) catch {
            _ => None
          }
          match parsed_opt {
            Some(Object(sub)) =>
              match
                collect_fields_recursive(
                  sub,
                  depth + 1,
                  out_cmds,
                  out_paths,
                  out_raw_strs,
                  saw_container,
                ) {
                Ok(_) => ()
                Err(e) => return Err(e)
              }
            Some(Array(arr)) =>
              for item in arr {
                match
                  collect_edit_item_json(
                    eak, item, depth, out_cmds, out_paths, out_raw_strs, saw_container,
                  ) {
                  Ok(_) => ()
                  Err(e) => return Err(e)
                }
              }
            _ =>
              return Err(
                "Malformed hook '\{eak}': expected array or object (fail-closed)",
              )
          }
        }
      }
      Some(_) =>
        return Err(
          "Malformed hook '\{eak}': expected array or object (fail-closed)",
        )
    }
  }
  for k in [
    "tool_input", "toolInput", "tool_arguments", "arguments", "args", "input",
    "parameters", "params", "payload", "body",
  ] {
    match m.get(k) {
      None | Some(Null) => ()
      Some(Object(sub)) => {
        saw_container.val = true
        match
          collect_fields_recursive(
            sub,
            depth + 1,
            out_cmds,
            out_paths,
            out_raw_strs,
            saw_container,
          ) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
      }
      Some(String(s)) => {
        saw_container.val = true
        let trimmed = s.trim().to_owned()
        if !trimmed.is_empty() {
          let parsed_opt : Json? = try Some(@json.parse(trimmed)) catch {
            _ => None
          }
          match parsed_opt {
            Some(Object(sub)) =>
              match
                collect_fields_recursive(
                  sub,
                  depth + 1,
                  out_cmds,
                  out_paths,
                  out_raw_strs,
                  saw_container,
                ) {
                Ok(_) => ()
                Err(e) => return Err(e)
              }
            Some(_) =>
              return Err(
                "Malformed hook '\{k}': JSON-stringified non-object container (fail-closed)",
              )
            None => push_unique_str(out_raw_strs, s)
          }
        }
      }
      Some(_) =>
        return Err(
          "Malformed hook '\{k}': expected JSON object or string (fail-closed)",
        )
    }
  }
  Ok(())
}

///|
fn collect_intent_strings(
  m : Map[String, Json],
  out : Array[String],
) -> Unit {
  match m.get("intent") {
    Some(String(s)) =>
      if !s.trim().to_owned().is_empty() {
        push_unique_str(out, s)
      }
    Some(Array(arr)) =>
      for it in arr {
        match it {
          String(s) if !s.trim().to_owned().is_empty() =>
            push_unique_str(out, s)
          _ => ()
        }
      }
    _ => ()
  }
  for k in ["user_prompt", "prompt"] {
    match j_get_str(m, k) {
      Some(s) if !s.trim().to_owned().is_empty() => push_unique_str(out, s)
      _ => ()
    }
  }
}

///|
/// Unwrap host-native PreToolUse hook JSON (`claude`, `cursor`, or `antigravity`)
/// into `(workspace_dir, scan_workspace_request_json)`.
///
/// Security invariants (fail-closed, zero field dropping, zero quote-bridging):
/// - Strictly validates all `hook_event_name` / `tool_name` aliases (rejects non-strings
///   or conflicting aliases instead of silently shadowing).
/// - Recursively unions ALL input container aliases (`tool_input`, `arguments`, `params`,
///   `payload`, `body`, etc., up to depth 4), `edits`/`operations`/`changes`, AND top-level
///   command/path fields matching 100% of `extract_json_body_targets` keys.
/// - Emits multiple commands as an independent `"commands"` array (NEVER `" ; "` joined)
///   so an unclosed quote in one command cannot swallow a sibling command.
/// - Rejects non-object/non-string container aliases, JSON-stringified non-object containers,
///   malformed `edits`/`operations`/`changes`, empty `beforeReadFile` targets, excessive
///   container nesting, and malformed `beforeShellExecution` payloads.
/// - Never defaults non-read Cursor hooks (`beforeFileEdit`, omitted event) to `"Read"`.
fn unwrap_hook_payload(
  _host : HookHost,
  payload : Json,
  cli_workspace : String?,
  fallback_cwd : String?,
) -> Result[(String, Json), String] {
  let m = match payload {
    Object(obj) => obj
    _ => return Err("Hook stdin payload must be a JSON object")
  }
  let ws = match
    extract_workspace_root_from_payload(m, cli_workspace, fallback_cwd) {
    Ok(w) => w
    Err(e) => return Err(e)
  }
  let hook_event = match
    resolve_strict_alias_str(
      m,
      ["hook_event_name", "hookEventName", "event"],
      "hook_event_name",
    ) {
    Ok(ev) => ascii_lower(ev)
    Err(e) => return Err(e)
  }
  let mut tool_name = match
    resolve_strict_alias_str(
      m,
      ["tool_name", "toolName", "tool", "name"],
      "tool_name",
    ) {
    Ok(tn) => tn
    Err(e) => return Err(e)
  }
  let mut detail = first_non_empty_str([j_get_str(m, "detail")]).unwrap_or("")

  let all_cmds : Array[String] = []
  let all_paths : Array[String] = []
  let raw_str_inputs : Array[String] = []
  let saw_container : Ref[Bool] = { val: false }
  match
    collect_fields_recursive(
      m, 0, all_cmds, all_paths, raw_str_inputs, saw_container,
    ) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }

  // Enforce strict hook_event semantics before defaulting tool_name
  if hook_event == "beforeshellexecution" {
    if !tool_name.is_empty() && !is_shell_tool_name(ascii_lower(tool_name)) {
      return Err(
        "Hook event 'beforeShellExecution' conflicts with non-shell tool_name '\{tool_name}' (fail-closed)",
      )
    }
    tool_name = "Bash"
    for rs in raw_str_inputs {
      push_unique_str(all_cmds, rs)
    }
    if all_cmds.is_empty() {
      return Err(
        "Hook event 'beforeShellExecution' requires a non-empty command (fail-closed)",
      )
    }
  } else if hook_event == "beforereadfile" ||
    hook_event == "beforetabfileread" {
    if tool_name.is_empty() {
      tool_name = "Read"
    }
    if all_paths.is_empty() {
      return Err(
        "Hook event '\{hook_event}' requires a target file_path (fail-closed)",
      )
    }
  } else if tool_name.is_empty() {
    if !all_cmds.is_empty() {
      tool_name = "Bash"
    } else if !all_paths.is_empty() {
      // Never default non-beforeReadFile hooks (e.g. beforeFileEdit / omitted event) to Read!
      tool_name = "unknown"
    }
  }

  let tool_l = ascii_lower(tool_name)
  if !raw_str_inputs.is_empty() && tool_l != "mbtx" {
    if is_shell_tool_name(tool_l) {
      for rs in raw_str_inputs {
        push_unique_str(all_cmds, rs)
      }
    } else {
      return Err(
        "Malformed non-JSON string tool_input for non-shell tool '\{tool_name}' (fail-closed)",
      )
    }
  }

  if tool_name.is_empty() &&
    !saw_container.val &&
    raw_str_inputs.is_empty() &&
    all_cmds.is_empty() &&
    all_paths.is_empty() &&
    detail.is_empty() {
    return Err(
      "Hook payload missing tool_name, command, or file_path (fail-closed)",
    )
  }

  // Emit independent `command` / `commands` + `paths` (NEVER concatenate commands with `" ; "`)
  let merged_input : Map[String, Json] = Map([])
  if all_cmds.length() == 1 {
    merged_input["command"] = j_str(all_cmds[0])
    if detail.is_empty() {
      detail = all_cmds[0]
    }
  } else if all_cmds.length() > 1 {
    merged_input["commands"] = j_arr(all_cmds.map(j_str))
  }
  if !all_paths.is_empty() {
    merged_input["paths"] = j_arr(all_paths.map(j_str))
  }

  let req_map : Map[String, Json] = Map([])
  req_map["tool_name"] = j_str(tool_name)
  if !detail.is_empty() {
    req_map["detail"] = j_str(detail)
  }
  if tool_l == "mbtx" && !raw_str_inputs.is_empty() {
    req_map["body"] = j_str(raw_str_inputs.join("\n"))
  }
  if !merged_input.is_empty() {
    req_map["tool_input"] = Json::object(merged_input)
  }
  let intents : Array[String] = []
  collect_intent_strings(m, intents)
  if intents.length() == 1 {
    req_map["intent"] = j_str(intents[0])
  } else if intents.length() > 1 {
    req_map["intent"] = j_arr(intents.map(j_str))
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

///|
/// Thin async NDJSON stdio entrypoint for `wehhew/latticelog_mcp`.
/// Guarantees 100% pure single-line JSON-RPC 2.0 on `stdout` (zero logs, zero banners,
/// zero `Content-Length` headers). Supports `--version` and exits 0 cleanly on EOF.

///|
const MaxLineBytes : Int32 = 4 * 1024 * 1024

///|
const MaxAuditPathsInOutput : Int32 = 200

///|
fn ensure_workspace_guard_session(
  pool : SessionPool,
  sess_name : String,
  deny_only : Bool,
  auto_load_preset : Bool,
) -> Result[PolicySession, String] {
  match pool.get(sess_name) {
    Some(s) if s.preset_name == Some("workspace_guard") => {
      s.deny_only = deny_only
      Ok(s)
    }
    _ if auto_load_preset => {
      let load_args : Map[String, Json] = Map([])
      load_args["session"] = j_str(sess_name)
      load_args["preset"] = j_str("workspace_guard")
      load_args["deny_only"] = j_bool(deny_only)
      let _ = tool_load_policy(pool, load_args) catch {
        ToolError(m) => return Err(m)
      }
      match pool.get(sess_name) {
        Some(s) => Ok(s)
        None => Err("Failed to initialize workspace_guard session")
      }
    }
    _ =>
      Err(
        "Session '\{sess_name}' does not have workspace_guard loaded (set auto_load_preset=true or call load_policy).",
      )
  }
}

///|
async fn handle_scan_workspace_call(
  pool : SessionPool,
  id : Json,
  args : Map[String, Json],
  is_modern : Bool,
) -> Json {
  let ws_dir = match j_get_str(args, "workspace_dir") {
    Some(w) => w
    None =>
      return jsonrpc_result(
        id,
        mcp_tool_err("scan_workspace requires string 'workspace_dir'", is_modern),
      )
  }
  let req_json = match args.get("request") {
    Some(Object(_) as r) => r
    _ =>
      return jsonrpc_result(
        id,
        mcp_tool_err("scan_workspace requires object 'request'", is_modern),
      )
  }
  let deny_only = j_get_bool(args, "deny_only").unwrap_or(true)
  let auto_load_preset = j_get_bool(args, "auto_load_preset").unwrap_or(true)
  let auto_check = j_get_bool(args, "auto_check").unwrap_or(true)
  let refresh_mode = j_get_str(args, "refresh_mode").unwrap_or("auto")
  let assurance_level = assurance_level_for_context(
    j_get_str(args, "enforcement_context"),
  )
  let sess_name = normalize_session_name(args)

  // Validate workspace & prepare facts BEFORE mutating or overwriting any existing session
  let prep = match
    prepare_scan_workspace_engine(
      pool.snapshot_cache,
      ws_dir,
      req_json,
      deny_only~,
      refresh_mode~,
    ) {
    Ok(p) => p
    Err(msg) => return jsonrpc_result(id, mcp_tool_err(msg, is_modern))
  }

  let sess = match
    ensure_workspace_guard_session(pool, sess_name, deny_only, auto_load_preset) {
    Ok(s) => s
    Err(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
  }

  sess.live_engine = prep.staged_engine
  sess.last_checked_engine = None
  sess.last_verdict = None

  if !auto_check {
    let structured = j_obj([
      ("session", j_str(sess_name)),
      ("workspace_dir", j_str(ws_dir)),
      ("shred_facts_loaded", j_int(prep.facts_loaded)),
      ("collect_us", Json::number(prep.collect_us)),
      ("snapshot_rev", j_int64(prep.snapshot_rev)),
      ("snapshot_cache_hit", j_bool(prep.snapshot_cache_hit)),
      ("assurance_level", j_str(assurance_level)),
      ("toctou_protected", j_bool(false)),
    ])
    return jsonrpc_result(
      id,
      mcp_tool_ok_for_session(
        "Scanned workspace '\{ws_dir}' (\{prep.facts_loaded} dynamic facts loaded, snapshot_rev=\{prep.snapshot_rev}, cache_hit=\{prep.snapshot_cache_hit}).",
        structured,
        is_modern,
        pool.supports_compact_tool_text(is_modern),
      ),
    )
  }

  let t0 = @bench.monotonic_clock_start()
  let eval_eng = prep.staged_engine.fork() catch {
    err =>
      return jsonrpc_result(
        id,
        mcp_tool_err(format_datalog_error(err), is_modern),
      )
  }
  let _ = eval_eng.run() catch {
    err =>
      return jsonrpc_result(
        id,
        mcp_tool_err(format_datalog_error(err), is_modern),
      )
  }
  let (summary, base_structured) = collect_verdict_from_engine(
    eval_eng,
    sess,
    [],
    true,
  ) catch {
    ToolError(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
  }
  let eval_us = round2(@bench.monotonic_clock_end(t0))
  let structured = attach_field(
    attach_field(
      attach_field(
        attach_field(
          attach_field(
            attach_field(
              attach_field(base_structured, "workspace_dir", j_str(ws_dir)),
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
      j_str(assurance_level),
    ),
    "toctou_protected",
    j_bool(false),
  )
  sess.last_checked_engine = Some(eval_eng)
  sess.last_verdict = Some(structured)
  jsonrpc_result(
    id,
    mcp_tool_ok_for_session(
      summary,
      structured,
      is_modern,
      pool.supports_compact_tool_text(is_modern),
    ),
  )
}

///|
async fn handle_audit_diff_call(
  pool : SessionPool,
  id : Json,
  args : Map[String, Json],
  is_modern : Bool,
) -> Json {
  let ws_dir = match j_get_str(args, "workspace_dir") {
    Some(w) => w
    None =>
      return jsonrpc_result(
        id,
        mcp_tool_err("audit_diff requires string 'workspace_dir'", is_modern),
      )
  }
  let changed_paths_opt : Array[String]? = match args.get("changed_paths") {
    None => None
    Some(Null) => None
    Some(Array(arr)) => {
      let out : Array[String] = []
      for item in arr {
        match item {
          String(s) => out.push(s)
          _ =>
            return jsonrpc_result(
              id,
              mcp_tool_err(
                "audit_diff 'changed_paths' must be an array of strings",
                is_modern,
              ),
            )
        }
      }
      Some(out)
    }
    Some(_) =>
      return jsonrpc_result(
        id,
        mcp_tool_err(
          "audit_diff 'changed_paths' must be an array of strings",
          is_modern,
        ),
      )
  }
  let git_dir_opt : String? = match args.get("git_dir") {
    None => None
    Some(Null) => None
    Some(String(s)) => Some(s)
    Some(_) =>
      return jsonrpc_result(
        id,
        mcp_tool_err("audit_diff 'git_dir' must be a string", is_modern),
      )
  }
  let include_ignored = match args.get("include_ignored") {
    None | Some(Null) => true
    Some(True) => true
    Some(False) => false
    Some(_) =>
      return jsonrpc_result(
        id,
        mcp_tool_err("audit_diff 'include_ignored' must be a boolean", is_modern),
      )
  }
  let skip_ignored_cache_dirs = match args.get("skip_ignored_cache_dirs") {
    None | Some(Null) => true
    Some(True) => true
    Some(False) => false
    Some(_) =>
      return jsonrpc_result(
        id,
        mcp_tool_err(
          "audit_diff 'skip_ignored_cache_dirs' must be a boolean",
          is_modern,
        ),
      )
  }
  let deny_only = j_get_bool(args, "deny_only").unwrap_or(true)
  let assurance_level = assurance_level_for_context(
    j_get_str(args, "enforcement_context"),
  )
  let sess_name = normalize_session_name(args)

  // Validate workspace & prepare facts BEFORE mutating or overwriting any existing session
  let prep = match
    prepare_audit_diff_engine(
      pool.snapshot_cache,
      ws_dir,
      changed_paths_opt,
      git_dir_opt,
      include_ignored~,
      skip_ignored_cache_dirs~,
      deny_only~,
    ) {
    Ok(p) => p
    Err(msg) => return jsonrpc_result(id, mcp_tool_err(msg, is_modern))
  }

  let sess = match
    ensure_workspace_guard_session(pool, sess_name, deny_only, true) {
    Ok(s) => s
    Err(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
  }

  sess.live_engine = prep.staged_engine
  sess.last_checked_engine = None
  sess.last_verdict = None

  let t0 = @bench.monotonic_clock_start()
  let eval_eng = prep.staged_engine.fork() catch {
    err =>
      return jsonrpc_result(
        id,
        mcp_tool_err(format_datalog_error(err), is_modern),
      )
  }
  let _ = eval_eng.run() catch {
    err =>
      return jsonrpc_result(
        id,
        mcp_tool_err(format_datalog_error(err), is_modern),
      )
  }
  let (summary, base_structured) = collect_verdict_from_engine(
    eval_eng,
    sess,
    [],
    true,
  ) catch {
    ToolError(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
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
      j_str(assurance_level),
    ),
    "toctou_protected",
    j_bool(false),
  )
  sess.last_checked_engine = Some(eval_eng)
  sess.last_verdict = Some(structured)
  jsonrpc_result(
    id,
    mcp_tool_ok_for_session(
      summary,
      structured,
      is_modern,
      pool.supports_compact_tool_text(is_modern),
    ),
  )
}

///|
enum LineRead {
  Eof
  TooLong
  InvalidUtf8
  Line(String)
}

///|
priv struct BoundedLineReader {
  buf : Array[Byte]
  mut pos : Int32
  mut eof : Bool
}

///|
fn BoundedLineReader::new() -> BoundedLineReader {
  { buf: [], pos: 0, eof: false }
}

///|
async fn BoundedLineReader::next_line(self : BoundedLineReader) -> LineRead {
  let out : Array[Byte] = []
  let mut overflowing = false
  while true {
    if self.pos >= self.buf.length() {
      if self.eof {
        if overflowing {
          return TooLong
        }
        if out.is_empty() {
          return Eof
        }
        let s = @utf8.decode(Bytes::from_array(out[:])) catch {
          _ => return InvalidUtf8
        }
        return Line(s)
      }
      self.buf.clear()
      self.pos = 0
      let chunk_opt = @stdio.stdin.read() catch { _ => None }
      match chunk_opt {
        None => self.eof = true
        Some(chunk) => {
          if chunk.is_empty() {
            self.eof = true
          } else {
            for i = 0; i < chunk.length(); i = i + 1 {
              self.buf.push(chunk[i])
            }
          }
        }
      }
      continue
    }
    let b = self.buf[self.pos]
    self.pos += 1
    if b == b'\n' {
      if overflowing {
        return TooLong
      }
      if !out.is_empty() && out[out.length() - 1] == b'\r' {
        let _ = out.pop()
      }
      let s = @utf8.decode(Bytes::from_array(out[:])) catch {
        _ => return InvalidUtf8
      }
      return Line(s)
    }
    if !overflowing {
      if out.length() >= MaxLineBytes {
        overflowing = true
        out.clear()
      } else {
        out.push(b)
      }
    }
  }
  Eof
}

///|
async fn load_app_html_override() -> String? {
  match @env.get_env_var("LATTICELOG_MCP_APP_HTML") {
    Some(path) => {
      let trimmed = path.trim().to_owned()
      if trimmed.is_empty() {
        return None
      }
      let txt = @fs.read_text(trimmed) catch { _ => return None }
      if txt.is_empty() || txt.length() >= MaxUiHtmlBytes {
        None
      } else {
        Some(txt)
      }
    }
    None => None
  }
}

///|
async fn serve_stdio_loop() -> Unit {
  let pool = SessionPool::new()
  let reader = BoundedLineReader::new()
  while true {
    let raw_line = match reader.next_line() {
      Eof => break
      TooLong => {
        let resp = jsonrpc_error(
          Json::null(),
          -32600,
          "Invalid Request: line exceeds 4 MiB limit",
        )
        @stdio.stdout.text.write(resp.stringify() + "\n") catch { _ => break }
        continue
      }
      InvalidUtf8 => {
        let resp = jsonrpc_error(
          Json::null(),
          -32700,
          "Parse error: invalid UTF-8 byte sequence",
        )
        @stdio.stdout.text.write(resp.stringify() + "\n") catch { _ => break }
        continue
      }
      Line(s) => s
    }
    let line = raw_line.trim().to_owned()
    if line.is_empty() {
      continue
    }
    let parsed = @json.parse(line, preserve_number_repr=true) catch {
      err => {
        let resp = jsonrpc_error(Json::null(), -32700, "Parse error: \{err}")
        @stdio.stdout.text.write(resp.stringify() + "\n") catch { _ => break }
        continue
      }
    }
    let resp_opt : Json? = match parsed {
      Object(msg) =>
        match (msg.get("id"), j_get_str(msg, "method"), j_get_obj(msg, "params")) {
          (Some(id), Some("tools/call"), Some(params)) if j_get_str(params, "name") ==
            Some("scan_workspace") => {
            let is_modern = request_is_modern(msg)
            let args = j_get_obj(params, "arguments").unwrap_or(Map([]))
            Some(handle_scan_workspace_call(pool, id, args, is_modern))
          }
          (Some(id), Some("tools/call"), Some(params)) if j_get_str(params, "name") ==
            Some("audit_diff") => {
            let is_modern = request_is_modern(msg)
            let args = j_get_obj(params, "arguments").unwrap_or(Map([]))
            Some(handle_audit_diff_call(pool, id, args, is_modern))
          }
          (Some(id), Some("resources/read"), params_opt) => {
            let is_modern = request_is_modern(msg)
            let html_override = load_app_html_override()
            Some(handle_resources_read(id, params_opt, html_override, is_modern))
          }
          _ => handle_pure_request(pool, msg)
        }
      _ =>
        Some(
          jsonrpc_error(
            Json::null(),
            -32600,
            "Invalid Request: expected JSON object",
          ),
        )
    }
    match resp_opt {
      Some(resp) =>
        @stdio.stdout.text.write(resp.stringify() + "\n") catch { _ => break }
      None => ()
    }
  }
}

///|
async fn main {
  let args = @env.args()
  match parse_cli_args(args) {
    ServeMcp => serve_stdio_loop()
    ShowVersion =>
      @stdio.stdout.text.write("\{ServerName} \{ServerVersion}\n") catch {
        _ => ()
      }
    ShowHelp =>
      @stdio.stdout.text.write(cli_usage_text()) catch { _ => () }
    RunHook(cfg) => {
      let code = run_hook_cli(cfg)
      if code != 0 {
        @env.exit(code)
      }
    }
    RunAuditDiff(cfg) => {
      let code = run_audit_diff_cli(cfg)
      if code != 0 {
        @env.exit(code)
      }
    }
    CliError(msg, host_opt, is_hook_error) => {
      match host_opt {
        Some(host) => {
          let out = format_hook_fail_closed(host, msg)
          @stdio.stdout.text.write(out.stringify() + "\n") catch { _ => () }
          @stdio.stderr.text.write("latticelog-mcp error: \{msg}\n") catch {
            _ => ()
          }
          @env.exit(2)
        }
        None => {
          @stdio.stderr.text.write("latticelog-mcp error: \{msg}\n") catch {
            _ => ()
          }
          @env.exit(if is_hook_error { 2 } else { 1 })
        }
      }
    }
  }
}

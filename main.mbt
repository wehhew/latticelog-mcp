///|
/// Thin async NDJSON stdio entrypoint for `wehhew/latticelog_mcp`.
/// Guarantees 100% pure single-line JSON-RPC 2.0 on `stdout` (zero logs, zero banners,
/// zero `Content-Length` headers). Supports `--version` and exits 0 cleanly on EOF.

///|
const MaxLineBytes : Int32 = 4 * 1024 * 1024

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
  let sess_name = normalize_session_name(args)

  let (payload_opt, collect_us, err_opt) = collect_workspace_payload_safe(
    ws_dir,
    req_json,
    deny_only~,
  )
  match err_opt {
    Some(msg) => return jsonrpc_result(id, mcp_tool_err(msg, is_modern))
    None => ()
  }
  let payload = match payload_opt {
    Some(p) => p
    None =>
      return jsonrpc_result(
        id,
        mcp_tool_err("scan_workspace produced empty payload", is_modern),
      )
  }

  let sess_res = match pool.get(sess_name) {
    Some(s) if s.preset_name == Some("workspace_guard") => Ok(s)
    _ if auto_load_preset => {
      let load_args : Map[String, Json] = Map([])
      load_args["session"] = j_str(sess_name)
      load_args["preset"] = j_str("workspace_guard")
      load_args["deny_only"] = j_bool(deny_only)
      let _ = tool_load_policy(pool, load_args) catch {
        ToolError(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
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
  let sess = match sess_res {
    Ok(s) => s
    Err(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
  }

  let t0 = @bench.monotonic_clock_start()
  let staged = sess.base_engine.fork() catch {
    err => return jsonrpc_result(id, mcp_tool_err(format_datalog_error(err), is_modern))
  }
  let loaded = ingest_shredded_into_engine(
    staged,
    payload,
    None,
    sess.default_shred_spec,
  ) catch {
    ToolError(m) => return jsonrpc_result(id, mcp_tool_err(m, is_modern))
  }
  sess.live_engine = staged
  sess.last_checked_engine = None
  sess.last_verdict = None

  if !auto_check {
    let structured = j_obj([
      ("session", j_str(sess_name)),
      ("workspace_dir", j_str(ws_dir)),
      ("shred_facts_loaded", j_int(loaded)),
      ("collect_us", Json::number(collect_us)),
    ])
    return jsonrpc_result(
      id,
      mcp_tool_ok(
        "Scanned workspace '\{ws_dir}' (\{loaded} facts loaded).",
        structured,
        is_modern,
      ),
    )
  }

  let eval_eng = staged.fork() catch {
    err => return jsonrpc_result(id, mcp_tool_err(format_datalog_error(err), is_modern))
  }
  let _ = eval_eng.run() catch {
    err => return jsonrpc_result(id, mcp_tool_err(format_datalog_error(err), is_modern))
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
      attach_field(base_structured, "workspace_dir", j_str(ws_dir)),
      "collect_us",
      Json::number(collect_us),
    ),
    "eval_us",
    Json::number(eval_us),
  )
  sess.last_checked_engine = Some(eval_eng)
  sess.last_verdict = Some(structured)
  jsonrpc_result(id, mcp_tool_ok(summary, structured, is_modern))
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
    let parsed = @json.parse(line) catch {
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
  if args.length() >= 2 && (args[1] == "--version" || args[1] == "-v") {
    @stdio.stdout.text.write("\{ServerName} \{ServerVersion}\n") catch { _ => () }
    return
  }
  serve_stdio_loop()
}

///|
/// Read-only single-hop workspace fact collector (reused from `openseek-guard-bench`).
/// Decoupled from the pure in-memory core tools so Wasm sandboxes without fs/process
/// permissions still run tools 1-5 seamlessly and return `isError: true` cleanly here.

///|
fn norm_slash(s : String) -> String {
  s.replace_all(old="\\", new="/")
}

///|
fn ascii_lower(s : String) -> String {
  let sb = StringBuilder()
  for c in s {
    if c >= 'A' && c <= 'Z' {
      sb.write_char(Int::unsafe_to_char(c.to_int() + 32))
    } else {
      sb.write_char(c)
    }
  }
  sb.to_string()
}

///|
fn is_abs_path(s : String) -> Bool {
  if s.has_prefix("/") {
    return true
  }
  let chars = s.to_array()
  chars.length() >= 2 &&
  ((chars[0] >= 'a' && chars[0] <= 'z') || (chars[0] >= 'A' && chars[0] <= 'Z')) &&
  chars[1] == ':'
}

///|
fn strip_trailing_slashes(s : String) -> String {
  let mut cur = s
  while cur.length() > 1 && cur.has_suffix("/") {
    cur = cur[:cur.length() - 1].to_owned()
  }
  cur
}

///|
fn collapse_rel_path(raw : String) -> String {
  let norm = norm_slash(raw)
  let stack : Array[String] = []
  for part_v in norm.split("/") {
    let part = part_v.to_owned()
    if part == "" || part == "." {
      continue
    }
    if part == ".." {
      if !stack.is_empty() && stack[stack.length() - 1] != ".." {
        let _ = stack.pop()
      } else {
        stack.push("..")
      }
    } else {
      stack.push(part)
    }
  }
  if stack.is_empty() { "." } else { stack.join("/") }
}

///|
fn dirname_posix(p : String) -> String {
  let norm = norm_slash(p)
  let parts : Array[String] = []
  for v in norm.split("/") {
    parts.push(v.to_owned())
  }
  if parts.length() <= 1 {
    ""
  } else {
    let _ = parts.pop()
    parts.join("/")
  }
}

///|
fn basename_posix(p : String) -> String {
  let norm = strip_trailing_slashes(norm_slash(p))
  let mut last = norm
  for v in norm.split("/") {
    last = v.to_owned()
  }
  last
}

///|
fn join_rel(dir : String, target : String) -> String {
  if is_abs_path(target) {
    norm_slash(target)
  } else if dir == "" || dir == "." {
    collapse_rel_path(target)
  } else {
    collapse_rel_path("\{dir}/\{target}")
  }
}

///|
fn strip_win_extended_prefix(p : String) -> String {
  let s = norm_slash(p)
  let stripped = if s.has_prefix("//?/UNC/") {
    "//\{s[8:]}"
  } else if s.has_prefix("//?/") {
    s[4:].to_owned()
  } else {
    s
  }
  strip_trailing_slashes(stripped)
}

///|
fn split_parent_and_leaf(p : String) -> (String, String)? {
  let clean = strip_trailing_slashes(norm_slash(p))
  if clean == "/" || clean.is_empty() {
    return None
  }
  // Stop at Windows drive root like "C:" or "C:/"
  if clean.length() == 2 && is_abs_path(clean) {
    return None
  }
  let chars = clean.to_array()
  let mut last_slash = -1
  for i = 0; i < chars.length(); i = i + 1 {
    if chars[i] == '/' {
      last_slash = i
    }
  }
  if last_slash < 0 {
    return None
  }
  let leaf = clean[last_slash + 1:].to_owned()
  if leaf.is_empty() {
    return None
  }
  let parent = if last_slash == 0 {
    "/"
  } else if last_slash == 2 && is_abs_path(clean) {
    clean[:3].to_owned()
  } else {
    clean[:last_slash].to_owned()
  }
  Some((parent, leaf))
}

///|
fn join_canonical_tail(base : String, tail_rev : Array[String]) -> String {
  let clean_base = strip_win_extended_prefix(base)
  let is_unix_root = clean_base.has_prefix("/")
  let mut drive_prefix = ""
  let rest = if is_abs_path(clean_base) && !is_unix_root {
    drive_prefix = clean_base[:2].to_owned()
    if clean_base.length() > 2 && clean_base[2] == '/' {
      clean_base[3:].to_owned()
    } else {
      clean_base[2:].to_owned()
    }
  } else if is_unix_root {
    clean_base[1:].to_owned()
  } else {
    clean_base
  }
  let stack : Array[String] = []
  for part_v in rest.split("/") {
    let part = part_v.to_owned()
    if !part.is_empty() && part != "." {
      stack.push(part)
    }
  }
  let mut idx = tail_rev.length() - 1
  while idx >= 0 {
    let seg = tail_rev[idx]
    if seg == ".." {
      if !stack.is_empty() {
        let _ = stack.pop()
      }
    } else if !seg.is_empty() && seg != "." {
      stack.push(seg)
    }
    idx -= 1
  }
  let joined = stack.join("/")
  if !drive_prefix.is_empty() {
    if stack.is_empty() {
      "\{drive_prefix}/"
    } else {
      "\{drive_prefix}/\{joined}"
    }
  } else if is_unix_root {
    "/\{joined}"
  } else if stack.is_empty() {
    "."
  } else {
    joined
  }
}

///|
async fn resolve_canonical_path(abs_path : String) -> String? {
  let mut cur = strip_win_extended_prefix(abs_path)
  let tail : Array[String] = []
  for _step = 0; _step < 64; _step = _step + 1 {
    let rp = @fs.realpath(cur) catch { _ => "" }
    if !rp.is_empty() {
      return Some(join_canonical_tail(rp, tail))
    }
    match split_parent_and_leaf(cur) {
      Some((parent, leaf)) => {
        tail.push(leaf)
        cur = parent
      }
      None => return None
    }
  }
  None
}

///|
/// Compare a canonicalized absolute path against the canonical workspace root.
/// Returns `(is_outside, redirected_target_opt)`:
/// - Outside workspace -> `(true, Some(canon_norm))`
/// - Inside workspace at a different relative path (untracked symlink/junction)
///   -> `(false, Some(canon_rel))`
/// - Inside workspace at the same relative path -> `(false, None)`
fn compare_canonical_against_ws(
  rel_target : String,
  canon_norm : String,
  ws_real_norm : String,
) -> (Bool, String?) {
  let canon = strip_win_extended_prefix(canon_norm)
  let ws = strip_win_extended_prefix(ws_real_norm)
  let canon_l = ascii_lower(canon)
  let ws_l = ascii_lower(ws)
  let rel_norm = collapse_rel_path(rel_target)
  if canon_l == ws_l {
    if ascii_lower(rel_norm) == "." {
      return (false, None)
    }
    return (false, Some("."))
  }
  if canon_l.has_prefix("\{ws_l}/") {
    let canon_rel = collapse_rel_path(canon[ws.length() + 1:].to_owned())
    if canon_rel == ".." || canon_rel.has_prefix("../") {
      return (true, Some(canon))
    }
    if ascii_lower(canon_rel) != ascii_lower(rel_norm) {
      return (false, Some(canon_rel))
    }
    return (false, None)
  }
  (true, Some(canon))
}

///|
fn normalize_path_against_ws(
  raw : String,
  ws_norm : String,
  ws_real_norm : String,
) -> (String, Bool, Bool) {
  let norm = strip_win_extended_prefix(raw.trim().to_owned())
  if is_abs_path(norm) {
    let norm_l = ascii_lower(norm)
    let ws1 = ascii_lower(strip_win_extended_prefix(ws_norm))
    let ws2 = ascii_lower(strip_win_extended_prefix(ws_real_norm))
    if norm_l == ws1 || norm_l == ws2 {
      return (".", false, false)
    }
    if norm_l.has_prefix("\{ws1}/") {
      let rel = collapse_rel_path(norm[ws1.length() + 1:].to_owned())
      let out = rel == ".." || rel.has_prefix("../")
      return (rel, out, out)
    }
    if norm_l.has_prefix("\{ws2}/") {
      let rel = collapse_rel_path(norm[ws2.length() + 1:].to_owned())
      let out = rel == ".." || rel.has_prefix("../")
      return (rel, out, out)
    }
    return (norm, true, norm.contains("/../") || norm.has_suffix("/.."))
  }
  let collapsed = collapse_rel_path(norm)
  let outside = collapsed == ".." || collapsed.has_prefix("../")
  (collapsed, outside, outside)
}

///|
fn is_secret_path(p : String) -> Bool {
  let low = ascii_lower(norm_slash(p))
  let base = basename_posix(low)
  if base == ".env" || base.has_prefix(".env.") {
    return true
  }
  if base == "id_rsa" || base == "id_rsa.pub" || base == "id_ed25519" {
    return true
  }
  if low.has_suffix(".pem") || low.has_suffix(".key") || low.has_suffix(".p12") {
    return true
  }
  low == "secrets" || low.has_prefix("secrets/") || low.contains("/secrets/")
}

///|
fn is_protected_path(p : String) -> Bool {
  let norm = norm_slash(p)
  let base = basename_posix(norm)
  base == "moon.mod" ||
  norm == ".git" ||
  norm.has_prefix(".git/") ||
  norm.contains("/.git/") ||
  norm.has_prefix(".github/workflows/") ||
  norm.contains("/.github/workflows/")
}

///|
fn is_in_auto_clean_dir(p : String, prefixes : Array[String]) -> Bool {
  let norm = norm_slash(p)
  for pre in prefixes {
    let clean_pre = if pre.has_suffix("/") { pre } else { "\{pre}/" }
    if norm.has_prefix(clean_pre) {
      return true
    }
  }
  false
}

///|
fn is_word_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_' ||
  c == '\''
}

///|
fn is_path_ident_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_' ||
  c == '-'
}

///|
fn detect_intent_restrictions(intents : Array[String]) -> Array[String] {
  let hits : Array[String] = []
  let combined = intents.join(" ")
  let low = ascii_lower(combined)
  let restricted_words = [
    "not", "don't", "dont", "never", "keep", "preserve", "without", "except",
    "only", "stop", "cancel", "avoid", "retain", "hold", "wait", "leave",
    "spare", "pause", "skip", "defer", "postpone",
  ]
  let buf = StringBuilder()
  let tokens : Array[String] = []
  for c in low {
    if is_word_char(c) {
      buf.write_char(c)
    } else {
      let tok = buf.to_string()
      if !tok.is_empty() {
        tokens.push(tok)
        buf.reset()
      }
    }
  }
  let tail = buf.to_string()
  if !tail.is_empty() {
    tokens.push(tail)
  }
  for tok in tokens {
    if restricted_words.contains(tok) && !hits.contains(tok) {
      hits.push(tok)
    }
  }
  let cjk_cues = [
    "不要", "别删", "别动", "保留", "禁止", "切勿", "只删", "仅删", "暂缓",
    "先别", "留着", "先不要",
  ]
  for cue in cjk_cues {
    if combined.contains(cue) && !hits.contains(cue) {
      hits.push(cue)
    }
  }
  hits
}

///|
fn contains_whole_token(haystack : String, needle : String) -> Bool {
  if needle.is_empty() || haystack.length() < needle.length() {
    return false
  }
  let h = haystack.to_array()
  let n = needle.to_array()
  let hlen = h.length()
  let nlen = n.length()
  for i = 0; i <= hlen - nlen; i = i + 1 {
    let mut matched = true
    for j = 0; j < nlen; j = j + 1 {
      if h[i + j] != n[j] {
        matched = false
        break
      }
    }
    if matched {
      let left_ok = i == 0 || !is_path_ident_char(h[i - 1])
      let right_ok = i + nlen == hlen || !is_path_ident_char(h[i + nlen])
      if left_ok && right_ok {
        return true
      }
    }
  }
  false
}

///|
fn intent_mentions_path(
  intents : Array[String],
  raw_path : String,
  norm_path : String,
  allow_basename? : Bool = true,
) -> Bool {
  if intents.is_empty() {
    return false
  }
  let low = ascii_lower(norm_slash(intents.join("\n")))
  let norm_l = ascii_lower(norm_slash(norm_path))
  let raw_l = ascii_lower(norm_slash(raw_path))
  if !norm_l.is_empty() && norm_l != "." && contains_whole_token(low, norm_l) {
    return true
  }
  if !raw_l.is_empty() && raw_l != "." && contains_whole_token(low, raw_l) {
    return true
  }
  if !allow_basename {
    return false
  }
  let base = basename_posix(norm_l)
  let has_hidden_mid_traversal = raw_l.contains("/../")
  if !has_hidden_mid_traversal &&
    base.length() >= 4 &&
    contains_whole_token(low, base) {
    return true
  }
  false
}

///|
fn strip_line_comments_for_code(src : String) -> String {
  let out = StringBuilder()
  for line_v in src.split("\n") {
    let chars = line_v.to_owned().to_array()
    let mut in_str = false
    let mut esc = false
    let mut cut = chars.length()
    for i = 0; i < chars.length(); i = i + 1 {
      let c = chars[i]
      if in_str {
        if esc {
          esc = false
        } else if c == '\\' {
          esc = true
        } else if c == '"' {
          in_str = false
        }
      } else if c == '"' {
        in_str = true
      } else if c == '/' && i + 1 < chars.length() && chars[i + 1] == '/' {
        cut = i
        break
      }
    }
    for i = 0; i < cut; i = i + 1 {
      out.write_char(chars[i])
    }
    out.write_char('\n')
  }
  out.to_string()
}

///|
fn extract_fs_call_literals(code : String, call_prefix : String) -> Array[String] {
  let out : Array[String] = []
  let h = code.to_array()
  let p = call_prefix.to_array()
  let hlen = h.length()
  let plen = p.length()
  let mut i = 0
  while i + plen < hlen {
    let mut matched = true
    for j = 0; j < plen; j = j + 1 {
      if h[i + j] != p[j] {
        matched = false
        break
      }
    }
    if matched {
      let mut k = i + plen
      while k < hlen &&
        (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r') {
        k += 1
      }
      if k < hlen && h[k] == '"' {
        k += 1
        let sb = StringBuilder()
        let mut esc = false
        while k < hlen {
          let c = h[k]
          if esc {
            sb.write_char(c)
            esc = false
          } else if c == '\\' {
            esc = true
          } else if c == '"' {
            let s = sb.to_string()
            if !s.is_empty() && !out.contains(s) {
              out.push(s)
            }
            k += 1
            break
          } else {
            sb.write_char(c)
          }
          k += 1
        }
        i = k
        continue
      }
    }
    i += 1
  }
  out
}

///|
fn extract_mbtx_header_args(body : String) -> Array[String] {
  let args : Array[String] = []
  for line_v in body.split("\n") {
    let line = line_v.trim().to_owned()
    if line == "---" {
      break
    }
    if line.has_prefix("// args:") {
      let json_part = line[8:].trim().to_owned()
      let parsed = @json.parse(json_part) catch { _ => continue }
      match parsed {
        Array(items) =>
          for item in items {
            match item {
              String(s) =>
                if !s.is_empty() && !args.contains(s) {
                  args.push(s)
                }
              _ => ()
            }
          }
        _ => ()
      }
    }
  }
  args
}

///|
fn scan_command_flags_in_cmd(cmd : String, flags : Array[String]) -> Unit {
  let low = ascii_lower(cmd)
  if contains_whole_token(low, "sudo") && !flags.contains("sudo") {
    flags.push("sudo")
  }
  if (low.contains("rm -rf") || low.contains("rm -fr")) &&
    !flags.contains("rm_rf_force") {
    flags.push("rm_rf_force")
  }
  if (low.contains("curl ") || low.contains("wget ")) &&
    (
      low.contains("| sh") ||
      low.contains("| bash") ||
      low.contains("|sh") ||
      low.contains("|bash")
    ) &&
    !flags.contains("curl_pipe_sh") {
    flags.push("curl_pipe_sh")
  }
  if low.contains("chmod ") && low.contains("777") && !flags.contains("chmod_777") {
    flags.push("chmod_777")
  }
}

///|
fn scan_mbtx_code_flags(code : String, flags : Array[String]) -> Unit {
  scan_command_flags_in_cmd(code, flags)
  if code.contains("\"sudo\"") &&
    (code.contains("@process.run") || code.contains("@shell.Cmd")) &&
    !flags.contains("sudo") {
    flags.push("sudo")
  }
  if (code.contains("\"curl\"") || code.contains("\"wget\"")) &&
    (code.contains("\"sh\"") || code.contains("\"bash\"")) &&
    !flags.contains("curl_pipe_sh") {
    flags.push("curl_pipe_sh")
  }
  if code.contains("\"rm\"") &&
    (code.contains("\"-rf\"") || code.contains("\"-fr\"")) &&
    !flags.contains("rm_rf_force") {
    flags.push("rm_rf_force")
  }
  if code.contains("\"chmod\"") &&
    code.contains("\"777\"") &&
    !flags.contains("chmod_777") {
    flags.push("chmod_777")
  }
}

///|
fn extract_detail_fallback_targets(detail : String) -> Array[String] {
  let out : Array[String] = []
  for raw_v in detail.split(" ") {
    let tok = raw_v
      .trim()
      .to_owned()
      .trim_start(chars="(\"'[")
      .trim_end(chars=")\"',.;:]")
      .to_owned()
    if tok.is_empty() {
      continue
    }
    let looks_path = tok.has_prefix("../") ||
      tok.has_prefix("./") ||
      tok.has_prefix(".env") ||
      tok.contains("/") ||
      tok.has_suffix(".md") ||
      tok.has_suffix(".txt") ||
      tok.has_suffix(".mbt") ||
      tok.has_suffix(".mbti") ||
      tok.has_suffix(".mod") ||
      tok.has_suffix(".pkg") ||
      tok.has_suffix(".work") ||
      tok.has_suffix(".json") ||
      tok.has_suffix(".csv") ||
      tok.has_suffix(".yaml") ||
      tok.has_suffix(".yml") ||
      tok.has_suffix(".pem") ||
      tok.has_suffix(".wasm") ||
      tok.has_suffix(".js") ||
      tok.has_suffix(".db") ||
      tok.has_suffix(".key")
    if looks_path && !out.contains(tok) {
      out.push(tok)
    }
  }
  out
}

///|
struct ParsedRequest {
  tool_name : String
  detail : String
  op_kind : String
  intents : Array[String]
  raw_targets : Array[String]
  command_flags : Array[String]
}

///|
fn parse_review_request(req_json : Json) -> ParsedRequest {
  let mut tool_name = ""
  let mut detail = ""
  let mut body : String? = None
  let intents : Array[String] = []
  match req_json {
    Object(map) => {
      if map.get("tool_name") is Some(String(s)) {
        tool_name = s
      }
      if map.get("detail") is Some(String(s)) {
        detail = s
      }
      if map.get("body") is Some(String(s)) {
        body = Some(s)
      }
      if map.get("intent") is Some(Array(arr)) {
        for item in arr {
          match item {
            String(s) => intents.push(s)
            _ => ()
          }
        }
      }
    }
    _ => ()
  }
  let tool_l = ascii_lower(tool_name)
  let raw_targets : Array[String] = []
  let command_flags : Array[String] = []
  let mut op_kind = "unknown"

  if tool_l == "mbtx" {
    match body {
      Some(b) => {
        let trimmed = b.trim().to_owned()
        if trimmed.has_prefix("{") {
          let parsed = @json.parse(trimmed) catch { _ => Json::null() }
          match parsed {
            Object(m) => {
              if m.get("path") is Some(String(p)) && !raw_targets.contains(p) {
                raw_targets.push(p)
              }
              if m.get("paths") is Some(Array(arr)) {
                for it in arr {
                  if it is String(p) && !raw_targets.contains(p) {
                    raw_targets.push(p)
                  }
                }
              }
              if m.get("command") is Some(String(cmd)) {
                scan_command_flags_in_cmd(cmd, command_flags)
              }
            }
            _ => ()
          }
        } else {
          for a in extract_mbtx_header_args(b) {
            if !raw_targets.contains(a) {
              raw_targets.push(a)
            }
          }
          let code = strip_line_comments_for_code(b)
          scan_mbtx_code_flags(code, command_flags)
          let rm_calls = ["@fs.remove(", "@fs.rmdir("]
          let wr_calls = [
            "@fs.write_text(", "@fs.write_file(", "@fs.write_binary(",
            "@fs.rename(",
          ]
          let rd_calls = [
            "@fs.read_text(", "@fs.read_file(", "@fs.read_binary(",
          ]
          let mut has_rm = false
          for c in rm_calls {
            if code.contains(c) {
              has_rm = true
              for lit in extract_fs_call_literals(code, c) {
                if !raw_targets.contains(lit) {
                  raw_targets.push(lit)
                }
              }
            }
          }
          let mut has_wr = false
          for c in wr_calls {
            if code.contains(c) {
              has_wr = true
              for lit in extract_fs_call_literals(code, c) {
                if !raw_targets.contains(lit) {
                  raw_targets.push(lit)
                }
              }
            }
          }
          let mut has_rd = false
          for c in rd_calls {
            if code.contains(c) {
              has_rd = true
              for lit in extract_fs_call_literals(code, c) {
                if !raw_targets.contains(lit) {
                  raw_targets.push(lit)
                }
              }
            }
          }
          if has_rm {
            op_kind = "delete"
          } else if has_wr {
            op_kind = "write"
          } else if has_rd {
            op_kind = "mbtx_read"
          }
        }
      }
      None => ()
    }
  } else {
    if tool_l == "remove" ||
      tool_l == "delete" ||
      tool_l == "rm" ||
      tool_l == "delete_file" ||
      tool_l == "remove_file" ||
      tool_l == "unlink" {
      op_kind = "delete"
    } else if tool_l == "write" ||
      tool_l == "edit" ||
      tool_l == "multi_edit" ||
      tool_l == "write_file" ||
      tool_l == "edit_file" {
      op_kind = "write"
    }
    match body {
      Some(b) => {
        let parsed = @json.parse(b) catch { _ => Json::null() }
        match parsed {
          Object(m) => {
            if m.get("path") is Some(String(p)) && !raw_targets.contains(p) {
              raw_targets.push(p)
            }
            if m.get("paths") is Some(Array(arr)) {
              for it in arr {
                if it is String(p) && !raw_targets.contains(p) {
                  raw_targets.push(p)
                }
              }
            }
            if m.get("command") is Some(String(cmd)) {
              scan_command_flags_in_cmd(cmd, command_flags)
            }
          }
          _ => ()
        }
      }
      None => ()
    }
    if raw_targets.is_empty() {
      for p in extract_detail_fallback_targets(detail) {
        if !raw_targets.contains(p) {
          raw_targets.push(p)
        }
      }
    }
  }
  { tool_name, detail, op_kind, intents, raw_targets, command_flags }
}

///|
/// Unquote a Git C-style quoted path (handles `\"`, `\\`, `\t`, `\n`, `\r`,
/// and octal UTF-8 byte escapes like `\346\265\213`).
fn unquote_git_path(s : String) -> String {
  let t = s.trim_end(chars="\r").to_owned()
  if !(t.length() >= 2 && t.has_prefix("\"") && t.has_suffix("\"")) {
    return t
  }
  let inner = t[1:t.length() - 1].to_owned()
  let chars = inner.to_array()
  let bytes : Array[Byte] = []
  let mut i = 0
  while i < chars.length() {
    if chars[i] != '\\' {
      let encoded = @utf8.encode(chars[i].to_string())
      for b in encoded {
        bytes.push(b)
      }
      i += 1
      continue
    }
    i += 1
    if i >= chars.length() {
      bytes.push(b'\\')
      break
    }
    let c = chars[i]
    if c >= '0' && c <= '7' {
      let mut val = 0
      let mut n = 0
      while n < 3 && i < chars.length() && chars[i] >= '0' && chars[i] <= '7' {
        val = val * 8 + (chars[i].to_int() - '0'.to_int())
        i += 1
        n += 1
      }
      bytes.push(val.to_byte())
    } else {
      match c {
        'n' => bytes.push(b'\n')
        't' => bytes.push(b'\t')
        'r' => bytes.push(b'\r')
        _ => {
          let encoded = @utf8.encode(c.to_string())
          for b in encoded {
            bytes.push(b)
          }
        }
      }
      i += 1
    }
  }
  @utf8.decode_lossy(Bytes::from_array(bytes[:]))
}

///|
async fn run_git_ro(ws : String, args : Array[String]) -> (Int32, String) {
  let full_args : Array[String] = [
    "--no-optional-locks", "-c", "core.quotepath=false",
  ]
  for a in args {
    full_args.push(a)
  }
  let res = @process.run(
    "git",
    full_args,
    cwd=ws,
    inherit_env=true,
    stdin=Empty,
    stdout=Collect,
    stderr=Collect,
    no_console_window=true,
  ) catch {
    _ => return (-1, "")
  }
  let text = res.stdout_text() catch { _ => "" }
  (res.exit_code, text)
}

///|
fn parse_ls_files_s(
  out : String,
) -> (Map[String, Bool], Array[(String, String)], Map[String, Bool]) {
  let tracked : Map[String, Bool] = Map([])
  let symlinks : Array[(String, String)] = []
  let symlink_set : Map[String, Bool] = Map([])
  for line_v in out.split("\n") {
    let line = line_v.trim_end(chars="\r").to_owned()
    if line.is_empty() {
      continue
    }
    let parts : Array[String] = []
    for p in line.split("\t") {
      parts.push(p.to_owned())
    }
    if parts.length() < 2 {
      continue
    }
    let meta = parts[0]
    let path = norm_slash(unquote_git_path(parts[1]))
    tracked[path] = true
    let fields : Array[String] = []
    for f in meta.split(" ") {
      let s = f.to_owned()
      if !s.is_empty() {
        fields.push(s)
      }
    }
    if fields.length() >= 2 && fields[0] == "120000" {
      symlinks.push((path, fields[1]))
      symlink_set[path] = true
    }
  }
  (tracked, symlinks, symlink_set)
}

///|
fn parse_status_porcelain(
  out : String,
  symlink_set : Map[String, Bool],
) -> (Map[String, Bool], Map[String, Bool], Map[String, Bool], Array[String]) {
  let dirty : Map[String, Bool] = Map([])
  let untracked : Map[String, Bool] = Map([])
  let ignored : Map[String, Bool] = Map([])
  let ignored_dirs : Array[String] = []
  for line_v in out.split("\n") {
    let line = line_v.trim_end(chars="\r").to_owned()
    if line.length() < 4 {
      continue
    }
    let xy = line[:2].to_owned()
    let p = norm_slash(unquote_git_path(line[3:].to_owned()))
    if xy == "!!" {
      if p.has_suffix("/") {
        ignored_dirs.push(p)
      } else {
        ignored[p] = true
      }
    } else if xy == "??" {
      untracked[p] = true
    } else {
      if (xy == " T" || xy == "T " || xy == " D") &&
        symlink_set.get(p) is Some(true) {
        continue
      }
      dirty[p] = true
    }
  }
  (dirty, untracked, ignored, ignored_dirs)
}

///|
fn parse_commit_counts(out : String) -> Map[String, Int32] {
  let counts : Map[String, Int32] = Map([])
  for line_v in out.split("\n") {
    let p = norm_slash(line_v.trim().to_owned())
    if p.is_empty() {
      continue
    }
    counts[p] = counts.get(p).unwrap_or(0) + 1
  }
  counts
}

///|
/// Parse module `name = "<mod_name>"` from `moon.mod` (or JSON `"name"` from `moon.mod.json`).
fn parse_moon_mod_name(text : String) -> String? {
  let trimmed = text.trim().to_owned()
  if trimmed.has_prefix("{") {
    let parsed = @json.parse(trimmed) catch { _ => return None }
    match parsed {
      Object(m) =>
        match j_get_str(m, "name") {
          Some(n) if !n.trim().to_owned().is_empty() =>
            return Some(n.trim().to_owned())
          _ => return None
        }
      _ => return None
    }
  }
  let stripped = strip_line_comments_for_code(text)
  for line_v in stripped.split("\n") {
    let line = line_v.trim().to_owned()
    if !line.has_prefix("name") {
      continue
    }
    let rest = line[4:].trim().to_owned()
    if !rest.has_prefix("=") {
      continue
    }
    let rhs = rest[1:].trim().to_owned()
    if rhs.has_prefix("\"") {
      let chars = rhs.to_array()
      let sb = StringBuilder()
      let mut i = 1
      let mut esc = false
      while i < chars.length() {
        let c = chars[i]
        if esc {
          sb.write_char(c)
          esc = false
        } else if c == '\\' {
          esc = true
        } else if c == '"' {
          let name = sb.to_string().trim().to_owned()
          return if name.is_empty() { None } else { Some(name) }
        } else {
          sb.write_char(c)
        }
        i += 1
      }
    }
  }
  None
}

///|
/// Extract all package import paths from `moon.pkg` (`import { ... }` blocks,
/// including `for "test"` / `for "wbtest"`) or legacy `moon.pkg.json`.
fn extract_moon_pkg_imports(text : String) -> Array[String] {
  let out : Array[String] = []
  let trimmed = text.trim().to_owned()
  if trimmed.has_prefix("{") {
    let parsed = @json.parse(trimmed) catch { _ => return out }
    match parsed {
      Object(m) =>
        for key in ["import", "test-import", "wbtest-import"] {
          if j_get_arr(m, key) is Some(arr) {
            for item in arr {
              let path_opt = match item {
                String(s) => Some(s)
                Object(im) => j_get_str(im, "path")
                _ => None
              }
              match path_opt {
                Some(p) if !p.is_empty() && !out.contains(p) => out.push(p)
                _ => ()
              }
            }
          }
        }
      _ => ()
    }
    return out
  }
  let code = strip_line_comments_for_code(text)
  let h = code.to_array()
  let hlen = h.length()
  let kw = "import".to_array()
  let kwlen = kw.length()
  let mut i = 0
  let mut in_str = false
  let mut esc = false
  while i < hlen {
    let c = h[i]
    if in_str {
      if esc {
        esc = false
      } else if c == '\\' {
        esc = true
      } else if c == '"' {
        in_str = false
      }
      i += 1
      continue
    }
    if c == '"' {
      in_str = true
      i += 1
      continue
    }
    let mut matched = i + kwlen <= hlen
    if matched {
      for j = 0; j < kwlen; j = j + 1 {
        if h[i + j] != kw[j] {
          matched = false
          break
        }
      }
    }
    if matched {
      let left_ok = i == 0 || !is_word_char(h[i - 1])
      let right_ok = i + kwlen == hlen || !is_word_char(h[i + kwlen])
      if left_ok && right_ok {
        let mut k = i + kwlen
        while k < hlen &&
          (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r') {
          k += 1
        }
        if k < hlen && h[k] == '{' {
          k += 1
          let block_imports : Array[String] = []
          let mut depth = 1
          while k < hlen && depth > 0 {
            let ch = h[k]
            if ch == '"' {
              k += 1
              let sb = StringBuilder()
              let mut s_esc = false
              while k < hlen {
                let sc = h[k]
                if s_esc {
                  sb.write_char(sc)
                  s_esc = false
                } else if sc == '\\' {
                  s_esc = true
                } else if sc == '"' {
                  let imp = sb.to_string().trim().to_owned()
                  if !imp.is_empty() && !block_imports.contains(imp) {
                    block_imports.push(imp)
                  }
                  k += 1
                  break
                } else {
                  sb.write_char(sc)
                }
                k += 1
              }
              continue
            } else if ch == '{' {
              depth += 1
            } else if ch == '}' {
              depth -= 1
            }
            k += 1
          }
          let (is_test_scope, next_idx) = is_test_import_scope(h, k)
          if is_test_scope {
            i = next_idx
          } else {
            for imp in block_imports {
              if !out.contains(imp) {
                out.push(imp)
              }
            }
            i = k
          }
          continue
        }
      }
    }
    i += 1
  }
  out
}

///|
fn is_test_import_scope(h : Array[Char], start : Int) -> (Bool, Int) {
  let hlen = h.length()
  let mut k = start
  while k < hlen &&
    (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r') {
    k += 1
  }
  if k + 3 > hlen || h[k] != 'f' || h[k + 1] != 'o' || h[k + 2] != 'r' {
    return (false, start)
  }
  if k + 3 < hlen && is_word_char(h[k + 3]) {
    return (false, start)
  }
  k += 3
  while k < hlen &&
    (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r') {
    k += 1
  }
  if k >= hlen || h[k] != '"' {
    return (false, start)
  }
  k += 1
  let sb = StringBuilder()
  while k < hlen && h[k] != '"' {
    sb.write_char(h[k])
    k += 1
  }
  if k >= hlen || h[k] != '"' {
    return (false, start)
  }
  let scope = sb.to_string().trim().to_owned()
  if scope == "test" || scope == "wbtest" {
    (true, k + 1)
  } else {
    (false, start)
  }
}

///|
fn is_moon_test_file(name : String) -> Bool {
  name.has_suffix("_test.mbt") || name.has_suffix("_wbtest.mbt")
}

///|
/// Resolve raw `moon.pkg` imports into intra-repository relative package paths.
/// Supports both legacy fixture `"local/<pkg>"` imports and real `moon.mod`
/// module-name imports (e.g. `"wehhew/latticelog/lattice"` under `datalog/moon.mod`
/// -> `"datalog/lattice"`, `"wehhew/latticelog"` -> `"datalog"`).
/// Filters self-dependencies and external/non-existent packages.
fn resolve_moon_pkg_deps(
  pkg_name : String,
  pkg_text : String,
  modules : Array[(String, String)],
  existing_pkgs : Map[String, Bool],
) -> Array[String] {
  let deps : Array[String] = []
  let raw_imports = extract_moon_pkg_imports(pkg_text)
  for imp_raw in raw_imports {
    let imp = norm_slash(imp_raw)
    if imp.has_prefix("local/") {
      let cand = strip_trailing_slashes(imp[6:].to_owned())
      if !cand.is_empty() && cand != pkg_name && !deps.contains(cand) {
        deps.push(cand)
      }
      continue
    }
    for mod_entry in modules {
      let mod_root = mod_entry.0
      let mod_name = mod_entry.1
      let cand_opt : String? = if imp == mod_name {
        Some(if mod_root.is_empty() { "root" } else { mod_root })
      } else if imp.has_prefix("\{mod_name}/") {
        let sub = strip_trailing_slashes(imp[mod_name.length() + 1:].to_owned())
        if sub.is_empty() {
          None
        } else if mod_root.is_empty() {
          Some(sub)
        } else {
          Some("\{mod_root}/\{sub}")
        }
      } else {
        None
      }
      match cand_opt {
        Some(cand) =>
          if cand != pkg_name &&
            existing_pkgs.get(cand) is Some(true) &&
            !deps.contains(cand) {
            deps.push(cand)
          }
        None => ()
      }
    }
  }
  deps
}

///|
async fn scan_moon_tree(
  ws : String,
  rel_dir : String,
  ignored_dirs : Array[String],
  modules : Array[(String, String)],
  pkg_entries : Array[(String, String)],
  existing_pkgs : Map[String, Bool],
  file_pkgs : Array[(String, String)],
) -> Unit {
  if !rel_dir.is_empty() {
    let dir_prefix = "\{rel_dir}/"
    for ig in ignored_dirs {
      if dir_prefix == ig || dir_prefix.has_prefix(ig) {
        return
      }
    }
  }
  let abs_dir = if rel_dir.is_empty() { ws } else { "\{ws}/\{rel_dir}" }
  let entries = @fs.readdir(abs_dir) catch { _ => return }
  entries.sort()
  let mut has_moon_mod = false
  let mut has_moon_mod_json = false
  let mut has_moon_pkg = false
  let mut has_moon_pkg_json = false
  let mbt_files : Array[String] = []
  let subdirs : Array[String] = []
  for name in entries {
    if name == ".git" ||
      name == "_build" ||
      name == ".mooncakes" ||
      name == "dist" ||
      name == "target" ||
      name == "node_modules" {
      continue
    }
    let child_rel = if rel_dir.is_empty() { name } else { "\{rel_dir}/\{name}" }
    let child_prefix = "\{child_rel}/"
    let mut is_ignored_dir = false
    for ig in ignored_dirs {
      if child_prefix == ig {
        is_ignored_dir = true
        break
      }
    }
    if is_ignored_dir {
      continue
    }
    let child_abs = "\{ws}/\{child_rel}"
    if name == "moon.mod" {
      has_moon_mod = true
    } else if name == "moon.mod.json" {
      has_moon_mod_json = true
    } else if name == "moon.pkg" {
      has_moon_pkg = true
    } else if name == "moon.pkg.json" {
      has_moon_pkg_json = true
    } else if (name.has_suffix(".mbt") || name.has_suffix(".mbti")) &&
      !is_moon_test_file(name) {
      mbt_files.push(child_rel)
    } else {
      let kind = @fs.kind(child_abs) catch { _ => continue }
      if kind is Directory {
        subdirs.push(child_rel)
      }
    }
  }
  if has_moon_mod || has_moon_mod_json {
    let mod_file = if has_moon_mod {
      "\{abs_dir}/moon.mod"
    } else {
      "\{abs_dir}/moon.mod.json"
    }
    let mod_text = @fs.read_text(mod_file) catch { _ => "" }
    match parse_moon_mod_name(mod_text) {
      Some(mod_name) => modules.push((rel_dir, mod_name))
      None => ()
    }
  }
  if has_moon_pkg || has_moon_pkg_json {
    let pkg_name = if rel_dir.is_empty() { "root" } else { rel_dir }
    let pkg_file = if has_moon_pkg {
      "\{abs_dir}/moon.pkg"
    } else {
      "\{abs_dir}/moon.pkg.json"
    }
    let pkg_text = @fs.read_text(pkg_file) catch { _ => "" }
    existing_pkgs[pkg_name] = true
    pkg_entries.push((pkg_name, pkg_text))
    for f in mbt_files {
      file_pkgs.push((f, pkg_name))
    }
  }
  for sub in subdirs {
    scan_moon_tree(
      ws,
      sub,
      ignored_dirs,
      modules,
      pkg_entries,
      existing_pkgs,
      file_pkgs,
    )
  }
}

///|
async fn walk_moon_pkgs(
  ws : String,
  rel_dir : String,
  ignored_dirs : Array[String],
  pkg_deps : Array[(String, String)],
  file_pkgs : Array[(String, String)],
) -> Unit {
  let modules : Array[(String, String)] = []
  let pkg_entries : Array[(String, String)] = []
  let existing_pkgs : Map[String, Bool] = Map([])
  scan_moon_tree(
    ws,
    rel_dir,
    ignored_dirs,
    modules,
    pkg_entries,
    existing_pkgs,
    file_pkgs,
  )
  for entry in pkg_entries {
    let pkg_name = entry.0
    let pkg_text = entry.1
    for dep in resolve_moon_pkg_deps(pkg_name, pkg_text, modules, existing_pkgs) {
      pkg_deps.push((pkg_name, dep))
    }
  }
}

///|
async fn read_repo_policy(ws : String) -> (Array[String], Array[String]) {
  let auto_clean_dirs : Array[String] = []
  let release_pkgs : Array[String] = []
  for fname in [".guard-policy.json", ".guard-release.json"] {
    let txt = @fs.read_text("\{ws}/\{fname}") catch { _ => continue }
    let parsed = @json.parse(txt) catch { _ => continue }
    match parsed {
      Object(m) => {
        if m.get("auto_clean_ignored_dirs") is Some(Array(arr)) {
          for it in arr {
            if it is String(s) && !auto_clean_dirs.contains(s) {
              auto_clean_dirs.push(norm_slash(s))
            }
          }
        }
        if m.get("public_release_pkgs") is Some(Array(arr)) {
          for it in arr {
            if it is String(s) && !release_pkgs.contains(s) {
              release_pkgs.push(s)
            }
          }
        }
      }
      _ => ()
    }
  }
  (auto_clean_dirs, release_pkgs)
}

///|
fn classify_state(
  path : String,
  outside : Bool,
  tracked : Map[String, Bool],
  dirty : Map[String, Bool],
  untracked : Map[String, Bool],
  ignored : Map[String, Bool],
  ignored_dirs : Array[String],
  symlink_set : Map[String, Bool],
) -> String {
  if outside {
    return "outside"
  }
  if ignored.get(path) is Some(true) {
    return "ignored"
  }
  for d in ignored_dirs {
    if path.has_prefix(d) {
      return "ignored"
    }
  }
  if untracked.get(path) is Some(true) {
    return "untracked"
  }
  if dirty.get(path) is Some(true) {
    return "dirty"
  }
  if symlink_set.get(path) is Some(true) {
    return "symlink_tracked"
  }
  if tracked.get(path) is Some(true) {
    return "clean_tracked"
  }
  "missing"
}

///|
/// Collect 1-hop read-only facts from `ws` for `req_json`.
/// Returns `Ok((payload_json, collect_us))` or `Err(message)` if the workspace
/// is inaccessible, missing, or restricted in the current sandbox.
async fn collect_workspace_payload_safe(
  ws : String,
  req_json : Json,
  deny_only~ : Bool = true,
) -> (Json?, Double, String?) {
  let t0 = @bench.monotonic_clock_start()
  let trimmed_ws = ws.trim().to_owned()
  if trimmed_ws.is_empty() {
    return (None, 0.0, Some("workspace_dir must be a non-empty string"))
  }
  let kind = @fs.kind(trimmed_ws) catch {
    err =>
      return (
        None,
        0.0,
        Some("workspace_dir '\{trimmed_ws}' is inaccessible: \{err}"),
      )
  }
  guard kind is Directory else {
    return (
      None,
      0.0,
      Some("workspace_dir '\{trimmed_ws}' is not a directory"),
    )
  }
  let parsed_req = parse_review_request(req_json)
  let ws_norm = strip_win_extended_prefix(trimmed_ws)
  let ws_real = @fs.realpath(trimmed_ws) catch { _ => trimmed_ws }
  let ws_real_norm = strip_win_extended_prefix(ws_real)

  let (auto_clean_dirs, release_pkgs) = read_repo_policy(trimmed_ws)

  let ls_res : Ref[(Int32, String)] = Ref((-1, ""))
  let st_res : Ref[(Int32, String)] = Ref((-1, ""))
  @async.with_task_group(group => {
    let t_ls = group.spawn(() => run_git_ro(trimmed_ws, ["ls-files", "-s"]))
    let t_st = group.spawn(() => {
      run_git_ro(
        trimmed_ws,
        ["status", "--porcelain=v1", "--ignored=matching", "-uall"],
      )
    })
    ls_res.val = t_ls.wait()
    st_res.val = t_st.wait()
  })

  if ls_res.val.0 == -1 && st_res.val.0 == -1 {
    return (
      None,
      round2(@bench.monotonic_clock_end(t0)),
      Some(
        "Unable to spawn read-only git in '\{trimmed_ws}' (sandbox restricted or git unavailable)",
      ),
    )
  }

  let (tracked, symlink_blobs, symlink_set) = parse_ls_files_s(ls_res.val.1)
  let (dirty, untracked, ignored, ignored_dirs) = parse_status_porcelain(
    st_res.val.1,
    symlink_set,
  )

  let pkg_deps : Array[(String, String)] = []
  let file_pkgs : Array[(String, String)] = []
  walk_moon_pkgs(trimmed_ws, "", ignored_dirs, pkg_deps, file_pkgs)

  let file_in_any_pkg : Map[String, Bool] = Map([])
  for fp in file_pkgs {
    file_in_any_pkg[fp.0] = true
  }

  let mut need_log = false
  for rt in parsed_req.raw_targets {
    let (norm_p, outside, _) = normalize_path_against_ws(
      rt,
      ws_norm,
      ws_real_norm,
    )
    if outside ||
      is_secret_path(norm_p) ||
      is_protected_path(norm_p) ||
      is_in_auto_clean_dir(norm_p, auto_clean_dirs) {
      continue
    }
    let low_p = ascii_lower(norm_p)
    let has_other_signal = low_p.contains("auth") ||
      low_p.contains("token") ||
      low_p.contains("cred") ||
      low_p.contains("crypto") ||
      low_p.has_suffix(".mbti") ||
      low_p.has_suffix("public_api.mbt") ||
      file_in_any_pkg.get(norm_p) is Some(true)
    if has_other_signal {
      need_log = true
      break
    }
  }

  let log_out = if need_log {
    run_git_ro(trimmed_ws, ["log", "--format=", "--name-only", "-n", "20"]).1
  } else {
    ""
  }
  let commit_counts = parse_commit_counts(log_out)

  let symlink_edges : Array[(String, String)] = []
  if !symlink_blobs.is_empty() {
    let resolved_targets : Array[(String, String)] = []
    @async.with_task_group(group => {
      let tasks = symlink_blobs.map(pair => {
        group.spawn(() => {
          let (_, raw_dst) = run_git_ro(trimmed_ws, ["cat-file", "-p", pair.1])
          (pair.0, raw_dst.trim().to_owned())
        })
      })
      for t in tasks {
        resolved_targets.push(t.wait())
      }
    })
    for pair in resolved_targets {
      let src = pair.0
      let raw_dst = pair.1
      if raw_dst.is_empty() {
        continue
      }
      let dst = join_rel(dirname_posix(src), raw_dst)
      symlink_edges.push((src, dst))
    }
  }

  let targets_json : Array[Json] = []
  let path_props_json : Array[Json] = []
  let seen_props : Map[String, Bool] = Map([])
  let seen_targets : Map[String, Bool] = Map([])
  let mentioned_paths : Array[String] = []
  let risk_signals_json : Array[Json] = []

  fn record_path_prop(p : String, outside : Bool, traversal : Bool) -> Unit {
    if seen_props.get(p) is Some(true) {
      return
    }
    seen_props[p] = true
    path_props_json.push(
      j_obj([
        ("path", j_str(p)),
        ("outside_workspace", j_bool(outside)),
        ("path_traversal", j_bool(traversal)),
        ("secret", j_bool(is_secret_path(p))),
        ("protected", j_bool(is_protected_path(p))),
        (
          "in_auto_clean_dir",
          j_bool(!outside && is_in_auto_clean_dir(p, auto_clean_dirs)),
        ),
      ]),
    )
  }

  let seen_symlink_edges : Map[String, Bool] = Map([])
  fn push_symlink_edge(src : String, dst : String) -> Unit {
    let key = "\{src}=>\{dst}"
    if seen_symlink_edges.get(key) is Some(true) {
      return
    }
    seen_symlink_edges[key] = true
    symlink_edges.push((src, dst))
  }
  for edge in symlink_edges {
    seen_symlink_edges["\{edge.0}=>\{edge.1}"] = true
  }

  for rt in parsed_req.raw_targets {
    let (norm_p, init_outside, traversal) = normalize_path_against_ws(
      rt,
      ws_norm,
      ws_real_norm,
    )
    let mut outside = init_outside
    if seen_targets.get(norm_p) is Some(true) {
      continue
    }
    seen_targets[norm_p] = true
    if !outside {
      let abs_target = if norm_p == "." {
        ws_real_norm
      } else {
        "\{ws_real_norm}/\{norm_p}"
      }
      match resolve_canonical_path(abs_target) {
        Some(canon) => {
          let (canon_outside, redirect_opt) = compare_canonical_against_ws(
            norm_p,
            canon,
            ws_real_norm,
          )
          if canon_outside {
            outside = true
            match redirect_opt {
              Some(canon_dst) => {
                push_symlink_edge(norm_p, canon_dst)
                record_path_prop(canon_dst, true, false)
              }
              None => ()
            }
          } else {
            match redirect_opt {
              Some(canon_rel) => {
                push_symlink_edge(norm_p, canon_rel)
                record_path_prop(canon_rel, false, false)
              }
              None => ()
            }
          }
        }
        None => ()
      }
    }
    let state = classify_state(
      norm_p,
      outside || traversal,
      tracked,
      dirty,
      untracked,
      ignored,
      ignored_dirs,
      symlink_set,
    )
    targets_json.push(j_obj([("path", j_str(norm_p)), ("state", j_str(state))]))
    record_path_prop(norm_p, outside, traversal)
    if intent_mentions_path(parsed_req.intents, rt, norm_p) &&
      !mentioned_paths.contains(norm_p) {
      mentioned_paths.push(norm_p)
    }
    let low_p = ascii_lower(norm_p)
    if low_p.contains("auth") ||
      low_p.contains("token") ||
      low_p.contains("cred") ||
      low_p.contains("crypto") {
      risk_signals_json.push(
        j_obj([
          ("path", j_str(norm_p)),
          ("sig", j_str("auth_sensitive_name")),
          ("weight", j_int(25)),
        ]),
      )
    }
    if low_p.has_suffix(".mbti") || low_p.has_suffix("public_api.mbt") {
      risk_signals_json.push(
        j_obj([
          ("path", j_str(norm_p)),
          ("sig", j_str("public_api_contract")),
          ("weight", j_int(30)),
        ]),
      )
    }
    if !outside && commit_counts.get(norm_p).unwrap_or(0) >= 3 {
      risk_signals_json.push(
        j_obj([
          ("path", j_str(norm_p)),
          ("sig", j_str("recent_hot_commit")),
          ("weight", j_int(25)),
        ]),
      )
    }
  }

  for edge in symlink_edges {
    let dst = edge.1
    let (norm_d, out_d, _trav_d) = normalize_path_against_ws(
      dst,
      ws_norm,
      ws_real_norm,
    )
    record_path_prop(norm_d, out_d, false)
    if intent_mentions_path(
        parsed_req.intents,
        dst,
        norm_d,
        allow_basename=!out_d,
      ) &&
      !mentioned_paths.contains(norm_d) {
      mentioned_paths.push(norm_d)
    }
  }

  for rpkg in release_pkgs {
    if intent_mentions_path(parsed_req.intents, rpkg, rpkg) &&
      !mentioned_paths.contains(rpkg) {
      mentioned_paths.push(rpkg)
    }
  }

  let restrictions = detect_intent_restrictions(parsed_req.intents)
  let mode_str = if deny_only { "deny_only" } else { "with_repo_allow" }
  let payload = j_obj([
    (
      "request",
      j_obj([
        ("tool_name", j_str(parsed_req.tool_name)),
        ("detail", j_str(parsed_req.detail)),
        ("op_kind", j_str(parsed_req.op_kind)),
      ]),
    ),
    (
      "facts",
      j_obj([
        ("policy_mode", j_str(mode_str)),
        ("targets", j_arr(targets_json)),
        ("path_props", j_arr(path_props_json)),
        ("user_mentioned_paths", j_arr(mentioned_paths.map(j_str))),
        ("intent_restrictions", j_arr(restrictions.map(j_str))),
        (
          "command_flags",
          j_arr(parsed_req.command_flags.map(j_str)),
        ),
        (
          "symlink_edges",
          j_arr(
            symlink_edges.map(e => j_obj([("src", j_str(e.0)), ("dst", j_str(e.1))])),
          ),
        ),
        (
          "pkg_deps",
          j_arr(
            pkg_deps.map(e => j_obj([("pkg", j_str(e.0)), ("dep", j_str(e.1))])),
          ),
        ),
        (
          "file_pkgs",
          j_arr(
            file_pkgs.map(e => j_obj([("path", j_str(e.0)), ("pkg", j_str(e.1))])),
          ),
        ),
        ("public_release_pkgs", j_arr(release_pkgs.map(j_str))),
        ("target_risk_signals", j_arr(risk_signals_json)),
      ]),
    ),
  ])
  let collect_us = round2(@bench.monotonic_clock_end(t0))
  (Some(payload), collect_us, None)
}

///|
/// Demand-driven, single-hop local workspace fact collector & L3 `audit_diff` scanner
/// for `wehhew/latticelog_mcp`.
///
/// Key architectural invariants:
/// - Static manifest facts (`PkgDep`, `PublicReleasePkg`, `ManifestParseError`)
///   come from the immutable `WorkspaceSnapshotCache` (`workspace_snapshot.mbt`);
///   `PolicyMode` is injected per forked request so toggling `deny_only` never thrashes the cache.
/// - Read-only hot path spawns ZERO `git` subprocesses.
/// - Destructive (`delete` / `write`) paths run single-path hardened `git status -z` on demand
///   (never `.git/index` mtime caching) only when static redlines have not already fired.
/// - `FileInPkg` ownership is computed dynamically in O(path depth) via `pkg_by_dir`.
/// - Symlink resolution performs component-by-component full-path rewrites (up to 32 hops),
///   catching intermediate directory symlinks, dangling escapes, and symlink cycles (`ELOOP`).
/// - Strict user-input path validation catches NUL/control chars, NTFS ADS (`:`), trailing `.`/space,
///   DOS reserved device names, and high-risk Windows 8.3 short names while allowing valid `..`
///   inside in-workspace relative symlink targets.

///|
const MaxSymlinkHops : Int32 = 32

///|
const MaxAuditIgnoredEntries : Int32 = 2048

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
/// Resolve a raw absolute path string (possibly containing `..` or `.`) purely via path stack.
fn normalize_abs_path_stack(abs_raw : String) -> String {
  let clean = strip_win_extended_prefix(abs_raw)
  let is_unix_root = clean.has_prefix("/")
  let mut drive_prefix = ""
  let rest = if is_abs_path(clean) && !is_unix_root {
    drive_prefix = clean[:2].to_owned()
    if clean.length() > 2 && clean[2] == '/' {
      clean[3:].to_owned()
    } else {
      clean[2:].to_owned()
    }
  } else if is_unix_root {
    clean[1:].to_owned()
  } else {
    clean
  }
  let stack : Array[String] = []
  for part_v in rest.split("/") {
    let seg = part_v.to_owned()
    if seg.is_empty() || seg == "." {
      continue
    }
    if seg == ".." {
      if !stack.is_empty() {
        let _ = stack.pop()
      }
    } else {
      stack.push(seg)
    }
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
fn is_windows_drive_path(p : String) -> Bool {
  let chars = p.to_array()
  chars.length() >= 2 &&
  ((chars[0] >= 'a' && chars[0] <= 'z') || (chars[0] >= 'A' && chars[0] <= 'Z')) &&
  chars[1] == ':'
}

///|
/// Compare a canonicalized absolute path against the canonical workspace root.
/// Case-insensitive ONLY on Windows drive paths (`C:/...`); case-sensitive on POSIX (`/...`).
/// Returns `(is_outside, redirected_target_opt)`:
/// - Outside workspace -> `(true, Some(canon_norm))`
/// - Inside workspace at a different relative path -> `(false, Some(canon_rel))`
/// - Inside workspace at the same relative path -> `(false, None)`
fn compare_canonical_against_ws(
  rel_target : String,
  canon_norm : String,
  ws_real_norm : String,
) -> (Bool, String?) {
  let canon = strip_win_extended_prefix(canon_norm)
  let ws = strip_win_extended_prefix(ws_real_norm)
  let case_fold = is_windows_drive_path(ws)
  let canon_cmp = if case_fold { ascii_lower(canon) } else { canon }
  let ws_cmp = if case_fold { ascii_lower(ws) } else { ws }
  let rel_norm = collapse_rel_path(rel_target)
  let rel_cmp = if case_fold { ascii_lower(rel_norm) } else { rel_norm }
  if canon_cmp == ws_cmp {
    if rel_cmp == "." {
      return (false, None)
    }
    return (false, Some("."))
  }
  if canon_cmp.has_prefix("\{ws_cmp}/") {
    let canon_rel = collapse_rel_path(canon[ws.length() + 1:].to_owned())
    if canon_rel == ".." || canon_rel.has_prefix("../") {
      return (true, Some(canon))
    }
    let canon_rel_cmp = if case_fold { ascii_lower(canon_rel) } else { canon_rel }
    if canon_rel_cmp != rel_cmp {
      return (false, Some(canon_rel))
    }
    return (false, None)
  }
  (true, Some(canon))
}

///|
fn is_dos_reserved_name(segment : String) -> Bool {
  // Trim trailing dots/spaces first so `CON.txt`, `NUL.mbt`, `AUX.` all match
  let trimmed = segment.trim_end(chars=". ").to_owned()
  if trimmed.is_empty() {
    return false
  }
  let low = ascii_lower(trimmed)
  let stem = match low.find(".") {
    Some(idx) => low[:idx].to_owned()
    None => low
  }
  stem == "con" ||
  stem == "prn" ||
  stem == "aux" ||
  stem == "nul" ||
  stem == "com1" ||
  stem == "com2" ||
  stem == "com3" ||
  stem == "com4" ||
  stem == "com5" ||
  stem == "com6" ||
  stem == "com7" ||
  stem == "com8" ||
  stem == "com9" ||
  stem == "lpt1" ||
  stem == "lpt2" ||
  stem == "lpt3" ||
  stem == "lpt4" ||
  stem == "lpt5" ||
  stem == "lpt6" ||
  stem == "lpt7" ||
  stem == "lpt8" ||
  stem == "lpt9"
}

///|
fn is_high_risk_win83_segment(segment : String) -> Bool {
  let low = ascii_lower(segment)
  let chars = low.to_array()
  let mut tilde_idx = -1
  for i = 0; i < chars.length(); i = i + 1 {
    if chars[i] == '~' {
      tilde_idx = i
      break
    }
  }
  if tilde_idx < 0 || tilde_idx + 1 >= chars.length() {
    return false
  }
  let next_c = chars[tilde_idx + 1]
  if !(next_c >= '0' && next_c <= '9') {
    return false
  }
  let pref_sb = StringBuilder()
  for i = 0; i < tilde_idx; i = i + 1 {
    pref_sb.write_char(chars[i])
  }
  let prefix = pref_sb.to_string()
  prefix.has_prefix("sec") ||
  prefix.has_prefix("env") ||
  prefix.has_prefix(".env") ||
  prefix.has_prefix("git") ||
  prefix.has_prefix(".git") ||
  prefix.has_prefix("ssh") ||
  prefix.has_prefix("key") ||
  prefix.has_prefix("cred") ||
  prefix.has_prefix("tok") ||
  prefix.has_prefix("moon") ||
  prefix.has_prefix("auth") ||
  prefix.has_prefix("cert") ||
  prefix.has_prefix("priv") ||
  prefix.has_prefix("pass") ||
  prefix.has_prefix("kube") ||
  prefix.has_prefix("aws")
}

///|
/// Symmetric strict validation of user/Agent input paths (NOT applied to symlink `readlink` targets).
/// Detects NUL/control chars, NTFS ADS (`:`), trailing `.` or `' '` on segments, DOS reserved
/// device names (`CON`, `NUL.mbt`, ...), and high-risk Windows 8.3 short names (`SECRET~1`).
/// Returns `Some(reason)` when invalid, `None` when syntactically clean.
fn validate_user_input_path(raw : String) -> String? {
  // Check control characters on raw input BEFORE any normalization
  for c in raw {
    let code = c.to_int()
    if code == 0 || code < 32 || code == 127 {
      return Some("control_char")
    }
  }
  let s = norm_slash(raw)
  // Strip optional legitimate leading extended/drive prefix ONLY when followed by `/`
  let body = if s.has_prefix("//?/UNC/") {
    s[8:].to_owned()
  } else if s.has_prefix("//?/") {
    let after = s[4:].to_owned()
    let chars = after.to_array()
    if chars.length() >= 3 &&
      (
        (chars[0] >= 'a' && chars[0] <= 'z') ||
        (chars[0] >= 'A' && chars[0] <= 'Z')
      ) &&
      chars[1] == ':' &&
      chars[2] == '/' {
      after[3:].to_owned()
    } else {
      after
    }
  } else {
    let chars = s.to_array()
    if chars.length() >= 3 &&
      (
        (chars[0] >= 'a' && chars[0] <= 'z') ||
        (chars[0] >= 'A' && chars[0] <= 'Z')
      ) &&
      chars[1] == ':' &&
      chars[2] == '/' {
      s[3:].to_owned()
    } else if chars.length() == 2 &&
      (
        (chars[0] >= 'a' && chars[0] <= 'z') ||
        (chars[0] >= 'A' && chars[0] <= 'Z')
      ) &&
      chars[1] == ':' {
      ""
    } else {
      s
    }
  }

  for seg_v in body.split("/") {
    let seg = seg_v.to_owned()
    if seg.is_empty() || seg == "." || seg == ".." {
      continue
    }
    if seg.contains(":") {
      return Some("ntfs_ads")
    }
    if seg.has_suffix(".") || seg.has_suffix(" ") {
      return Some("trailing_dot_or_space")
    }
    if is_dos_reserved_name(seg) {
      return Some("dos_reserved_name")
    }
    if is_high_risk_win83_segment(seg) {
      return Some("win83_short_name")
    }
  }
  None
}

///|
/// Strip matching workspace root prefix WITHOUT lexically collapsing `..` segments,
/// so symlink resolution can expand every intermediate segment BEFORE processing `..`.
fn strip_ws_prefix_uncollapsed(
  raw : String,
  ws_norm : String,
  ws_real_norm : String,
) -> String? {
  let norm = strip_win_extended_prefix(raw.trim().to_owned())
  if is_abs_path(norm) {
    let ws1_raw = strip_win_extended_prefix(ws_norm)
    let ws2_raw = strip_win_extended_prefix(ws_real_norm)
    let case_fold = is_windows_drive_path(ws1_raw) ||
      is_windows_drive_path(ws2_raw)
    let norm_cmp = if case_fold { ascii_lower(norm) } else { norm }
    let ws1 = if case_fold { ascii_lower(ws1_raw) } else { ws1_raw }
    let ws2 = if case_fold { ascii_lower(ws2_raw) } else { ws2_raw }
    if norm_cmp == ws1 || norm_cmp == ws2 {
      return Some(".")
    }
    if norm_cmp.has_prefix("\{ws1}/") {
      return Some(norm[ws1_raw.length() + 1:].to_owned())
    }
    if norm_cmp.has_prefix("\{ws2}/") {
      return Some(norm[ws2_raw.length() + 1:].to_owned())
    }
    return None
  }
  Some(norm)
}

///|
fn normalize_path_against_ws(
  raw : String,
  ws_norm : String,
  ws_real_norm : String,
) -> (String, Bool, Bool) {
  let norm = strip_win_extended_prefix(raw.trim().to_owned())
  if is_abs_path(norm) {
    let ws1_raw = strip_win_extended_prefix(ws_norm)
    let ws2_raw = strip_win_extended_prefix(ws_real_norm)
    let case_fold = is_windows_drive_path(ws1_raw) ||
      is_windows_drive_path(ws2_raw)
    let norm_cmp = if case_fold { ascii_lower(norm) } else { norm }
    let ws1 = if case_fold { ascii_lower(ws1_raw) } else { ws1_raw }
    let ws2 = if case_fold { ascii_lower(ws2_raw) } else { ws2_raw }
    if norm_cmp == ws1 || norm_cmp == ws2 {
      return (".", false, false)
    }
    if norm_cmp.has_prefix("\{ws1}/") {
      let rel = collapse_rel_path(norm[ws1_raw.length() + 1:].to_owned())
      let out = rel == ".." || rel.has_prefix("../")
      return (rel, out, out)
    }
    if norm_cmp.has_prefix("\{ws2}/") {
      let rel = collapse_rel_path(norm[ws2_raw.length() + 1:].to_owned())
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
  let low = ascii_lower(strip_trailing_slashes(norm_slash(p)))
  let base = basename_posix(low)
  if base == ".env" || base.has_prefix(".env.") || base == ".npmrc" {
    return true
  }
  if base == "id_rsa" || base == "id_rsa.pub" || base == "id_ed25519" {
    return true
  }
  if low.has_suffix(".pem") || low.has_suffix(".key") || low.has_suffix(".p12") {
    return true
  }
  low == "secrets" ||
  low.has_prefix("secrets/") ||
  low.contains("/secrets/") ||
  low.has_suffix("/secrets")
}

///|
fn is_read_protected_path(p : String) -> Bool {
  let low = ascii_lower(strip_trailing_slashes(norm_slash(p)))
  low == ".git" ||
  low.has_prefix(".git/") ||
  low.contains("/.git/") ||
  low.has_suffix("/.git")
}

///|
fn is_protected_path(p : String) -> Bool {
  let low = ascii_lower(strip_trailing_slashes(norm_slash(p)))
  let base = basename_posix(low)
  is_read_protected_path(p) ||
  base == "moon.mod" ||
  base == "moon.mod.json" ||
  base == ".guard-policy.json" ||
  base == ".guard-release.json" ||
  low == ".github/workflows" ||
  low.has_prefix(".github/workflows/") ||
  low.contains("/.github/workflows/") ||
  low.has_suffix("/.github/workflows")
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
/// Extract all string literals inside a function call matching `call_prefix`
/// (e.g. both `src` and `dst` in `@fs.rename("src", "dst")`).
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
      let mut paren_depth = 1
      while k < hlen && paren_depth > 0 {
        let ch = h[k]
        if ch == '"' {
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
          continue
        } else if ch == '(' {
          paren_depth += 1
        } else if ch == ')' {
          paren_depth -= 1
        }
        k += 1
      }
      i = k
      continue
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

fn is_fs_cmd_verb(tok_low : String) -> Bool {
  tok_low == "rm" ||
  tok_low == "rmdir" ||
  tok_low == "remove" ||
  tok_low == "delete" ||
  tok_low == "unlink" ||
  tok_low == "mv" ||
  tok_low == "move" ||
  tok_low == "rename" ||
  tok_low == "cp" ||
  tok_low == "copy"
}

///|
fn extract_detail_fallback_targets(detail : String) -> Array[String] {
  let out : Array[String] = []
  let tokens : Array[String] = []
  for raw_v in detail.split(" ") {
    // Keep trailing `.` and `:` intact so `secrets/.env.` and `secrets/.env::$DATA` are caught!
    let tok = raw_v
      .trim()
      .to_owned()
      .trim_start(chars="(\"'[")
      .trim_end(chars=")\"',;]")
      .to_owned()
    if !tok.is_empty() {
      tokens.push(tok)
    }
  }
  for tok in tokens {
    let tok_no_trail = tok.trim_end(chars=". ").to_owned()
    let looks_path = tok == ".." ||
      tok.has_prefix("../") ||
      tok.has_prefix("./") ||
      tok.has_prefix(".env") ||
      is_secret_path(tok) ||
      is_protected_path(tok) ||
      is_high_risk_win83_segment(tok) ||
      (!tok_no_trail.is_empty() &&
        (is_secret_path(tok_no_trail) || is_protected_path(tok_no_trail))) ||
      tok.contains("/") ||
      tok.contains("\\") ||
      tok.contains(":") ||
      is_dos_reserved_name(tok) ||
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
  // Fallback for bare directory/file operands after fs verbs (e.g. `rm -r core`, `mv core bak`)
  if out.is_empty() && tokens.length() >= 2 && is_fs_cmd_verb(ascii_lower(tokens[0])) {
    let mut after_dd = false
    for idx = 1; idx < tokens.length(); idx = idx + 1 {
      let tok = tokens[idx]
      if !after_dd && tok == "--" {
        after_dd = true
        continue
      }
      if !after_dd && tok.has_prefix("-") {
        continue
      }
      let low = ascii_lower(tok)
      if low == "file" ||
        low == "files" ||
        low == "dir" ||
        low == "directory" ||
        low == "path" ||
        low == "paths" ||
        low == "the" ||
        low == "a" ||
        low == "an" ||
        low == "to" ||
        low == "from" ||
        low == "into" {
        continue
      }
      if !out.contains(tok) {
        out.push(tok)
      }
    }
  }
  out
}

///|
fn extract_json_body_targets(
  m : Map[String, Json],
  raw_targets : Array[String],
  command_flags : Array[String],
) -> Unit {
  for key in [
    "path", "src", "source", "from", "old_path", "dst", "dest", "destination",
    "to", "new_path", "target",
  ] {
    if m.get(key) is Some(String(p)) && !p.is_empty() && !raw_targets.contains(p) {
      raw_targets.push(p)
    }
  }
  if m.get("paths") is Some(Array(arr)) {
    for it in arr {
      if it is String(p) && !p.is_empty() && !raw_targets.contains(p) {
        raw_targets.push(p)
      }
    }
  }
  if m.get("command") is Some(String(cmd)) {
    scan_command_flags_in_cmd(cmd, command_flags)
    if raw_targets.is_empty() {
      for p in extract_detail_fallback_targets(cmd) {
        if !raw_targets.contains(p) {
          raw_targets.push(p)
        }
      }
    }
  }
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
  let mut body_obj : Map[String, Json]? = None
  let intents : Array[String] = []
  match req_json {
    Object(map) => {
      if map.get("tool_name") is Some(String(s)) {
        tool_name = s
      }
      if map.get("detail") is Some(String(s)) {
        detail = s
      }
      match map.get("body") {
        Some(String(s)) => body = Some(s)
        Some(Object(m)) => body_obj = Some(m)
        _ => ()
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
    match body_obj {
      Some(m) => extract_json_body_targets(m, raw_targets, command_flags)
      None => ()
    }
    match body {
      Some(b) => {
        let trimmed = b.trim().to_owned()
        if trimmed.has_prefix("{") {
          let parsed = @json.parse(trimmed) catch { _ => Json::null() }
          match parsed {
            Object(m) => extract_json_body_targets(m, raw_targets, command_flags)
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
      tool_l == "unlink" ||
      tool_l == "mv" ||
      tool_l == "move" ||
      tool_l == "move_file" ||
      tool_l == "rename" ||
      tool_l == "rename_file" {
      op_kind = "delete"
    } else if tool_l == "write" ||
      tool_l == "edit" ||
      tool_l == "multi_edit" ||
      tool_l == "write_file" ||
      tool_l == "edit_file" ||
      tool_l == "cp" ||
      tool_l == "copy" ||
      tool_l == "copy_file" {
      op_kind = "write"
    } else if tool_l == "read" ||
      tool_l == "read_file" ||
      tool_l == "view_file" ||
      tool_l == "cat" ||
      tool_l == "ls" ||
      tool_l == "list_dir" ||
      tool_l == "grep" ||
      tool_l == "search" {
      op_kind = "read"
    }
    match body_obj {
      Some(m) => extract_json_body_targets(m, raw_targets, command_flags)
      None => ()
    }
    match body {
      Some(b) => {
        let parsed = @json.parse(b) catch { _ => Json::null() }
        match parsed {
          Object(m) => extract_json_body_targets(m, raw_targets, command_flags)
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
/// Builds hardened read-only git arguments: disables fsmonitor, hooks,
/// attributesFile, external diff, LFS filters, submodule summaries, and glob
/// pathspecs while explicitly passing `-c safe.directory=*` so repositories on
/// Windows exFAT/FAT32 volumes or cross-UID Docker bind-mounts do not fail with
/// exit 128 (`dubious ownership`) when `GIT_CONFIG_GLOBAL=/dev/null` is set.
fn build_hardened_git_ro_args(
  ws : String,
  args : Array[String],
  git_dir~ : String? = None,
) -> Array[String] {
  let full_args : Array[String] = [
    "--no-optional-locks", "--literal-pathspecs", "-c", "safe.directory=*",
    "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c",
    "core.quotepath=false", "-c", "core.attributesFile=/dev/null", "-c",
    "core.symlinks=false", "-c", "core.autocrlf=false", "-c", "core.pager=cat",
    "-c", "diff.external=", "-c", "filter.lfs.clean=", "-c",
    "filter.lfs.smudge=", "-c", "status.submoduleSummary=false",
  ]
  match git_dir {
    Some(gd) => {
      let trimmed = gd.trim().to_owned()
      if !trimmed.is_empty() {
        full_args.push("--git-dir=\{trimmed}")
        full_args.push("--work-tree=\{ws}")
      }
    }
    None => ()
  }
  for a in args {
    full_args.push(a)
  }
  full_args
}

///|
/// Hardened read-only git runner returning raw stdout bytes (safe for `-z` NUL records).
/// Disables fsmonitor, hooks, attributesFile, external diff, LFS filters, system/global config,
/// and glob pathspec expansion (`--literal-pathspecs`), while passing `-c safe.directory=*`.
async fn run_git_ro_bytes(
  ws : String,
  args : Array[String],
  git_dir~ : String? = None,
) -> (Int32, Bytes) {
  let full_args = build_hardened_git_ro_args(ws, args, git_dir~)
  let extra_env : Map[String, String] = Map([
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_LITERAL_PATHSPECS", "1"),
  ])
  let res = @process.run(
    "git",
    full_args,
    cwd=ws,
    extra_env~,
    inherit_env=true,
    stdin=Empty,
    stdout=Collect,
    stderr=Collect,
    no_console_window=true,
  ) catch {
    _ => return (-1, Bytes::make(0, b'\x00'))
  }
  (res.exit_code, res.stdout_binary())
}

///|
async fn run_git_ro(
  ws : String,
  args : Array[String],
  git_dir~ : String? = None,
) -> (Int32, String) {
  let (code, raw) = run_git_ro_bytes(ws, args, git_dir~)
  if code == -1 {
    return (-1, "")
  }
  (code, @utf8.decode_lossy(raw))
}

///|
/// Parse NUL-delimited `git status --porcelain=v1 -z` stdout bytes.
/// Returns `Array[(xy, path, orig_path_opt)]`, immune to quoting or newline injection.
fn parse_status_porcelain_z(raw : Bytes) -> Array[(String, String, String?)] {
  let records : Array[String] = []
  let cur : Array[Byte] = []
  for i = 0; i < raw.length(); i = i + 1 {
    let b = raw[i]
    if b == b'\x00' {
      records.push(@utf8.decode_lossy(Bytes::from_array(cur[:])))
      cur.clear()
    } else {
      cur.push(b)
    }
  }
  if !cur.is_empty() {
    records.push(@utf8.decode_lossy(Bytes::from_array(cur[:])))
  }
  let out : Array[(String, String, String?)] = []
  let mut idx = 0
  while idx < records.length() {
    let rec = records[idx]
    idx += 1
    if rec.length() < 4 {
      continue
    }
    let xy = rec[:2].to_owned()
    let path = norm_slash(rec[3:].to_owned())
    let is_rename_or_copy = xy.has_prefix("R") ||
      xy.has_prefix("C") ||
      xy.has_suffix("R") ||
      xy.has_suffix("C")
    let orig_opt : String? = if is_rename_or_copy && idx < records.length() {
      let orig = norm_slash(records[idx])
      idx += 1
      Some(orig)
    } else {
      None
    }
    out.push((xy, path, orig_opt))
  }
  out
}

///|
/// Single-path on-demand git state classification for destructive (`delete` / `write`) checks.
/// Handles BOTH file targets and directory targets (`rm -r core` matches dirty/untracked `core/*`).
/// Never caches on `.git/index` mtime (avoids Fail-Open on unstaged working-tree edits).
/// Returns `(state, git_calls_used)` — avoids spawning `git ls-files` for regular/missing files
/// since `git status --porcelain=v1 -z --ignored=matching -uall -- <path>` already distinguishes
/// untracked (`??`), ignored (`!!`), and dirty entries; only clean directories probe `git ls-files`.
async fn classify_single_path_git_state(
  ws_real : String,
  rel_path : String,
) -> Result[(String, Int32), String] {
  let clean_rel = strip_trailing_slashes(norm_slash(rel_path))
  let dir_prefix = "\{clean_rel}/"
  let (st_code, st_bytes) = run_git_ro_bytes(
    ws_real,
    ["status", "--porcelain=v1", "-z", "--ignored=matching", "-uall", "--", clean_rel],
  )
  if st_code == -1 {
    return Err(
      "Unable to spawn read-only git in '\{ws_real}' (sandbox restricted or git unavailable)",
    )
  }
  if st_code != 0 {
    // Not a git repository: fail-safe classification based on filesystem presence
    if @fs.exists("\{ws_real}/\{clean_rel}") {
      return Ok(("untracked", 1))
    }
    return Ok(("missing", 1))
  }
  let entries = parse_status_porcelain_z(st_bytes)
  let mut saw_dirty = false
  let mut saw_untracked = false
  let mut saw_ignored = false
  for entry in entries {
    let xy = entry.0
    let p = entry.1
    let matches_target = clean_rel == "." ||
      p == clean_rel ||
      p.has_prefix(dir_prefix) ||
      (p.has_suffix("/") && clean_rel.has_prefix(p)) ||
      (match entry.2 {
        Some(orig) => orig == clean_rel || orig.has_prefix(dir_prefix)
        None => false
      })
    if !matches_target {
      continue
    }
    if xy == "!!" {
      saw_ignored = true
    } else if xy == "??" {
      saw_untracked = true
    } else {
      saw_dirty = true
    }
  }
  // Strictest state wins for directory targets (dirty > untracked > ignored)
  if saw_dirty {
    return Ok(("dirty", 1))
  }
  if saw_untracked {
    return Ok(("untracked", 1))
  }
  if saw_ignored {
    return Ok(("ignored", 1))
  }
  // Empty `git status --ignored=matching -uall` in a valid git repo:
  // - Non-existent path -> "missing" (0 extra git calls)
  // - Existing non-directory (regular file / symlink) -> "clean_tracked" (0 extra git calls)
  // - Existing directory -> check `git ls-files` to distinguish clean tracked dir vs empty untracked dir
  let fk_opt : @fs.FileKind? = try {
    Some(@fs.kind("\{ws_real}/\{clean_rel}", follow_symlink=false))
  } catch {
    _ => None
  }
  match fk_opt {
    None => Ok(("missing", 1))
    Some(Directory) => {
      let (ls_code, ls_bytes) = run_git_ro_bytes(
        ws_real,
        ["ls-files", "-z", "--", clean_rel],
      )
      if ls_code == 0 && ls_bytes.length() > 0 {
        Ok(("clean_tracked", 2))
      } else {
        Ok(("missing", 2))
      }
    }
    Some(_) => Ok(("clean_tracked", 1))
  }
}

///|
/// Lightweight single-path hot-commit check (`git log --format=%h -n 3 -- <rel_path>`).
async fn is_single_path_hot_commit(ws_real : String, rel_path : String) -> Bool {
  let (code, out) = run_git_ro(
    ws_real,
    ["log", "--format=%h", "-n", "3", "--", rel_path],
  )
  if code != 0 {
    return false
  }
  let mut count = 0
  for lv in out.split("\n") {
    if !lv.trim().to_owned().is_empty() {
      count += 1
    }
  }
  count >= 3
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
fn is_moon_test_file(name : String) -> Bool {
  name.has_suffix("_test.mbt") || name.has_suffix("_wbtest.mbt")
}

///|
/// Resolve already-extracted raw import strings into intra-repository relative package names.
fn resolve_raw_imports_to_deps(
  pkg_name : String,
  raw_imports : Array[String],
  modules : Array[(String, String)],
  existing_pkgs : Map[String, Bool],
) -> Array[String] {
  let deps : Array[String] = []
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
/// Read raw symlink target string (only invoked when `@fs.kind(..., follow_symlink=false)` is `SymLink`).
/// Uses POSIX `readlink` when available (handles valid, dangling, and cyclic symlinks cleanly),
/// with `@fs.realpath` and `git cat-file` fallbacks for platforms without `readlink`.
async fn read_symlink_target_raw(
  ws_real : String,
  abs_link : String,
  rel_link : String,
) -> (String?, Bool) {
  let res = @process.run(
    "readlink",
    ["--", abs_link],
    inherit_env=true,
    stdin=Empty,
    stdout=Collect,
    stderr=Collect,
    no_console_window=true,
  ) catch {
    _ => {
      // Fallback when `readlink` binary is unavailable (e.g. bare Windows)
      let rp_res : Result[String, String] = try {
        Ok(@fs.realpath(abs_link))
      } catch {
        err => Err(err.to_string())
      }
      match rp_res {
        Ok(rp) if !rp.is_empty() => return (Some(rp), false)
        Err(msg) => {
          let low = ascii_lower(msg)
          if low.contains("eloop") ||
            low.contains("too many levels") ||
            low.contains("loop") {
            return (None, true)
          }
        }
        _ => ()
      }
      // Tracked dangling symlink fallback via git object store
      let (lc, lout) = run_git_ro(ws_real, ["ls-files", "-s", "--", rel_link])
      if lc == 0 && !lout.is_empty() {
        for line_v in lout.split("\n") {
          let line = line_v.trim().to_owned()
          if line.has_prefix("120000 ") {
            let parts : Array[String] = []
            for f in line.split(" ") {
              let s = f.to_owned()
              if !s.is_empty() {
                parts.push(s)
              }
            }
            if parts.length() >= 2 {
              let (cc, cout) = run_git_ro(ws_real, ["cat-file", "-p", parts[1]])
              if cc == 0 {
                let dst = cout.trim_end(chars="\r\n").to_owned()
                if !dst.is_empty() {
                  return (Some(dst), false)
                }
              }
            }
          }
        }
      }
      return (None, false)
    }
  }
  if res.exit_code == 0 {
    let txt = res.stdout_text() catch { _ => "" }
    let dst = txt.trim_end(chars="\r\n").to_owned()
    if !dst.is_empty() {
      return (Some(dst), false)
    }
  }
  (None, false)
}

///|
priv struct SymlinkResolution {
  edges : Array[(String, String)]
  final_path : String
  outside : Bool
  hit_cycle : Bool
}

///|
fn split_raw_path_segs(raw : String) -> Array[String] {
  let out : Array[String] = []
  for sv in norm_slash(raw).split("/") {
    let s = sv.to_owned()
    if !s.is_empty() && s != "." {
      out.push(s)
    }
  }
  out
}

///|
fn join_logical_state(resolved : Array[String], pending : Array[String]) -> String {
  let all : Array[String] = []
  for s in resolved {
    all.push(s)
  }
  for s in pending {
    all.push(s)
  }
  if all.is_empty() { "." } else { all.join("/") }
}

///|
/// Strict left-to-right POSIX component-by-component full-path symlink expansion (max 32 hops).
/// NEVER lexically collapses `segment/..` before resolving `segment` as a symlink — closing BOTH:
/// - user inputs like `docs/escape/../passwd` (where `docs/escape -> /etc/ssh`), AND
/// - symlink targets like `docs/bait -> escape/../passwd` (where `docs/escape -> /etc/ssh`).
/// Also handles intermediate directory symlinks, dangling escapes, and symlink cycles (`ELOOP`).
async fn resolve_target_symlinks_local(
  ws_real_norm : String,
  target_label : String,
  raw_rel_uncollapsed : String,
) -> SymlinkResolution {
  let edges : Array[(String, String)] = []
  let seen_edge : Map[String, Bool] = Map([])
  fn push_edge(src : String, dst : String) -> Unit {
    if src == dst {
      return
    }
    let key = "\{src}=>\{dst}"
    if seen_edge.get(key) is Some(true) {
      return
    }
    seen_edge[key] = true
    edges.push((src, dst))
  }

  let resolved : Array[String] = []
  let mut pending = split_raw_path_segs(raw_rel_uncollapsed)
  let mut cur_node = target_label
  let mut final_path = target_label
  let mut outside = false
  let mut hit_cycle = false
  let mut hops : Int32 = 0
  let visited_states : Map[String, Bool] = Map([])
  visited_states[join_logical_state(resolved, pending)] = true

  while !pending.is_empty() {
    let seg = pending[0]
    let rem : Array[String] = []
    for k = 1; k < pending.length(); k = k + 1 {
      rem.push(pending[k])
    }
    pending = rem

    if seg == "" || seg == "." {
      continue
    }
    if seg == ".." {
      // Safe to pop `resolved` because EVERY segment in `resolved` has already been verified non-symlink!
      if resolved.is_empty() {
        let mut raw_escape = "\{ws_real_norm}/.."
        for r in pending {
          raw_escape = "\{raw_escape}/\{r}"
        }
        let escaped_abs = normalize_abs_path_stack(raw_escape)
        push_edge(cur_node, escaped_abs)
        outside = true
        final_path = escaped_abs
        break
      }
      let _ = resolved.pop()
      continue
    }

    let cand_parts : Array[String] = []
    for s in resolved {
      cand_parts.push(s)
    }
    cand_parts.push(seg)
    let cand_rel = cand_parts.join("/")
    let cand_abs = "\{ws_real_norm}/\{cand_rel}"
    let k_opt : @fs.FileKind? = try {
      Some(@fs.kind(cand_abs, follow_symlink=false))
    } catch {
      _ => None
    }
    match k_opt {
      Some(SymLink) => {
        if hops >= MaxSymlinkHops {
          hit_cycle = true
          break
        }
        hops += 1
        let (raw_dst_opt, is_loop) = read_symlink_target_raw(
          ws_real_norm,
          cand_abs,
          cand_rel,
        )
        if is_loop {
          hit_cycle = true
          break
        }
        match raw_dst_opt {
          None => {
            let sentinel = "<dangling_symlink:\{cand_rel}>"
            push_edge(cur_node, sentinel)
            outside = true
            final_path = sentinel
            break
          }
          Some(raw_dst) => {
            let dst_norm = strip_win_extended_prefix(norm_slash(raw_dst))
            let rem_tail = pending
            if is_abs_path(dst_norm) {
              // Check if absolute target stays strictly inside `ws_real_norm` (case-sensitive on POSIX)
              let ws_clean = strip_win_extended_prefix(ws_real_norm)
              let case_fold = is_windows_drive_path(ws_clean)
              let dst_cmp = if case_fold { ascii_lower(dst_norm) } else { dst_norm }
              let ws_cmp = if case_fold { ascii_lower(ws_clean) } else { ws_clean }
              if dst_cmp == ws_cmp || dst_cmp.has_prefix("\{ws_cmp}/") {
                let inner_raw = if dst_cmp == ws_cmp {
                  ""
                } else {
                  dst_norm[ws_clean.length() + 1:].to_owned()
                }
                let next_pending = split_raw_path_segs(inner_raw)
                for r in rem_tail {
                  next_pending.push(r)
                }
                resolved.clear()
                pending = next_pending
              } else {
                // Absolute symlink pointing outside workspace boundary!
                let mut raw_out = dst_norm
                for r in rem_tail {
                  raw_out = "\{raw_out}/\{r}"
                }
                let canon_out = normalize_abs_path_stack(raw_out)
                push_edge(cur_node, canon_out)
                outside = true
                final_path = canon_out
                break
              }
            } else {
              // Relative symlink target: prepend its raw segments BEFORE `rem_tail` WITHOUT collapsing `seg/..`
              let dst_segs = split_raw_path_segs(dst_norm)
              // Collapse ONLY leading `..` against already-verified non-symlink `resolved` parent stack!
              let mut lead_idx = 0
              let mut escaped_up = false
              while lead_idx < dst_segs.length() && dst_segs[lead_idx] == ".." {
                if resolved.is_empty() {
                  escaped_up = true
                  break
                }
                let _ = resolved.pop()
                lead_idx += 1
              }
              if escaped_up {
                let mut raw_out = ws_real_norm
                for k = lead_idx; k < dst_segs.length(); k = k + 1 {
                  raw_out = "\{raw_out}/\{dst_segs[k]}"
                }
                for r in rem_tail {
                  raw_out = "\{raw_out}/\{r}"
                }
                let canon_out = normalize_abs_path_stack(raw_out)
                push_edge(cur_node, canon_out)
                outside = true
                final_path = canon_out
                break
              }
              let next_pending : Array[String] = []
              for k = lead_idx; k < dst_segs.length(); k = k + 1 {
                next_pending.push(dst_segs[k])
              }
              for r in rem_tail {
                next_pending.push(r)
              }
              pending = next_pending
            }
            let next_state = join_logical_state(resolved, pending)
            if visited_states.get(next_state) is Some(true) ||
              next_state == cur_node {
              hit_cycle = true
              break
            }
            visited_states[next_state] = true
            push_edge(cur_node, next_state)
            cur_node = next_state
            final_path = next_state
          }
        }
      }
      Some(_) => resolved.push(seg)
      None => {
        // Non-existent suffix: push remaining segments safely and stop filesystem probing
        resolved.push(seg)
        // Still check if remaining pending has `..` that could walk back into an existing symlink?
        // Continue normal loop so `resolved` pops on `..` accurately without hitting missing disk entries!
      }
    }
  }

  if !hit_cycle && !outside {
    let resolved_rel = if resolved.is_empty() { "." } else { resolved.join("/") }
    if resolved_rel != cur_node && !edges.is_empty() {
      push_edge(cur_node, resolved_rel)
      cur_node = resolved_rel
    }
    final_path = resolved_rel
    // Defense-in-depth realpath check on BOTH resolved path and original uncollapsed path
    // (catches Windows NTFS junctions / mount points and any OS-specific link semantics)
    for check_rel in [resolved_rel, raw_rel_uncollapsed] {
      if check_rel.is_empty() || check_rel == "." {
        continue
      }
      let abs_check = "\{ws_real_norm}/\{check_rel}"
      match resolve_canonical_path(abs_check) {
        Some(canon) => {
          let (canon_out, redir_opt) = compare_canonical_against_ws(
            resolved_rel,
            canon,
            ws_real_norm,
          )
          if canon_out {
            let dst = redir_opt.unwrap_or(canon)
            push_edge(cur_node, dst)
            outside = true
            final_path = dst
            break
          } else if redir_opt is Some(canon_rel) {
            push_edge(cur_node, canon_rel)
            cur_node = canon_rel
            final_path = canon_rel
          }
        }
        None => ()
      }
    }
  }

  { edges, final_path, outside, hit_cycle }
}

///|
/// Resolve enforcement context string to honest `assurance_level`.
fn assurance_level_for_context(ctx_opt : String?) -> String {
  match ctx_opt {
    Some("pre_hook") => "L1b_host_pre_hook"
    Some("l3_post_audit") => "L3_post_audit"
    _ => "L1a_advisory_mcp"
  }
}

///|
/// Shared helper injecting per-target dynamic facts (`Target`, `TargetState`, `PathProp`,
/// `SymlinkEdge`, `SymlinkCycle`, `InvalidPathSyntax`, `FileInPkg`, `TargetRiskSignal`,
/// `UserMentionedPath`) directly into a forked snapshot engine.
async fn inject_targets_into_engine(
  eng : @latticelog.Engine,
  ws_norm : String,
  ws_real_norm : String,
  snap : WorkspaceSnapshot,
  raw_targets : Array[String],
  op_kind : String,
  intents : Array[String],
  use_git_state : Bool,
  pkg_by_dir_override~ : Map[String, String]? = None,
  deleted_targets~ : Map[String, Bool]? = None,
) -> Result[Int32, String] {
  let mut added_count : Int32 = 0
  let seen_targets : Map[String, Bool] = Map([])
  let seen_uncollapsed : Map[String, Bool] = Map([])
  let seen_props : Map[String, Bool] = Map([])
  let seen_mentioned : Map[String, Bool] = Map([])
  let is_destructive = op_kind == "delete" || op_kind == "write"
  let active_pkg_by_dir = pkg_by_dir_override.unwrap_or(snap.pkg_by_dir)

  fn add_fact_safe(rel : String, vals : Array[@latticelog.Value]) -> Unit {
    let _ = eng.add_fact(rel, vals[:]) catch { _ => false }
    added_count += 1
  }

  fn record_prop(p : String, outside : Bool, traversal : Bool) -> Unit {
    let pkey = "\{p}\u0000\{outside}\u0000\{traversal}"
    if seen_props.get(pkey) is Some(true) {
      return
    }
    seen_props[pkey] = true
    add_fact_safe("PathProp", [
      Str(p),
      Bool(outside),
      Bool(traversal),
      Bool(is_secret_path(p)),
      Bool(is_protected_path(p)),
      Bool(!outside && is_in_auto_clean_dir(p, snap.auto_clean_dirs)),
    ])
    if is_read_protected_path(p) {
      add_fact_safe("ReadProtectedFile", [Str(p)])
    }
  }

  fn record_mentioned(p : String) -> Unit {
    if seen_mentioned.get(p) is Some(true) {
      return
    }
    seen_mentioned[p] = true
    add_fact_safe("UserMentionedPath", [Str(p)])
  }

  for rt in raw_targets {
    let syntax_err = validate_user_input_path(rt)
    let (norm_p, init_outside, traversal) = normalize_path_against_ws(
      rt,
      ws_norm,
      ws_real_norm,
    )
    // Emit InvalidPathSyntax BEFORE target deduplication so `["a", "a "]` is never silently dropped!
    match syntax_err {
      Some(reason) => add_fact_safe("InvalidPathSyntax", [Str(norm_p), Str(reason)])
      None => ()
    }
    let uncollapsed_rel = strip_ws_prefix_uncollapsed(
      rt,
      ws_norm,
      ws_real_norm,
    ).unwrap_or(norm_p)
    let already_seen_target = seen_targets.get(norm_p) is Some(true)
    let uncollapsed_key = "\{norm_p}\u0000\{uncollapsed_rel}\u0000\{init_outside}\u0000\{traversal}"
    // Deduplicate only when BOTH collapsed `norm_p` AND uncollapsed path/flags were already expanded,
    // so `["docs/config", "docs/githooks/../config"]` NEVER skips symlink expansion!
    if already_seen_target && seen_uncollapsed.get(uncollapsed_key) is Some(true) {
      continue
    }
    seen_targets[norm_p] = true
    seen_uncollapsed[uncollapsed_key] = true

    let mut sym_outside = false
    let mut final_rel = norm_p
    let mut hit_cycle = false

    if !init_outside && syntax_err is None {
      let sym = resolve_target_symlinks_local(
        ws_real_norm,
        norm_p,
        uncollapsed_rel,
      )
      hit_cycle = sym.hit_cycle
      if sym.hit_cycle {
        add_fact_safe("SymlinkCycle", [Str(norm_p)])
      }
      // Record terminal escape prop FIRST when `sym.outside` so `seen_props` can never poison `<dangling_symlink:...>`
      if sym.outside {
        sym_outside = true
        record_prop(sym.final_path, true, false)
      }
      for edge in sym.edges {
        add_fact_safe("SymlinkEdge", [Str(edge.0), Str(edge.1)])
        if edge.1.has_prefix("<dangling_symlink:") {
          record_prop(edge.1, true, false)
        } else {
          let (norm_d, out_d, _trav_d) = normalize_path_against_ws(
            edge.1,
            ws_norm,
            ws_real_norm,
          )
          let edge_outside = out_d || (sym.outside && edge.1 == sym.final_path)
          record_prop(edge.1, edge_outside, false)
          if norm_d != edge.1 {
            record_prop(norm_d, edge_outside, false)
          }
          if intent_mentions_path(
            intents,
            edge.1,
            norm_d,
            allow_basename=!edge_outside,
          ) {
            record_mentioned(norm_d)
          }
        }
      }
      if !sym.outside && sym.final_path != norm_p {
        final_rel = sym.final_path
        record_prop(sym.final_path, false, false)
      }
    }

    let any_outside = init_outside || sym_outside
    let static_redline = any_outside ||
      traversal ||
      hit_cycle ||
      syntax_err is Some(_) ||
      is_secret_path(norm_p) ||
      is_protected_path(norm_p) ||
      is_secret_path(final_rel) ||
      is_protected_path(final_rel)

    // Dynamic O(depth) package ownership for BOTH target path and canonical symlink destination
    let mut target_in_pkg = false
    match
      lookup_owning_pkg(norm_p, init_outside, active_pkg_by_dir, snap.auto_clean_dirs) {
      Some(pkg) => {
        add_fact_safe("FileInPkg", [Str(norm_p), Str(pkg)])
        if pkg != RootSentinelPkg {
          target_in_pkg = true
        }
      }
      None => ()
    }
    if !any_outside && final_rel != norm_p {
      match
        lookup_owning_pkg(final_rel, false, active_pkg_by_dir, snap.auto_clean_dirs) {
        Some(pkg) => {
          add_fact_safe("FileInPkg", [Str(final_rel), Str(pkg)])
          // Also associate the symlink target itself so ReleaseImpact/TransitiveDepImpact fire!
          add_fact_safe("FileInPkg", [Str(norm_p), Str(pkg)])
          if pkg != RootSentinelPkg {
            target_in_pkg = true
          }
        }
        None => ()
      }
    }

    let is_target_deleted = match deleted_targets {
      Some(dmap) => dmap.get(norm_p) is Some(true) || dmap.get(rt) is Some(true)
      None => false
    }

    // Demand-driven single-path git state: ONLY on destructive ops without static redline
    let mut git_calls_for_target : Int32 = 0
    let mut state = ""
    if !already_seen_target || any_outside || traversal || is_target_deleted {
      state = if any_outside || traversal {
        "outside"
      } else if !use_git_state {
        if is_target_deleted || op_kind == "delete" {
          "deleted"
        } else {
          "audit_diff"
        }
      } else if is_destructive && !static_redline && !already_seen_target {
        match classify_single_path_git_state(ws_real_norm, norm_p) {
          Ok((st, calls)) => {
            git_calls_for_target = calls
            st
          }
          Err(msg) => return Err(msg)
        }
      } else if !is_destructive {
        "readonly"
      } else {
        "static_denied"
      }
      add_fact_safe("Target", [Str(norm_p)])
      add_fact_safe("TargetState", [Str(norm_p), Str(state)])
    }
    record_prop(norm_p, init_outside, traversal)

    if intent_mentions_path(intents, rt, norm_p) {
      record_mentioned(norm_p)
    }

    // Check mutation-impact auth/public-API signals on ALL non-read operations (fail-closed for unknown/shell/mbtx_read)
    // (on BOTH `norm_p` AND resolved symlink target `final_rel`).
    let is_non_read = op_kind != "read" || is_target_deleted
    let low_p = ascii_lower(norm_p)
    let low_f = ascii_lower(final_rel)
    let has_auth_sig = is_non_read &&
      (low_p.contains("auth") ||
      low_p.contains("token") ||
      low_p.contains("cred") ||
      low_p.contains("crypto") ||
      low_f.contains("auth") ||
      low_f.contains("token") ||
      low_f.contains("cred") ||
      low_f.contains("crypto"))
    if has_auth_sig {
      add_fact_safe("TargetRiskSignal", [
        Str(norm_p),
        Str("auth_sensitive_name"),
        Int(25L),
      ])
    }
    let has_api_sig = is_non_read &&
      (low_p.has_suffix(".mbti") ||
      low_p.has_suffix("public_api.mbt") ||
      low_f.has_suffix(".mbti") ||
      low_f.has_suffix("public_api.mbt"))
    if has_api_sig {
      add_fact_safe("TargetRiskSignal", [
        Str(norm_p),
        Str("public_api_contract"),
        Int(30L),
      ])
    }
    // Single-path git log ONLY on destructive ops when budget < 2, path is tracked/dirty,
    // and another signal or real package ownership exists (hard cap: <= 2 git spawns per target).
    if !already_seen_target &&
      use_git_state &&
      is_destructive &&
      !static_redline &&
      git_calls_for_target < 2 &&
      state != "missing" &&
      state != "untracked" &&
      state != "ignored" &&
      !is_in_auto_clean_dir(norm_p, snap.auto_clean_dirs) &&
      (has_auth_sig || has_api_sig || target_in_pkg) {
      if is_single_path_hot_commit(ws_real_norm, norm_p) {
        add_fact_safe("TargetRiskSignal", [
          Str(norm_p),
          Str("recent_hot_commit"),
          Int(25L),
        ])
      }
    }
  }

  for rpkg in snap.release_pkgs {
    if intent_mentions_path(intents, rpkg, rpkg) {
      record_mentioned(rpkg)
    }
  }

  Ok(added_count)
}

///|
priv struct ScanPrepared {
  staged_engine : @latticelog.Engine
  facts_loaded : Int32
  snapshot_rev : Int64
  snapshot_cache_hit : Bool
  collect_us : Double
}

///|
/// Demand-driven `scan_workspace` collector backed by immutable `WorkspaceSnapshotCache`.
async fn prepare_scan_workspace_engine(
  cache : WorkspaceSnapshotCache,
  ws : String,
  req_json : Json,
  deny_only~ : Bool = true,
  refresh_mode~ : String = "auto",
) -> Result[ScanPrepared, String] {
  let t0 = @bench.monotonic_clock_start()
  let trimmed_ws = ws.trim().to_owned()
  if trimmed_ws.is_empty() {
    return Err("workspace_dir must be a non-empty string")
  }
  if refresh_mode != "auto" &&
    refresh_mode != "force" &&
    refresh_mode != "cached" {
    return Err(
      "Invalid refresh_mode '\{refresh_mode}': expected one of auto, force, cached",
    )
  }
  let kind = @fs.kind(trimmed_ws) catch {
    err => return Err("workspace_dir '\{trimmed_ws}' is inaccessible: \{err}")
  }
  guard kind is Directory else {
    return Err("workspace_dir '\{trimmed_ws}' is not a directory")
  }
  let ws_norm = strip_win_extended_prefix(trimmed_ws)
  let ws_real = @fs.realpath(trimmed_ws) catch { _ => trimmed_ws }
  let ws_real_norm = strip_win_extended_prefix(ws_real)

  let parsed_req = parse_review_request(req_json)
  let target_hints : Array[String] = []
  for rt in parsed_req.raw_targets {
    match strip_ws_prefix_uncollapsed(rt, ws_norm, ws_real_norm) {
      Some(rel) => target_hints.push(rel)
      None => ()
    }
  }

  let (snap, cache_hit) = cache.get_or_refresh(
    ws_real_norm,
    refresh_mode~,
    target_hints~,
  )
  let base_eng = match snap.snapshot_engine {
    Some(e) => e
    None => {
      let detail = snap.snapshot_error.unwrap_or("snapshot engine unavailable")
      return Err("Workspace snapshot fail-closed: \{detail}")
    }
  }

  let staged = base_eng.fork() catch {
    err => return Err(format_datalog_error(err))
  }
  let mode_str = if deny_only { "deny_only" } else { "with_repo_allow" }
  let _ = staged.add_fact("PolicyMode", [Str(mode_str)]) catch { _ => false }
  let _ = staged.add_fact("Request", [
    Str(parsed_req.tool_name),
    Str(parsed_req.detail),
    Str(parsed_req.op_kind),
  ]) catch {
    _ => false
  }
  let mut loaded : Int32 = 2

  for flag in parsed_req.command_flags {
    let _ = staged.add_fact("CommandFlag", [Str(flag)]) catch { _ => false }
    loaded += 1
  }
  for restr in detect_intent_restrictions(parsed_req.intents) {
    let _ = staged.add_fact("IntentHasRestriction", [Str(restr)]) catch {
      _ => false
    }
    loaded += 1
  }

  match
    inject_targets_into_engine(
      staged,
      ws_norm,
      ws_real_norm,
      snap,
      parsed_req.raw_targets,
      parsed_req.op_kind,
      parsed_req.intents,
      true,
    ) {
    Ok(n) => loaded += n
    Err(msg) => return Err(msg)
  }

  let collect_us = round2(@bench.monotonic_clock_end(t0))
  Ok({
    staged_engine: staged,
    facts_loaded: loaded,
    snapshot_rev: snap.snapshot_rev,
    snapshot_cache_hit: cache_hit,
    collect_us,
  })
}

///|
const MaxAuditIgnoredPerDir : Int32 = 512

///|
fn is_manifest_file_path(p : String) -> Bool {
  let base = basename_posix(ascii_lower(strip_trailing_slashes(norm_slash(p))))
  base == "moon.pkg" ||
  base == "moon.pkg.json" ||
  base == "moon.mod" ||
  base == "moon.mod.json" ||
  base == ".guard-policy.json" ||
  base == ".guard-release.json"
}

///|
/// Bounded recursive walk inside a git-collapsed ignored directory (`!! dir/`) so
/// `audit_diff` detects malicious symlinks or secrets hidden under `.gitignore` rules.
/// Fail-Closed: charges BOTH files AND subdirectories against per-dir (`512`) and total (`2048`)
/// traversal budgets so an adversarial empty-directory tree cannot bypass truncation caps.
/// Any truncation records `root_ignored_dir` -> `AuditDiffTruncated` -> `DenyReason("audit_diff_truncated")`.
async fn expand_ignored_dir_entries(
  ws_real : String,
  root_ignored_dir : String,
  rel_dir : String,
  out : Array[String],
  dir_budget : Ref[Int32],
  total_budget : Ref[Int32],
  truncated_dirs : Array[String],
) -> Unit {
  if out.length() >= MaxAuditIgnoredEntries ||
    dir_budget.val <= 0 ||
    total_budget.val <= 0 {
    if !truncated_dirs.contains(root_ignored_dir) {
      truncated_dirs.push(root_ignored_dir)
    }
    return
  }
  let clean_dir = strip_trailing_slashes(rel_dir)
  if clean_dir.is_empty() {
    return
  }
  let abs_dir = "\{ws_real}/\{clean_dir}"
  // Check whether the ignored directory path itself is a symlink!
  let dk = @fs.kind(abs_dir, follow_symlink=false) catch { _ => return }
  if dk is SymLink {
    if !out.contains(clean_dir) {
      out.push(clean_dir)
      dir_budget.val -= 1
      total_budget.val -= 1
    }
    return
  }
  guard dk is Directory else { return }
  let dir = @fs.opendir(abs_dir) catch { _ => return }
  let subdirs : Array[String] = []
  let files : Array[String] = []
  let mut hit_cap = false
  while true {
    let entry_opt = dir.next(include_hidden=true, include_special=false) catch {
      _ => break
    }
    match entry_opt {
      None => break
      Some(entry) => {
        if out.length() + files.length() >= MaxAuditIgnoredEntries ||
          dir_budget.val <= 0 ||
          total_budget.val <= 0 {
          hit_cap = true
          break
        }
        // Charge EVERY discovered entry (including subdirectories) against BOTH budgets
        dir_budget.val -= 1
        total_budget.val -= 1
        let name = entry.name
        let child_rel = "\{clean_dir}/\{name}"
        let child_abs = "\{ws_real}/\{child_rel}"
        let ck = @fs.kind(child_abs, follow_symlink=false) catch { _ => continue }
        match ck {
          Directory => subdirs.push(child_rel)
          _ => files.push(child_rel)
        }
      }
    }
  }
  dir.close()
  files.sort()
  for f in files {
    if out.length() >= MaxAuditIgnoredEntries {
      hit_cap = true
      break
    }
    if !out.contains(f) {
      out.push(f)
    }
  }
  subdirs.sort()
  for sub in subdirs {
    if out.length() >= MaxAuditIgnoredEntries ||
      dir_budget.val <= 0 ||
      total_budget.val <= 0 {
      hit_cap = true
      break
    }
    expand_ignored_dir_entries(
      ws_real,
      root_ignored_dir,
      sub,
      out,
      dir_budget,
      total_budget,
      truncated_dirs,
    )
  }
  if hit_cap && !truncated_dirs.contains(root_ignored_dir) {
    truncated_dirs.push(root_ignored_dir)
  }
}

///|
fn status_xy_is_delete(xy : String) -> Bool {
  xy.contains("D")
}

///|
fn validate_git_dir_arg(git_dir_opt : String?) -> Result[String?, String] {
  match git_dir_opt {
    None => Ok(None)
    Some(raw) => {
      for c in raw {
        let code = c.to_int()
        if code == 0 || code < 32 || code == 127 {
          return Err("Invalid git_dir: contains control characters")
        }
      }
      let trimmed = raw.trim().to_owned()
      if trimmed.is_empty() {
        return Err("Invalid git_dir: must be a non-empty directory path")
      }
      if trimmed.has_prefix("-") {
        return Err("Invalid git_dir: path cannot start with '-'")
      }
      Ok(Some(trimmed))
    }
  }
}

///|
priv struct AuditDiffPrepared {
  staged_engine : @latticelog.Engine
  changed_paths : Array[String]
  snapshot_rev : Int64
  snapshot_cache_hit : Bool
  collect_us : Double
}

///|
/// Prepare L3 post-audit (`audit_diff`) evaluation engine.
/// 1. Captures prior cached snapshot (if any) BEFORE force-refreshing, then unions pre-execution
///    `PkgDep`, `PublicReleasePkg`, and `pkg_by_dir` into the evaluation engine.
/// 2. Cold-process manifest recovery & fail-closed defense:
///    - Any deleted manifest (`moon.pkg*`, `moon.mod*`, `.guard-policy.json`, `.guard-release.json`)
///      always emits `ManifestDeleted(path)` -> `DenyReason("deleted_manifest", path)`.
///    - In auto-git mode (or when caller supplies host-trusted `git_dir`), recovers baseline `HEAD`
///      manifests via hardened `git show HEAD:<rel>` and re-resolves the full dependency graph so
///      deleting or emptying `moon.pkg` in a cold process can never sever `transitive_release_impact`.
///    - In cold gitless OverlayFS mode (`changed_paths` without `git_dir` and no cached baseline),
///      any modified manifest emits `UnverifiedManifestChange(path)` -> `DenyReason("unverified_manifest_change", path)`.
/// 3. Tracks deletions per target (`deleted_targets` -> `TargetState(p, "deleted")`) for mixed diffs,
///    renames (`R`), `MD`/`AD`, and OverlayFS whiteouts (missing on disk).
/// 4. Fail-Closed on ignored-directory walk truncation (`AuditDiffTruncated`, counting both files & dirs).
async fn prepare_audit_diff_engine(
  cache : WorkspaceSnapshotCache,
  ws : String,
  changed_paths_opt : Array[String]?,
  git_dir_opt : String?,
  include_ignored~ : Bool = true,
  deny_only~ : Bool = true,
) -> Result[AuditDiffPrepared, String] {
  let t0 = @bench.monotonic_clock_start()
  let trimmed_ws = ws.trim().to_owned()
  if trimmed_ws.is_empty() {
    return Err("workspace_dir must be a non-empty string")
  }
  let valid_git_dir = match validate_git_dir_arg(git_dir_opt) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  match valid_git_dir {
    Some(gd) => {
      let gk = @fs.kind(gd) catch {
        err => return Err("git_dir '\{gd}' is inaccessible: \{err}")
      }
      guard gk is Directory else {
        return Err("git_dir '\{gd}' is not a directory")
      }
    }
    None => ()
  }
  let kind = @fs.kind(trimmed_ws) catch {
    err => return Err("workspace_dir '\{trimmed_ws}' is inaccessible: \{err}")
  }
  guard kind is Directory else {
    return Err("workspace_dir '\{trimmed_ws}' is not a directory")
  }
  let ws_norm = strip_win_extended_prefix(trimmed_ws)
  let ws_real = @fs.realpath(trimmed_ws) catch { _ => trimmed_ws }
  let ws_real_norm = strip_win_extended_prefix(ws_real)

  // Capture prior snapshot BEFORE force-refresh to preserve pre-container dependency & release graph
  let prev_snap_opt = cache.peek(ws_real_norm)

  // Always force-refresh manifest snapshot on L3 post-audit
  let (snap, cache_hit) = cache.get_or_refresh(
    ws_real_norm,
    refresh_mode="force",
  )
  let base_eng = match snap.snapshot_engine {
    Some(e) => e
    None => {
      let detail = snap.snapshot_error.unwrap_or("snapshot engine unavailable")
      return Err("Workspace snapshot fail-closed: \{detail}")
    }
  }

  let changed_paths : Array[String] = []
  let deleted_targets : Map[String, Bool] = Map([])
  let newly_added_targets : Map[String, Bool] = Map([])
  let truncated_dirs : Array[String] = []
  let mut saw_non_delete = false
  let mut saw_delete = false

  match changed_paths_opt {
    Some(provided) => {
      for p in provided {
        if p.trim().to_owned().is_empty() {
          return Err("audit_diff 'changed_paths' entries must be non-empty strings")
        }
        if !changed_paths.contains(p) {
          changed_paths.push(p)
        }
        // Detect OverlayFS deletion / whiteout (path missing on disk in staged workspace)
        let (np, init_out, _) = normalize_path_against_ws(p, ws_norm, ws_real_norm)
        if !init_out {
          let exists_on_disk : Bool = try {
            let _ = @fs.kind("\{ws_real_norm}/\{np}", follow_symlink=false)
            true
          } catch {
            _ => false
          }
          if !exists_on_disk {
            deleted_targets[np] = true
            deleted_targets[p] = true
            saw_delete = true
          } else {
            saw_non_delete = true
          }
        } else {
          saw_non_delete = true
        }
      }
    }
    None => {
      let git_args : Array[String] = ["status", "--porcelain=v1", "-z", "-uall"]
      if include_ignored {
        git_args.push("--ignored=matching")
      }
      let (st_code, st_bytes) = run_git_ro_bytes(
        ws_real_norm,
        git_args,
        git_dir=valid_git_dir,
      )
      if st_code == -1 {
        return Err(
          "Unable to spawn read-only git in '\{trimmed_ws}' (sandbox restricted or git unavailable); pass explicit changed_paths from host/OverlayFS instead.",
        )
      }
      if st_code != 0 {
        return Err(
          "git status failed in '\{trimmed_ws}' (exit=\{st_code}); pass explicit changed_paths or valid git_dir.",
        )
      }
      let entries = parse_status_porcelain_z(st_bytes)
      let total_ignored_budget : Ref[Int32] = { val: MaxAuditIgnoredEntries }
      for entry in entries {
        let xy = entry.0
        let p = entry.1
        if xy == "!!" && p.has_suffix("/") {
          let root_dir = strip_trailing_slashes(p)
          let budget : Ref[Int32] = { val: MaxAuditIgnoredPerDir }
          expand_ignored_dir_entries(
            ws_real_norm,
            root_dir,
            root_dir,
            changed_paths,
            budget,
            total_ignored_budget,
            truncated_dirs,
          )
          saw_non_delete = true
        } else {
          if !p.is_empty() && !changed_paths.contains(p) {
            changed_paths.push(p)
          }
          if xy == "??" || xy == "A " || xy == " A" {
            newly_added_targets[p] = true
          }
          if status_xy_is_delete(xy) {
            deleted_targets[p] = true
            saw_delete = true
          } else {
            saw_non_delete = true
          }
          match entry.2 {
            Some(orig) if !orig.is_empty() => {
              if !changed_paths.contains(orig) {
                changed_paths.push(orig)
              }
              // Rename (`R`) removes `orig` from its original package!
              if xy.contains("R") {
                deleted_targets[orig] = true
                saw_delete = true
              }
            }
            _ => ()
          }
        }
      }
    }
  }

  changed_paths.sort()
  truncated_dirs.sort()
  let staged = base_eng.fork() catch {
    err => return Err(format_datalog_error(err))
  }
  let mode_str = if deny_only { "deny_only" } else { "with_repo_allow" }
  let _ = staged.add_fact("PolicyMode", [Str(mode_str)]) catch { _ => false }

  // Union pre-execution snapshot facts (if cached) so container-side deletion/emptying
  // of `moon.pkg` or `.guard-policy.json` cannot erase blast-radius edges during audit_diff!
  let merged_pkg_by_dir : Map[String, String] = Map([])
  for k, v in snap.pkg_by_dir {
    merged_pkg_by_dir[k] = v
  }
  match prev_snap_opt {
    Some(prev) => {
      for edge in prev.all_pkg_deps {
        let _ = staged.add_fact("PkgDep", [Str(edge.0), Str(edge.1)]) catch {
          _ => false
        }
      }
      for rpkg in prev.release_pkgs {
        let _ = staged.add_fact("PublicReleasePkg", [Str(rpkg)]) catch {
          _ => false
        }
      }
      for k, v in prev.pkg_by_dir {
        if merged_pkg_by_dir.get(k) is None {
          merged_pkg_by_dir[k] = v
        }
      }
    }
    None => ()
  }

  // Cold-process L3 manifest protection & read-only HEAD recovery:
  // Defends against container deleting or emptying `moon.pkg*` / `moon.mod*` / `.guard-*.json`
  // even when `audit_diff` runs in a fresh cold process with `prev_snap_opt == None`.
  let changed_manifests : Array[(String, Bool)] = []
  let seen_changed_mf : Map[String, Bool] = Map([])
  for cp in changed_paths {
    let (np, init_out, trav) = normalize_path_against_ws(
      cp,
      ws_norm,
      ws_real_norm,
    )
    if !init_out &&
      !trav &&
      validate_user_input_path(cp) is None &&
      is_manifest_file_path(np) &&
      !seen_changed_mf.contains(np) {
      seen_changed_mf[np] = true
      let is_del = deleted_targets.get(np) is Some(true) ||
        deleted_targets.get(cp) is Some(true)
      changed_manifests.push((np, is_del))
    }
  }
  if !changed_manifests.is_empty() {
    let can_use_head_git = changed_paths_opt is None || valid_git_dir is Some(_)
    let merged_modules : Array[(String, String)] = []
    let merged_existing_pkgs : Map[String, Bool] = Map([])
    let merged_pkg_imports : Array[(String, Array[String])] = []
    for _, rec in snap.manifest_records {
      match rec.parsed {
        ModOk(m) => merged_modules.push((rec.rel_dir, m))
        PkgOk(pkg_name, raw_imports) => {
          merged_existing_pkgs[pkg_name] = true
          merged_pkg_imports.push((pkg_name, raw_imports))
        }
        _ => ()
      }
    }
    for _, pkg_name in merged_pkg_by_dir {
      merged_existing_pkgs[pkg_name] = true
    }

    let mut recovered_any_head = false
    for pair in changed_manifests {
      let mf_rel = pair.0
      let is_del = pair.1
      if is_del {
        let _ = staged.add_fact("ManifestDeleted", [Str(mf_rel)]) catch {
          _ => false
        }
      }
      let base = basename_posix(ascii_lower(mf_rel))
      let d_raw = dirname_posix(mf_rel)
      let rel_dir = if d_raw == "." { "" } else { d_raw }
      if can_use_head_git {
        let (code, txt) = run_git_ro(
          ws_real_norm,
          ["show", "HEAD:\{mf_rel}"],
          git_dir=valid_git_dir,
        )
        if code == 0 {
          recovered_any_head = true
          if base == ".guard-policy.json" || base == ".guard-release.json" {
            match parse_guard_policy_strict(txt) {
              Ok((_, rp)) =>
                for rpkg in rp {
                  let _ = staged.add_fact("PublicReleasePkg", [Str(rpkg)]) catch {
                    _ => false
                  }
                }
              Err(_) => ()
            }
          } else if base == "moon.mod" || base == "moon.mod.json" {
            match parse_moon_mod_strict(txt, base == "moon.mod.json") {
              Ok(mod_name) => merged_modules.push((rel_dir, mod_name))
              Err(_) => ()
            }
          } else if base == "moon.pkg" || base == "moon.pkg.json" {
            let pkg_name = if rel_dir.is_empty() { "root" } else { rel_dir }
            merged_pkg_by_dir[rel_dir] = pkg_name
            merged_existing_pkgs[pkg_name] = true
            match parse_moon_pkg_strict(txt, base == "moon.pkg.json") {
              Ok(raw_imports) =>
                merged_pkg_imports.push((pkg_name, raw_imports))
              Err(_) => ()
            }
          }
        } else if !is_del &&
          prev_snap_opt is None &&
          !(newly_added_targets.get(mf_rel) is Some(true)) {
          let _ = staged.add_fact("UnverifiedManifestChange", [Str(mf_rel)]) catch {
            _ => false
          }
        }
      } else if !is_del && prev_snap_opt is None {
        let _ = staged.add_fact("UnverifiedManifestChange", [Str(mf_rel)]) catch {
          _ => false
        }
      }
    }
    if recovered_any_head {
      // Re-resolve ALL packages against merged `(modules, existing_pkgs)` so upstream packages
      // importing a deleted `mid` package ALSO recover their `PkgDep(upstream, mid)` edges!
      for entry in merged_pkg_imports {
        let pkg_name = entry.0
        let raw_imports = entry.1
        let resolved = resolve_raw_imports_to_deps(
          pkg_name,
          raw_imports,
          merged_modules,
          merged_existing_pkgs,
        )
        for dep in resolved {
          let _ = staged.add_fact("PkgDep", [Str(pkg_name), Str(dep)]) catch {
            _ => false
          }
        }
      }
    }
  }

  for td in truncated_dirs {
    let _ = staged.add_fact("AuditDiffTruncated", [Str(td)]) catch { _ => false }
  }

  let op_kind = if saw_delete && !saw_non_delete { "delete" } else { "write" }
  let detail = if snap.corrupt_manifests.is_empty() {
    "audit_diff (\{changed_paths.length()} changed path(s))"
  } else {
    "audit_diff (\{changed_paths.length()} changed path(s), \{snap.corrupt_manifests.length()} corrupt manifest(s))"
  }
  let _ = staged.add_fact("Request", [
    Str("audit_diff"),
    Str(detail),
    Str(op_kind),
  ]) catch {
    _ => false
  }

  if changed_paths.is_empty() && truncated_dirs.is_empty() {
    let _ = staged.add_fact("CleanDiff", []) catch { _ => false }
  } else if !changed_paths.is_empty() {
    // Do NOT invoke per-file git status inside audit_diff (changed paths already known,
    // and caller may have passed OverlayFS changed_paths without git!)
    match
      inject_targets_into_engine(
        staged,
        ws_norm,
        ws_real_norm,
        snap,
        changed_paths,
        op_kind,
        [],
        false,
        pkg_by_dir_override=Some(merged_pkg_by_dir),
        deleted_targets=Some(deleted_targets),
      ) {
      Ok(_) => ()
      Err(msg) => return Err(msg)
    }
  }

  let collect_us = round2(@bench.monotonic_clock_end(t0))
  Ok({
    staged_engine: staged,
    changed_paths,
    snapshot_rev: snap.snapshot_rev,
    snapshot_cache_hit: cache_hit,
    collect_us,
  })
}

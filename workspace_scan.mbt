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
fn split_parent_and_leaf(
  p : String,
  preserve_backslash~ : Bool = false,
) -> (String, String)? {
  let clean = strip_trailing_slashes(
    if preserve_backslash { p } else { norm_slash(p) },
  )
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
fn join_canonical_tail(
  base : String,
  tail_rev : Array[String],
  preserve_backslash~ : Bool = false,
) -> String {
  let clean_base = if preserve_backslash {
    strip_trailing_slashes(base)
  } else {
    strip_win_extended_prefix(base)
  }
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
async fn resolve_canonical_path(
  abs_path : String,
  preserve_backslash~ : Bool = false,
) -> String? {
  let mut cur = if preserve_backslash {
    abs_path
  } else {
    strip_win_extended_prefix(abs_path)
  }
  let tail : Array[String] = []
  for _step = 0; _step < 64; _step = _step + 1 {
    let rp = @fs.realpath(cur) catch { _ => "" }
    if !rp.is_empty() {
      return Some(join_canonical_tail(rp, tail, preserve_backslash~))
    }
    match split_parent_and_leaf(cur, preserve_backslash~) {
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
  if base == ".env" ||
    base.has_prefix(".env.") ||
    base == ".npmrc" ||
    base == ".pypirc" ||
    base == ".netrc" ||
    base == ".pgpass" ||
    base == ".git-credentials" ||
    base == ".yarnrc.yml" ||
    base == "auth.toml" {
    return true
  }
  if base == "id_rsa" ||
    base == "id_rsa.pub" ||
    base == "id_ed25519" ||
    base == "id_ed25519.pub" ||
    base == "id_ecdsa" ||
    base == "id_ecdsa.pub" ||
    base == "id_dsa" ||
    base == "id_dsa.pub" {
    return true
  }
  if low.has_suffix(".pem") ||
    low.has_suffix(".key") ||
    low.has_suffix(".p12") ||
    low.has_suffix(".pfx") ||
    low.has_suffix(".jks") {
    return true
  }
  if low == ".aws/credentials" ||
    low.has_suffix("/.aws/credentials") ||
    low == ".cargo/credentials" ||
    low.has_suffix("/.cargo/credentials") ||
    low == ".cargo/credentials.toml" ||
    low.has_suffix("/.cargo/credentials.toml") ||
    low == ".kube/config" ||
    low.has_suffix("/.kube/config") ||
    low == ".docker/config.json" ||
    low.has_suffix("/.docker/config.json") {
    return true
  }
  low == "secrets" ||
  low.has_prefix("secrets/") ||
  low.contains("/secrets/") ||
  low.has_suffix("/secrets") ||
  low == ".ssh" ||
  low.has_prefix(".ssh/") ||
  low.contains("/.ssh/") ||
  low.has_suffix("/.ssh")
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
  base == "package.json" ||
  base == "pnpm-workspace.yaml" ||
  base == "cargo.toml" ||
  base == "pyproject.toml" ||
  base == "go.mod" ||
  base == "go.work" ||
  base == "dockerfile" ||
  base.has_prefix("dockerfile.") ||
  base.has_suffix(".dockerfile") ||
  base == ".gitlab-ci.yml" ||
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
fn is_ascii_alpha(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

///|
fn is_ascii_digit(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
fn is_redir_token(tok : String) -> Bool {
  tok == ">" ||
  tok == ">>" ||
  tok == "<" ||
  tok == "<<" ||
  tok == "1>" ||
  tok == "1>>" ||
  tok == "2>" ||
  tok == "2>>" ||
  tok == "&>" ||
  tok == ">&"
}

///|
fn is_output_redir_token(tok : String) -> Bool {
  tok == ">" ||
  tok == ">>" ||
  tok == "1>" ||
  tok == "1>>" ||
  tok == "2>" ||
  tok == "2>>" ||
  tok == "&>" ||
  tok == ">&"
}

///|
/// Detect fd-duplication / close tokens (`2>&1`, `1>&2`, `>&1`, `>&2`, `2>&-`, `1>&-`, `0>&-`)
/// at `chars[i..]`. Returns the number of chars consumed if matched, or `0`.
fn match_fd_dup_at(chars : Array[Char], i : Int, buf_empty : Bool) -> Int {
  let n = chars.length()
  // Pattern 1: `[012]>&[012-]` (4 chars) when buffer is empty
  if buf_empty &&
    i + 3 < n &&
    (chars[i] == '0' || chars[i] == '1' || chars[i] == '2') &&
    chars[i + 1] == '>' &&
    chars[i + 2] == '&' &&
    (
      chars[i + 3] == '0' ||
      chars[i + 3] == '1' ||
      chars[i + 3] == '2' ||
      chars[i + 3] == '-'
    ) {
    if i + 4 == n ||
      chars[i + 4] == ' ' ||
      chars[i + 4] == '\t' ||
      chars[i + 4] == ';' ||
      chars[i + 4] == '|' ||
      chars[i + 4] == '&' ||
      chars[i + 4] == '\n' ||
      chars[i + 4] == '\r' ||
      chars[i + 4] == ')' ||
      chars[i + 4] == '}' {
      return 4
    }
  }
  // Pattern 2: `>&[012-]` (3 chars)
  if i + 2 < n &&
    chars[i] == '>' &&
    chars[i + 1] == '&' &&
    (
      chars[i + 2] == '0' ||
      chars[i + 2] == '1' ||
      chars[i + 2] == '2' ||
      chars[i + 2] == '-'
    ) {
    if i + 3 == n ||
      chars[i + 3] == ' ' ||
      chars[i + 3] == '\t' ||
      chars[i + 3] == ';' ||
      chars[i + 3] == '|' ||
      chars[i + 3] == '&' ||
      chars[i + 3] == '\n' ||
      chars[i + 3] == '\r' ||
      chars[i + 3] == ')' ||
      chars[i + 3] == '}' {
      return 3
    }
  }
  0
}

///|
/// Scan balanced `(...)` starting at `chars[open_idx] == '('`.
/// Returns `(inner_text, next_idx_after_close)`.
fn scan_balanced_parens(chars : Array[Char], open_idx : Int) -> (String, Int) {
  let n = chars.length()
  let sb = StringBuilder()
  let mut depth = 1
  let mut i = open_idx + 1
  let mut in_sq = false
  let mut in_dq = false
  while i < n && depth > 0 {
    let c = chars[i]
    if in_sq {
      if c == '\'' {
        in_sq = false
      }
      sb.write_char(c)
      i += 1
      continue
    }
    if in_dq {
      if c == '\\' && i + 1 < n {
        sb.write_char(c)
        sb.write_char(chars[i + 1])
        i += 2
        continue
      }
      if c == '"' {
        in_dq = false
      }
      sb.write_char(c)
      i += 1
      continue
    }
    if c == '\'' {
      in_sq = true
      sb.write_char(c)
    } else if c == '"' {
      in_dq = true
      sb.write_char(c)
    } else if c == '(' {
      depth += 1
      sb.write_char(c)
    } else if c == ')' {
      depth -= 1
      if depth > 0 {
        sb.write_char(c)
      }
    } else {
      sb.write_char(c)
    }
    i += 1
  }
  (sb.to_string(), i)
}

fn hex_val_char(c : Char) -> Int {
  if c >= '0' && c <= '9' {
    c.to_int() - '0'.to_int()
  } else if c >= 'a' && c <= 'f' {
    10 + (c.to_int() - 'a'.to_int())
  } else if c >= 'A' && c <= 'F' {
    10 + (c.to_int() - 'A'.to_int())
  } else {
    -1
  }
}

///|
/// Remove POSIX single-backslash escaping (`r\m` -> `rm`, `.e\nv` -> `.env`, `a\\b` -> `a\b`).
fn strip_posix_backslashes(s : String) -> String {
  if !s.contains("\\") {
    return s
  }
  let sb = StringBuilder(capacity=s.length())
  let chars = s.to_array()
  let n = chars.length()
  let mut i = 0
  while i < n {
    if chars[i] == '\\' && i + 1 < n {
      sb.write_char(chars[i + 1])
      i += 2
    } else {
      sb.write_char(chars[i])
      i += 1
    }
  }
  sb.to_string()
}

///|
fn is_shell_delim_or_ws(c : Char) -> Bool {
  c == ' ' ||
  c == '\t' ||
  c == '\n' ||
  c == '\r' ||
  c == ';' ||
  c == '&' ||
  c == '|' ||
  c == '<' ||
  c == '>'
}

///|
/// Split a shell/PowerShell/CMD string into segments separated by unquoted
/// `&&`, `||`, `&`, `;`, `|`, standalone `{`/`}`, `\n`, `\r`, keeping track of whether each
/// segment was piped (`|`) from the previous segment, handling fd-duplications
/// (`2>&1`, `>&2`), separating unquoted redirection operators (`<`, `>`, `>>`,
/// `1>`, `2>`, etc.), handling ANSI-C/locale quoting (`$'...'`, `$"..."`),
/// preserving `{}` and `\;` for `find -exec`, and recursively extracting
/// command/process substitutions (`$(...)`, `` `...` ``, `<(...)`, `>(...)`,
/// including inside `"..."`).
/// Returns `(segments, has_parse_anomaly)`.
fn split_shell_segments_once(
  cmd : String,
  ignore_quotes~ : Bool = false,
  single_quotes_disabled~ : Bool = false,
  depth~ : Int = 0,
) -> (Array[(Array[String], Bool)], Bool) {
  let segs : Array[(Array[String], Bool)] = []
  let embedded : Array[String] = []
  let mut cur_tokens : Array[String] = []
  let mut piped_from_prev = false
  let mut has_anomaly = false
  let buf = StringBuilder()
  let mut in_single = false
  let mut in_double = false
  let chars = cmd.to_array()
  let n = chars.length()

  fn flush_tok() -> Unit {
    let raw = buf.to_string()
    buf.reset()
    let trimmed = raw.trim().to_owned()
    if trimmed == "\\;" || trimmed == ";" || trimmed == "{}" {
      cur_tokens.push(trimmed)
      return
    }
    // Keep trailing `.` and `:` intact so `secrets/.env.` and `secrets/.env::$DATA` are caught!
    let tok = trimmed
      .trim_start(chars="(\"'[`{")
      .trim_end(chars=")\"',;]`}")
      .to_owned()
    if !tok.is_empty() {
      cur_tokens.push(tok)
    }
  }

  fn finish_seg(next_piped : Bool) -> Unit {
    flush_tok()
    if !cur_tokens.is_empty() {
      segs.push((cur_tokens, piped_from_prev))
      cur_tokens = []
    }
    piped_from_prev = next_piped
  }

  let mut i = 0
  while i < n {
    let c = chars[i]
    if !ignore_quotes && !single_quotes_disabled && in_single {
      if c == '\'' {
        in_single = false
      } else {
        buf.write_char(c)
      }
      i += 1
      continue
    }
    if !ignore_quotes && in_double {
      if c == '\\' && i + 1 < n && (chars[i + 1] == '"' || chars[i + 1] == '\\') {
        buf.write_char(chars[i + 1])
        i += 2
        continue
      }
      if c == '$' && i + 1 < n && chars[i + 1] == '(' {
        has_anomaly = true
        let (inner, next_i) = scan_balanced_parens(chars, i + 1)
        if !inner.trim().to_owned().is_empty() {
          embedded.push(inner)
        }
        i = next_i
        continue
      }
      if c == '`' {
        has_anomaly = true
        let sb = StringBuilder()
        let mut k = i + 1
        while k < n && chars[k] != '`' {
          sb.write_char(chars[k])
          k += 1
        }
        let inner = sb.to_string()
        if !inner.trim().to_owned().is_empty() {
          embedded.push(inner)
        }
        i = if k < n { k + 1 } else { k }
        continue
      }
      if c == '"' {
        in_double = false
      } else {
        buf.write_char(c)
      }
      i += 1
      continue
    }
    // POSIX ANSI-C quoting `$'...'` and locale quoting `$"..."`
    if !ignore_quotes && c == '$' && i + 1 < n {
      if !single_quotes_disabled && chars[i + 1] == '\'' {
        let mut k = i + 2
        let mut closed = false
        while k < n {
          let ch = chars[k]
          if ch == '\'' {
            closed = true
            k += 1
            break
          }
          if ch == '\\' && k + 1 < n {
            has_anomaly = true
            let esc = chars[k + 1]
            if esc == 'x' && k + 3 < n {
              let h1 = hex_val_char(chars[k + 2])
              let h2 = hex_val_char(chars[k + 3])
              if h1 >= 0 && h2 >= 0 {
                let code = h1 * 16 + h2
                if code >= 32 && code < 127 {
                  buf.write_char(code.unsafe_to_char())
                }
                k += 4
                continue
              }
            } else if esc >= '0' && esc <= '7' {
              let mut val = esc.to_int() - '0'.to_int()
              let mut step = 2
              if k + 2 < n && chars[k + 2] >= '0' && chars[k + 2] <= '7' {
                val = val * 8 + (chars[k + 2].to_int() - '0'.to_int())
                step = 3
                if k + 3 < n && chars[k + 3] >= '0' && chars[k + 3] <= '7' {
                  val = val * 8 + (chars[k + 3].to_int() - '0'.to_int())
                  step = 4
                }
              }
              if val >= 32 && val < 127 {
                buf.write_char(val.unsafe_to_char())
              }
              k += step
              continue
            }
            buf.write_char(esc)
            k += 2
            continue
          }
          buf.write_char(ch)
          k += 1
        }
        if !closed {
          in_single = true
        }
        i = k
        continue
      }
      if chars[i + 1] == '"' {
        in_double = true
        i += 2
        continue
      }
    }
    if !ignore_quotes && !single_quotes_disabled && c == '\'' {
      in_single = true
      i += 1
      continue
    }
    if !ignore_quotes && c == '"' {
      in_double = true
      i += 1
      continue
    }
    // Command substitution `$(...)` and backticks `` `...` ``
    if c == '$' && i + 1 < n && chars[i + 1] == '(' {
      has_anomaly = true
      flush_tok()
      let (inner, next_i) = scan_balanced_parens(chars, i + 1)
      if !inner.trim().to_owned().is_empty() {
        embedded.push(inner)
      }
      i = next_i
      continue
    }
    if c == '`' {
      has_anomaly = true
      flush_tok()
      let sb = StringBuilder()
      let mut k = i + 1
      while k < n && chars[k] != '`' {
        sb.write_char(chars[k])
        k += 1
      }
      let inner = sb.to_string()
      if !inner.trim().to_owned().is_empty() {
        embedded.push(inner)
      }
      i = if k < n { k + 1 } else { k }
      continue
    }
    // Process substitution `<(...)` / `>(...)`
    if (c == '<' || c == '>') && i + 1 < n && chars[i + 1] == '(' {
      has_anomaly = true
      flush_tok()
      let (inner, next_i) = scan_balanced_parens(chars, i + 1)
      if !inner.trim().to_owned().is_empty() {
        embedded.push(inner)
      }
      i = next_i
      continue
    }
    // Preserve `\;` (escaped semicolon, e.g. `find ... -exec ... \;`) without splitting segment
    if c == '\\' &&
      i + 1 < n &&
      chars[i + 1] == ';' &&
      (i == 0 || chars[i - 1] != '\\') {
      buf.write_char('\\')
      buf.write_char(';')
      i += 2
      continue
    }
    if c == ' ' || c == '\t' {
      flush_tok()
      i += 1
      continue
    }
    if c == '\n' || c == '\r' || c == ';' {
      finish_seg(false)
      i += 1
      continue
    }
    // Standalone `{` / `}` command-group delimiters only (preserve `{}` for `find -exec` and brace expansions)
    if c == '{' {
      if i + 1 < n && chars[i + 1] == '}' {
        buf.write_char('{')
        buf.write_char('}')
        i += 2
        continue
      }
      if buf.is_empty() && (i + 1 >= n || is_shell_delim_or_ws(chars[i + 1])) {
        finish_seg(false)
        i += 1
        continue
      }
    }
    if c == '}' &&
      buf.is_empty() &&
      (i + 1 >= n || is_shell_delim_or_ws(chars[i + 1])) {
      finish_seg(false)
      i += 1
      continue
    }
    // Check fd-duplication (`2>&1`, `1>&2`, `>&2`, `2>&-`) BEFORE `&` / `>` handling!
    let fd_len = match_fd_dup_at(chars, i, buf.is_empty())
    if fd_len > 0 {
      flush_tok()
      i += fd_len
      continue
    }
    if c == '&' {
      if i + 1 < n && chars[i + 1] == '&' {
        finish_seg(false)
        i += 2
      } else if i + 1 < n && chars[i + 1] == '>' {
        flush_tok()
        cur_tokens.push("&>")
        i += 2
      } else {
        // Single `&` is BOTH POSIX background separator AND Windows CMD unconditional separator!
        finish_seg(false)
        i += 1
      }
      continue
    }
    if c == '|' {
      if i + 1 < n && chars[i + 1] == '|' {
        finish_seg(false)
        i += 2
      } else {
        finish_seg(true)
        i += 1
      }
      continue
    }
    // Redirection operators (`2>>`, `1>>`, `2>`, `1>`, `>&`, `>>`, `<<`, `>`, `<`)
    if (c == '1' || c == '2') &&
      buf.is_empty() &&
      i + 1 < n &&
      chars[i + 1] == '>' {
      if i + 2 < n && chars[i + 2] == '>' {
        cur_tokens.push("\{c}>>")
        i += 3
      } else {
        cur_tokens.push("\{c}>")
        i += 2
      }
      continue
    }
    if c == '>' {
      flush_tok()
      if i + 1 < n && chars[i + 1] == '>' {
        cur_tokens.push(">>")
        i += 2
      } else if i + 1 < n && chars[i + 1] == '&' {
        cur_tokens.push(">&")
        i += 2
      } else {
        cur_tokens.push(">")
        i += 1
      }
      continue
    }
    if c == '<' {
      flush_tok()
      if i + 1 < n && chars[i + 1] == '<' {
        cur_tokens.push("<<")
        i += 2
      } else {
        cur_tokens.push("<")
        i += 1
      }
      continue
    }
    buf.write_char(c)
    i += 1
  }
  finish_seg(false)
  if !ignore_quotes && (in_single || in_double) {
    has_anomaly = true
    // Re-tokenize ignoring unbalanced quotes so Windows CMD literal `'` or unmatched quotes
    // can never swallow subsequent `||` / `&&` / `;` / destructive commands!
    if depth < 4 {
      let (fb_segs, _) = split_shell_segments_once(
        cmd,
        ignore_quotes=true,
        single_quotes_disabled~,
        depth=depth + 1,
      )
      for s in fb_segs {
        segs.push(s)
      }
    }
  }
  if depth < 4 {
    for sub in embedded {
      let (sub_segs, sub_anom) = split_shell_segments_once(
        sub,
        ignore_quotes=false,
        single_quotes_disabled~,
        depth=depth + 1,
      )
      if sub_anom {
        has_anomaly = true
      }
      for s in sub_segs {
        segs.push(s)
      }
    }
  }
  (segs, has_anomaly)
}

///|
/// Env assignment `NAME=VALUE` where LHS strictly before `=` matches `[A-Za-z_][A-Za-z0-9_]*`.
/// Allows `/` and `\` in RHS value (fixes `X=a/cat rm -rf ...`).
fn is_env_assignment_tok(tok : String) -> Bool {
  let chars = tok.to_array()
  if chars.is_empty() {
    return false
  }
  let c0 = chars[0]
  if !(is_ascii_alpha(c0) || c0 == '_') {
    return false
  }
  for i = 1; i < chars.length(); i = i + 1 {
    let c = chars[i]
    if c == '=' {
      return true
    }
    if !(is_ascii_alpha(c) || is_ascii_digit(c) || c == '_') {
      return false
    }
  }
  false
}

///|
/// Returns true ONLY when `raw_tok` is a bare PATH verb (no `/` or `\`) OR points
/// directly to a binary inside an explicit trusted system binary directory with no `..`.
fn is_trusted_system_bin_path(raw_tok : String) -> Bool {
  if raw_tok.is_empty() {
    return false
  }
  let norm = ascii_lower(norm_slash(raw_tok))
  if !norm.contains("/") {
    return true
  }
  if norm.contains("..") {
    return false
  }
  for prefix in [
    "/bin/", "/usr/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/",
    "c:/windows/system32/", "c:/windows/syswow64/",
  ] {
    if norm.has_prefix(prefix) {
      let rest = norm[prefix.length():].to_owned()
      return !rest.is_empty() && !rest.contains("/")
    }
  }
  false
}

///|
fn is_wrapper_prefix_verb(v : String) -> Bool {
  v == "sudo" ||
  v == "doas" ||
  v == "env" ||
  v == "nice" ||
  v == "timeout" ||
  v == "stdbuf" ||
  v == "exec" ||
  v == "xargs" ||
  v == "nohup" ||
  v == "command" ||
  v == "time"
}

///|
fn is_powershell_verb(v : String) -> Bool {
  v == "pwsh" || v == "pwsh.exe" || v == "powershell" || v == "powershell.exe"
}

///|
fn is_ps_encoded_flag(tok : String) -> Bool {
  let fj = ascii_lower(tok)
  fj == "-e" ||
  fj == "-en" ||
  fj == "-enc" ||
  fj == "-enco" ||
  fj == "-encod" ||
  fj == "-encode" ||
  fj == "-encoded" ||
  fj == "-encodedc" ||
  fj == "-encodedco" ||
  fj == "-encodedcom" ||
  fj == "-encodedcomm" ||
  fj == "-encodedcomma" ||
  fj == "-encodedcomman" ||
  fj == "-encodedcommand" ||
  fj == "-ec"
}

///|
fn is_ps_command_flag(tok : String) -> Bool {
  let fj = ascii_lower(tok)
  fj == "-c" ||
  fj == "-co" ||
  fj == "-com" ||
  fj == "-comm" ||
  fj == "-comma" ||
  fj == "-comman" ||
  fj == "-command"
}

///|
fn is_ps_value_flag(tok : String) -> Bool {
  let fj = ascii_lower(tok)
  if fj.contains(":") {
    return false
  }
  fj == "-executionpolicy" ||
  fj == "-ep" ||
  fj == "-ex" ||
  fj == "-windowstyle" ||
  fj == "-w" ||
  fj == "-window" ||
  fj == "-inputformat" ||
  fj == "-if" ||
  fj == "-outputformat" ||
  fj == "-of" ||
  fj == "-workingdirectory" ||
  fj == "-wd" ||
  fj == "-configurationname" ||
  fj == "-settingsfile" ||
  fj == "-version" ||
  fj == "-v"
}

///|
/// Resolve a shell command verb token, also recognizing POSIX backslash-escaped verbs
/// like `r\m`, `su\do`, `s\h` without misreading trusted Windows paths.
fn resolve_shell_verb(raw_tok : String) -> String {
  let v_norm = basename_posix(ascii_lower(norm_slash(raw_tok)))
  if raw_tok.contains("\\") && !is_trusted_system_bin_path(raw_tok) {
    let v_unesc = basename_posix(
      ascii_lower(norm_slash(strip_posix_backslashes(raw_tok))),
    )
    if is_standard_known_verb(v_unesc) || is_wrapper_prefix_verb(v_unesc) {
      return v_unesc
    }
  }
  v_norm
}

///|
/// Unwrap leading redirection pairs (`<file cmd`), env assignments (`X=1 cmd`),
/// and wrapper verbs (`env`, `nohup`, `command`, `time`, `nice`, `exec`, `timeout`,
/// `stdbuf`, `xargs`, `sudo`, `doas`). Returns `(start_idx, saw_sudo)`.
fn unwrap_segment_prefix(toks : Array[String]) -> (Int, Bool) {
  let n = toks.length()
  let mut i = 0
  let mut saw_sudo = false
  while i < n {
    let t = toks[i]
    if is_redir_token(t) {
      i += if i + 1 < n { 2 } else { 1 }
      continue
    }
    if is_env_assignment_tok(t) {
      i += 1
      continue
    }
    let v = resolve_shell_verb(t)
    if v == "sudo" || v == "doas" {
      saw_sudo = true
      i += 1
      while i < n && toks[i].has_prefix("-") {
        let fl = toks[i]
        i += 1
        if (
            fl == "-u" ||
            fl == "-g" ||
            fl == "-p" ||
            fl == "-C" ||
            fl == "-h" ||
            fl == "-r" ||
            fl == "-t"
          ) &&
          i < n {
          i += 1
        }
      }
      continue
    }
    // Only unwrap non-sudo wrapper prefixes when invoked as trusted/bare (or POSIX-escaped bare) verb,
    // never silently unwrap arbitrary paths like `../evil/env` or `sub\env cat README.md`.
    let trusted_or_escaped_bare = is_trusted_system_bin_path(t) ||
      is_wrapper_prefix_verb(ascii_lower(strip_posix_backslashes(t)))
    if !trusted_or_escaped_bare {
      break
    }
    if v == "env" {
      i += 1
      while i < n && (toks[i].has_prefix("-") || is_env_assignment_tok(toks[i])) {
        let fl = toks[i]
        i += 1
        if (fl == "-u" || fl == "-C" || fl == "-S" || fl == "--unset" || fl == "--chdir") &&
          i < n {
          i += 1
        }
      }
      continue
    }
    if v == "nice" {
      i += 1
      while i < n && toks[i].has_prefix("-") {
        let fl = toks[i]
        i += 1
        if (fl == "-n" || fl == "--adjustment") && i < n {
          i += 1
        }
      }
      continue
    }
    if v == "timeout" {
      i += 1
      while i < n && toks[i].has_prefix("-") {
        let fl = toks[i]
        i += 1
        if (fl == "-s" || fl == "-k" || fl == "--signal" || fl == "--kill-after") &&
          i < n {
          i += 1
        }
      }
      if i < n {
        // Skip duration argument (e.g. `10`, `5s`)
        i += 1
      }
      continue
    }
    if v == "stdbuf" {
      i += 1
      while i < n && toks[i].has_prefix("-") {
        let fl = toks[i]
        i += 1
        if (fl == "-i" || fl == "-o" || fl == "-e") && i < n {
          i += 1
        }
      }
      continue
    }
    if v == "exec" {
      i += 1
      while i < n && toks[i].has_prefix("-") {
        let fl = toks[i]
        i += 1
        if fl == "-a" && i < n {
          i += 1
        }
      }
      continue
    }
    if v == "xargs" {
      i += 1
      while i < n && toks[i].has_prefix("-") {
        let fl = toks[i]
        i += 1
        if (
            fl == "-I" ||
            fl == "-n" ||
            fl == "-L" ||
            fl == "-P" ||
            fl == "-d" ||
            fl == "-a" ||
            fl == "-E"
          ) &&
          i < n {
          i += 1
        }
      }
      continue
    }
    if v == "nohup" || v == "command" || v == "time" {
      i += 1
      while i < n && toks[i].has_prefix("-") {
        i += 1
      }
      continue
    }
    break
  }
  (i, saw_sudo)
}

///|
/// Split shell segments and unwrap up to 4 levels of nested shell wrappers
/// (`cmd /d /c ...`, `sh -e -c "..."`, `bash -o pipefail -c "..."`,
/// `powershell -ExecutionPolicy Bypass -Command "..."`,
/// including prefixed wrappers like `env sh -c "..."` and `sudo bash -c "..."`).
fn split_shell_segments(cmd : String) -> (Array[(Array[String], Bool)], Bool) {
  let (init_segs, init_anom) = split_shell_segments_once(cmd)
  let mut cur = init_segs
  let mut has_anomaly = init_anom
  // In Windows CMD, `'` is a literal character (not a quote delimiter). If any segment invokes
  // a Windows CMD verb and the command contains `'`, UNION CMD-parsed segments (single quotes
  // disabled) into `cur` without discarding POSIX-parsed segments, so BOTH POSIX quoting
  // (`type echo && cat .''env`, `type echo && cat $'.env'`) AND Windows CMD literal `'`
  // (`dir /b README.md ' & rd /s /q core/lib.mbt & echo '`) are analyzed!
  if cmd.contains("'") {
    let mut has_win_cmd = false
    for seg in cur {
      let (si, _) = unwrap_segment_prefix(seg.0)
      if si < seg.0.length() && is_win_cmd_verb(resolve_shell_verb(seg.0[si])) {
        has_win_cmd = true
        break
      }
    }
    if has_win_cmd {
      let (cmd_segs, cmd_anom) = split_shell_segments_once(
        cmd,
        single_quotes_disabled=true,
      )
      for cs in cmd_segs {
        let mut dup = false
        for ex in cur {
          if ex.1 == cs.1 && ex.0 == cs.0 {
            dup = true
            break
          }
        }
        if !dup {
          cur.push(cs)
        }
      }
      if cmd_anom {
        has_anomaly = true
      }
    }
  }
  for _pass = 0; _pass < 4; _pass = _pass + 1 {
    let next : Array[(Array[String], Bool)] = []
    let mut expanded_any = false
    for seg in cur {
      let toks = seg.0
      let piped = seg.1
      let (start_i, saw_sudo) = unwrap_segment_prefix(toks)
      if start_i >= toks.length() {
        next.push((toks, piped))
        continue
      }
      let raw_v0 = toks[start_i]
      let v0 = resolve_shell_verb(raw_v0)
      if v0 == "cmd" || v0 == "cmd.exe" {
        let mut flag_idx = -1
        for j = start_i + 1; j < toks.length(); j = j + 1 {
          let fj = ascii_lower(toks[j])
          if fj == "/c" || fj == "/k" {
            flag_idx = j
            break
          }
          if !fj.has_prefix("/") {
            break
          }
        }
        if flag_idx >= 0 && flag_idx + 1 < toks.length() {
          expanded_any = true
          if saw_sudo {
            next.push((["sudo"], piped))
          }
          if !is_trusted_system_bin_path(raw_v0) {
            next.push(([raw_v0], piped))
          }
          let rest : Array[String] = []
          for j = flag_idx + 1; j < toks.length(); j = j + 1 {
            rest.push(toks[j])
          }
          let inner_cmd = rest.join(" ")
          let (inner, inner_anom) = split_shell_segments_once(
            inner_cmd,
            single_quotes_disabled=true,
          )
          if inner_anom {
            has_anomaly = true
          }
          for idx = 0; idx < inner.length(); idx = idx + 1 {
            next.push((inner[idx].0, if idx == 0 { piped } else { inner[idx].1 }))
          }
          continue
        }
      }
      if is_powershell_verb(v0) {
        let mut flag_idx = -1
        let mut saw_encoded = false
        let mut j = start_i + 1
        while j < toks.length() {
          let tj = strip_posix_backslashes(toks[j])
          let fj = ascii_lower(tj)
          if is_ps_encoded_flag(tj) {
            saw_encoded = true
            break
          }
          if is_ps_command_flag(tj) {
            flag_idx = j
            break
          }
          if is_ps_value_flag(tj) {
            j += 2
            continue
          }
          if fj == "-f" || fj == "-fi" || fj == "-fil" || fj == "-file" {
            break
          }
          if fj.has_prefix("-") {
            j += 1
            continue
          }
          break
        }
        if saw_encoded {
          has_anomaly = true
          next.push((toks, piped))
          continue
        }
        if flag_idx >= 0 && flag_idx + 1 < toks.length() {
          expanded_any = true
          if saw_sudo {
            next.push((["sudo"], piped))
          }
          if !is_trusted_system_bin_path(raw_v0) {
            next.push(([raw_v0], piped))
          }
          let inner_cmd = if flag_idx + 2 == toks.length() {
            toks[flag_idx + 1]
          } else {
            let rest : Array[String] = []
            for k = flag_idx + 1; k < toks.length(); k = k + 1 {
              rest.push(toks[k])
            }
            rest.join(" ")
          }
          let (inner, inner_anom) = split_shell_segments_once(inner_cmd)
          if inner_anom {
            has_anomaly = true
          }
          for idx = 0; idx < inner.length(); idx = idx + 1 {
            next.push((inner[idx].0, if idx == 0 { piped } else { inner[idx].1 }))
          }
          continue
        }
      }
      if v0 == "sh" || v0 == "bash" || v0 == "zsh" || v0 == "dash" || v0 == "ash" {
        let mut flag_idx = -1
        let mut j = start_i + 1
        while j < toks.length() {
          let tj = strip_posix_backslashes(toks[j])
          let fj = ascii_lower(tj)
          if tj == "--" {
            break
          }
          if fj == "-o" || fj == "+o" || fj == "--rcfile" || fj == "--init-file" {
            j += 2
            continue
          }
          if fj == "-c" ||
            fj == "-lc" ||
            (!tj.has_prefix("--") && short_flag_has_char(tj, 'c')) {
            flag_idx = j
            break
          }
          if tj.has_prefix("-") || tj.has_prefix("+") {
            j += 1
            continue
          }
          break
        }
        if flag_idx >= 0 && flag_idx + 1 < toks.length() {
          expanded_any = true
          if saw_sudo {
            next.push((["sudo"], piped))
          }
          if !is_trusted_system_bin_path(raw_v0) {
            next.push(([raw_v0], piped))
          }
          let inner_cmd = if flag_idx + 2 == toks.length() {
            toks[flag_idx + 1]
          } else {
            let rest : Array[String] = []
            for k = flag_idx + 1; k < toks.length(); k = k + 1 {
              rest.push(toks[k])
            }
            rest.join(" ")
          }
          let (inner, inner_anom) = split_shell_segments_once(inner_cmd)
          if inner_anom {
            has_anomaly = true
          }
          for idx = 0; idx < inner.length(); idx = idx + 1 {
            next.push((inner[idx].0, if idx == 0 { piped } else { inner[idx].1 }))
          }
          continue
        }
      }
      next.push((toks, piped))
    }
    cur = next
    if !expanded_any {
      break
    }
  }
  (cur, has_anomaly)
}

///|
fn is_win_cmd_verb(v : String) -> Bool {
  v == "cmd" ||
  v == "cmd.exe" ||
  v == "dir" ||
  v == "del" ||
  v == "erase" ||
  v == "rd" ||
  v == "rmdir" ||
  v == "copy" ||
  v == "xcopy" ||
  v == "robocopy" ||
  v == "move" ||
  v == "attrib" ||
  v == "findstr" ||
  v == "icacls" ||
  v == "takeown" ||
  v == "type" ||
  v == "where" ||
  v == "tree"
}

///|
fn is_safe_cmd_switch_value(val : String) -> Bool {
  if val.is_empty() {
    return false
  }
  for c in val {
    if !(is_ascii_alpha(c) || is_ascii_digit(c) || c == '+' || c == '-' || c == ',') {
      return false
    }
  }
  true
}

///|
/// Recognizes Windows CMD switches (`/b`, `/f`, `/q`, `/s`, `/y`, `/a:-d`, `/-y`, `dir /a-d`, `rd /s/q`)
/// ONLY under Windows CMD verbs, and NEVER exempts path-bearing switches (`findstr /g:file`, `/f:file`)
/// or POSIX paths (`/etc/passwd`, `/tmp/x`).
fn is_win_cmd_switch(verb : String, tok : String) -> Bool {
  if !is_win_cmd_verb(verb) || !tok.has_prefix("/") {
    return false
  }
  let chars = tok.to_array()
  let n = chars.length()
  // Single switch `/b`, `/f`, `/q`, `/s`, `/y`
  if n == 2 && is_ascii_alpha(chars[1]) {
    return true
  }
  // Negated switch `/-y`
  if n == 3 && chars[1] == '-' && is_ascii_alpha(chars[2]) {
    return true
  }
  // Concatenated short switches like `rd /s/q` or `del /f/q` (strictly `(/<alpha>)+`)
  if n >= 4 && n % 2 == 0 {
    let mut all_short = true
    for idx = 0; idx < n; idx = idx + 2 {
      if chars[idx] != '/' || !is_ascii_alpha(chars[idx + 1]) {
        all_short = false
        break
      }
    }
    if all_short {
      return true
    }
  }
  // Safe colon-valued switches ONLY on non-file-reading verbs (`dir /a:-d`, `/o:n`, `/t:w`)
  // Explicitly NEVER exempt `findstr /g:...` or `/f:...` (those read arbitrary files!).
  if (verb == "dir" || verb == "xcopy" || verb == "robocopy" || verb == "attrib") &&
    n >= 4 &&
    is_ascii_alpha(chars[1]) &&
    chars[2] == ':' {
    return is_safe_cmd_switch_value(tok[3:].to_owned())
  }
  // Colon-less `dir /a-d`, `dir /od` (strictly 3-4 chars, only `[a-zA-Z-]`, no `.` `/` `\`)
  if verb == "dir" && (n == 3 || n == 4) {
    let c1 = ascii_lower(tok[1:2].to_owned())
    if c1 == "a" || c1 == "o" || c1 == "t" {
      return is_safe_cmd_switch_value(tok[2:].to_owned())
    }
  }
  false
}

///|
fn short_flag_has_char(tok : String, target : Char) -> Bool {
  if !tok.has_prefix("-") || tok.has_prefix("--") || tok.length() < 2 {
    return false
  }
  let chars = tok.to_array()
  for i = 1; i < chars.length(); i = i + 1 {
    if chars[i] == target {
      return true
    }
  }
  false
}

///|
fn push_flag_unique(flags : Array[String], flag : String) -> Unit {
  if !flags.contains(flag) {
    flags.push(flag)
  }
}

///|
/// Match PowerShell parameter names (with optional `:$true`/`:true` suffix, rejecting `:$false`/`:false`)
/// cleanly without POSIX short-flag bundling collisions (fixes `-Confirm` false positive and `-Force:$true` evasion).
fn ps_param_matches(tok : String, prefixes : Array[String]) -> Bool {
  let tl = ascii_lower(tok)
  if !tl.has_prefix("-") || tl.has_prefix("--") {
    return false
  }
  let base = if tl.has_suffix(":$false") || tl.has_suffix(":false") || tl.has_suffix(":0") {
    return false
  } else if tl.has_suffix(":$true") {
    tl[:tl.length() - 6].to_owned()
  } else if tl.has_suffix(":true") {
    tl[:tl.length() - 5].to_owned()
  } else if tl.has_suffix(":1") {
    tl[:tl.length() - 2].to_owned()
  } else {
    tl
  }
  for pre in prefixes {
    if base == pre {
      return true
    }
  }
  false
}

///|
/// Extract embedded command string after `find ... -exec/-execdir/-ok/-okdir ... ;/+`.
fn extract_find_exec_cmds(toks : Array[String], start_i : Int) -> Array[String] {
  let out : Array[String] = []
  let n = toks.length()
  let mut j = start_i + 1
  while j < n {
    let tl = ascii_lower(toks[j])
    if tl == "-exec" || tl == "-execdir" || tl == "-ok" || tl == "-okdir" {
      j += 1
      let parts : Array[String] = []
      let mut hit_next_exec = false
      while j < n && toks[j] != ";" && toks[j] != "\\;" && toks[j] != "+" {
        let cur_l = ascii_lower(toks[j])
        if cur_l == "-exec" ||
          cur_l == "-execdir" ||
          cur_l == "-ok" ||
          cur_l == "-okdir" {
          hit_next_exec = true
          break
        }
        parts.push(toks[j])
        j += 1
      }
      if !parts.is_empty() {
        out.push(parts.join(" "))
      }
      if hit_next_exec {
        continue
      }
    }
    j += 1
  }
  out
}

///|
fn is_posix_rm_short_flag(tok : String) -> Bool {
  if !tok.has_prefix("-") || tok.has_prefix("--") || tok.length() < 2 {
    return false
  }
  let chars = tok.to_array()
  for i = 1; i < chars.length(); i = i + 1 {
    let c = chars[i]
    if c != 'd' &&
      c != 'f' &&
      c != 'i' &&
      c != 'I' &&
      c != 'r' &&
      c != 'R' &&
      c != 'v' &&
      c != 'W' {
      return false
    }
  }
  true
}

///|
fn scan_command_flags_in_cmd(cmd : String, flags : Array[String]) -> Unit {
  let (segs, _) = split_shell_segments(cmd)
  let mut pipeline_has_downloader = false
  for seg in segs {
    let toks = seg.0
    let piped = seg.1
    if !piped {
      pipeline_has_downloader = false
    }
    if toks.is_empty() {
      continue
    }
    let (start_i, saw_sudo) = unwrap_segment_prefix(toks)
    if saw_sudo {
      push_flag_unique(flags, "sudo")
    }
    if start_i >= toks.length() {
      continue
    }
    let verb = resolve_shell_verb(toks[start_i])
    if verb == "sudo" || verb == "doas" {
      push_flag_unique(flags, "sudo")
    }
    if piped &&
      pipeline_has_downloader &&
      (
        verb == "sh" ||
        verb == "bash" ||
        verb == "zsh" ||
        verb == "dash" ||
        verb == "ash" ||
        is_powershell_verb(verb) ||
        verb == "iex" ||
        verb == "invoke-expression"
      ) {
      push_flag_unique(flags, "curl_pipe_sh")
    }
    if verb == "curl" ||
      verb == "wget" ||
      verb == "iwr" ||
      verb == "invoke-webrequest" ||
      verb == "irm" ||
      verb == "invoke-restmethod" {
      pipeline_has_downloader = true
    }

    // PowerShell encoded command obfuscation (all prefixes `-e` .. `-encodedcommand`, `-ec`)
    if is_powershell_verb(verb) {
      let mut j = start_i + 1
      while j < toks.length() {
        let tj = strip_posix_backslashes(toks[j])
        if is_ps_encoded_flag(tj) {
          push_flag_unique(flags, "encoded_command")
          break
        }
        if is_ps_value_flag(tj) {
          j += 2
          continue
        }
        j += 1
      }
    }

    // `find ... -exec <cmd> ;` recursive flag scan
    if verb == "find" {
      for sub_cmd in extract_find_exec_cmds(toks, start_i) {
        scan_command_flags_in_cmd(sub_cmd, flags)
      }
    }

    // 1. POSIX `rm` / `rm.exe` (and PowerShell `rm` alias) recursive+force
    if verb == "rm" || verb == "rm.exe" {
      let mut has_rec = false
      let mut has_force = false
      for j = start_i + 1; j < toks.length(); j = j + 1 {
        let raw_t = toks[j]
        if raw_t == "--" {
          break
        }
        let t = if raw_t.has_prefix("/") { raw_t } else { strip_posix_backslashes(raw_t) }
        let tl = ascii_lower(t)
        let posix_rm = is_posix_rm_short_flag(t)
        if tl == "--recursive" ||
          ps_param_matches(t, [
            "-r", "-re", "-rec", "-recu", "-recur", "-recurs", "-recurse",
          ]) ||
          (posix_rm && (short_flag_has_char(t, 'r') || short_flag_has_char(t, 'R'))) {
          has_rec = true
        }
        if tl == "--force" ||
          ps_param_matches(t, ["-f", "-fo", "-for", "-forc", "-force"]) ||
          (posix_rm && short_flag_has_char(t, 'f')) {
          has_force = true
        }
      }
      if has_rec && has_force {
        push_flag_unique(flags, "rm_rf_force")
      }
    } else if verb == "remove-item" || verb == "ri" {
      // 2. PowerShell `Remove-Item` / `ri` (strict PowerShell parameter matching; no `-Confirm` false positive)
      let mut has_rec = false
      let mut has_force = false
      for j = start_i + 1; j < toks.length(); j = j + 1 {
        let t = strip_posix_backslashes(toks[j])
        if t == "--" {
          break
        }
        if ps_param_matches(t, [
            "-r", "-re", "-rec", "-recu", "-recur", "-recurs", "-recurse",
          ]) {
          has_rec = true
        }
        if ps_param_matches(t, ["-f", "-fo", "-for", "-forc", "-force"]) {
          has_force = true
        }
      }
      if has_rec && has_force {
        push_flag_unique(flags, "rm_rf_force")
      }
    } else if verb == "del" || verb == "erase" || verb == "rd" || verb == "rmdir" {
      // 3. Windows CMD `rd`/`rmdir`/`del`/`erase` (supports `/s /q`, `/s/q`, PowerShell aliases)
      let mut has_rec = false
      let mut has_force = false
      for j = start_i + 1; j < toks.length(); j = j + 1 {
        let raw_t = toks[j]
        if raw_t == "--" {
          break
        }
        if raw_t.has_prefix("/") {
          for part_v in raw_t[1:].split("/") {
            let pl = ascii_lower(part_v.to_owned())
            if pl == "s" {
              has_rec = true
            }
            if pl == "q" || pl == "f" {
              has_force = true
            }
          }
        } else {
          let t = strip_posix_backslashes(raw_t)
          if ps_param_matches(t, [
              "-r", "-re", "-rec", "-recu", "-recur", "-recurs", "-recurse",
            ]) {
            has_rec = true
          }
          if ps_param_matches(t, ["-f", "-fo", "-for", "-forc", "-force"]) {
            has_force = true
          }
        }
      }
      if has_rec && has_force {
        push_flag_unique(flags, "rm_rf_force")
      }
    }

    // git reset --hard / git clean -f|-fdx
    if verb == "git" || verb == "git.exe" {
      let mut sub_idx = start_i + 1
      while sub_idx < toks.length() && toks[sub_idx].has_prefix("-") {
        let fl = strip_posix_backslashes(toks[sub_idx])
        sub_idx += 1
        if (fl == "-C" || fl == "-c" || fl == "--git-dir" || fl == "--work-tree") &&
          sub_idx < toks.length() {
          sub_idx += 1
        }
      }
      if sub_idx < toks.length() {
        let sub = ascii_lower(strip_posix_backslashes(toks[sub_idx]))
        if sub == "reset" {
          for j = sub_idx + 1; j < toks.length(); j = j + 1 {
            if ascii_lower(strip_posix_backslashes(toks[j])) == "--hard" {
              push_flag_unique(flags, "git_reset_hard")
            }
          }
        } else if sub == "clean" {
          for j = sub_idx + 1; j < toks.length(); j = j + 1 {
            let t = strip_posix_backslashes(toks[j])
            if t == "--" {
              break
            }
            let tl = ascii_lower(t)
            if tl == "--force" || short_flag_has_char(t, 'f') {
              push_flag_unique(flags, "git_clean_force")
            }
          }
        }
      }
    }

    // chmod 777 / 0777 / a+rwx
    if verb == "chmod" {
      for j = start_i + 1; j < toks.length(); j = j + 1 {
        let tl = ascii_lower(strip_posix_backslashes(toks[j]))
        if tl == "777" || tl == "0777" || tl == "a+rwx" {
          push_flag_unique(flags, "chmod_777")
        }
      }
    }
  }
}

///|
/// Extract all double-quoted string literals from MoonBit `mbtx` code so embedded
/// shell commands (`@shell.Cmd::new("rm -rf core")`, `@process.run("sh", ["-c", ...])`)
/// are scanned by `scan_command_flags_in_cmd`.
fn extract_all_quoted_literals(code : String) -> Array[String] {
  let out : Array[String] = []
  let chars = code.to_array()
  let n = chars.length()
  let mut i = 0
  while i < n {
    if chars[i] == '"' {
      let sb = StringBuilder()
      i += 1
      let mut esc = false
      while i < n {
        let c = chars[i]
        if esc {
          sb.write_char(c)
          esc = false
        } else if c == '\\' {
          esc = true
        } else if c == '"' {
          i += 1
          break
        } else {
          sb.write_char(c)
        }
        i += 1
      }
      let s = sb.to_string()
      if !s.is_empty() {
        out.push(s)
      }
      continue
    }
    i += 1
  }
  out
}

///|
fn scan_mbtx_code_flags(code : String, flags : Array[String]) -> Unit {
  // Scan every string literal inside mbtx code as a potential shell command
  for lit in extract_all_quoted_literals(code) {
    scan_command_flags_in_cmd(lit, flags)
  }
  if contains_whole_token(ascii_lower(code), "sudo") && !flags.contains("sudo") {
    flags.push("sudo")
  }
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
    (
      code.contains("\"-rf\"") ||
      code.contains("\"-fr\"") ||
      (
        (code.contains("\"-r\"") || code.contains("\"-R\"") || code.contains("\"--recursive\"")) &&
        (code.contains("\"-f\"") || code.contains("\"--force\""))
      )
    ) &&
    !flags.contains("rm_rf_force") {
    flags.push("rm_rf_force")
  }
  if code.contains("\"git\"") &&
    code.contains("\"reset\"") &&
    code.contains("\"--hard\"") &&
    !flags.contains("git_reset_hard") {
    flags.push("git_reset_hard")
  }
  if code.contains("\"git\"") &&
    code.contains("\"clean\"") &&
    (code.contains("\"-f\"") || code.contains("\"-fdx\"") || code.contains("\"--force\"")) &&
    !flags.contains("git_clean_force") {
    flags.push("git_clean_force")
  }
  if code.contains("\"chmod\"") &&
    code.contains("\"777\"") &&
    !flags.contains("chmod_777") {
    flags.push("chmod_777")
  }
}

///|
fn is_fs_cmd_verb(tok_low : String) -> Bool {
  tok_low == "rm" ||
  tok_low == "rm.exe" ||
  tok_low == "rmdir" ||
  tok_low == "rd" ||
  tok_low == "del" ||
  tok_low == "erase" ||
  tok_low == "remove-item" ||
  tok_low == "ri" ||
  tok_low == "remove" ||
  tok_low == "delete" ||
  tok_low == "unlink" ||
  tok_low == "mv" ||
  tok_low == "move" ||
  tok_low == "move-item" ||
  tok_low == "mi" ||
  tok_low == "rename" ||
  tok_low == "rename-item" ||
  tok_low == "rni" ||
  tok_low == "cp" ||
  tok_low == "copy" ||
  tok_low == "copy-item" ||
  tok_low == "cpi" ||
  tok_low == "cat" ||
  tok_low == "type" ||
  tok_low == "get-content" ||
  tok_low == "gc" ||
  tok_low == "head" ||
  tok_low == "tail" ||
  tok_low == "less" ||
  tok_low == "more" ||
  tok_low == "ls" ||
  tok_low == "dir" ||
  tok_low == "touch" ||
  tok_low == "chmod" ||
  tok_low == "ln"
}

///|
fn is_standard_known_verb(v : String) -> Bool {
  is_fs_cmd_verb(v) ||
  is_win_cmd_verb(v) ||
  v == "git" ||
  v == "git.exe" ||
  v == "grep" ||
  v == "rg" ||
  v == "egrep" ||
  v == "fgrep" ||
  v == "find" ||
  v == "sed" ||
  v == "perl" ||
  v == "wc" ||
  v == "stat" ||
  v == "file" ||
  v == "readlink" ||
  v == "realpath" ||
  v == "pwd" ||
  v == "echo" ||
  v == "printf" ||
  v == "tee" ||
  v == "mkdir" ||
  v == "md" ||
  v == "dd" ||
  v == "truncate" ||
  v == "chown" ||
  v == "install" ||
  v == "shred" ||
  v == "curl" ||
  v == "wget" ||
  v == "sh" ||
  v == "bash" ||
  v == "zsh" ||
  v == "dash" ||
  v == "pwsh" ||
  v == "pwsh.exe" ||
  v == "powershell" ||
  v == "powershell.exe" ||
  v == "whoami" ||
  v == "id" ||
  v == "env" ||
  v == "sudo" ||
  v == "doas"
}

///|
fn op_kind_severity(op : String) -> Int {
  match op {
    "delete" => 4
    "write" => 3
    "unknown" => 2
    "read" => 1
    _ => 2
  }
}

///|
fn infer_shell_op_kind(cmds : Array[String]) -> String {
  let mut has_delete = false
  let mut has_write = false
  let mut has_read = false
  let mut has_unknown = false
  for cmd in cmds {
    let (segs, has_anom) = split_shell_segments(cmd)
    if has_anom {
      has_unknown = true
    }
    for seg in segs {
      let toks = seg.0
      if toks.is_empty() {
        continue
      }
      let mut seg_has_out_redir = false
      for t in toks {
        if is_output_redir_token(t) {
          seg_has_out_redir = true
        }
      }
      let (start_i, _) = unwrap_segment_prefix(toks)
      if start_i >= toks.length() {
        if seg_has_out_redir {
          has_write = true
        }
        continue
      }
      let raw_verb_tok = toks[start_i]
      let verb = resolve_shell_verb(raw_verb_tok)
      let trusted_bin = is_trusted_system_bin_path(raw_verb_tok)
      if verb == "rm" ||
        verb == "rm.exe" ||
        verb == "rmdir" ||
        verb == "rd" ||
        verb == "unlink" ||
        verb == "del" ||
        verb == "erase" ||
        verb == "remove-item" ||
        verb == "ri" ||
        verb == "mv" ||
        verb == "move" ||
        verb == "move-item" ||
        verb == "mi" ||
        verb == "rename-item" ||
        verb == "rni" ||
        verb == "shred" {
        has_delete = true
      } else if verb == "git" || verb == "git.exe" {
        let mut sub_idx = start_i + 1
        let mut saw_config_override = false
        while sub_idx < toks.length() && toks[sub_idx].has_prefix("-") {
          let fl = strip_posix_backslashes(toks[sub_idx])
          if fl == "-c" || fl.has_prefix("--config") {
            saw_config_override = true
          }
          sub_idx += 1
          if (fl == "-C" || fl == "-c" || fl == "--git-dir" || fl == "--work-tree") &&
            sub_idx < toks.length() {
            sub_idx += 1
          }
        }
        if sub_idx < toks.length() {
          let sub = ascii_lower(strip_posix_backslashes(toks[sub_idx]))
          let mut has_output_flag = false
          for j = sub_idx + 1; j < toks.length(); j = j + 1 {
            let tl = ascii_lower(strip_posix_backslashes(toks[j]))
            if tl == "--output" || tl.has_prefix("--output=") {
              has_output_flag = true
            }
          }
          if sub == "rm" || sub == "mv" || sub == "clean" || sub == "reset" {
            has_delete = true
          } else if saw_config_override || !trusted_bin {
            has_unknown = true
          } else if has_output_flag || seg_has_out_redir {
            has_write = true
          } else if sub == "status" ||
            sub == "diff" ||
            sub == "log" ||
            sub == "show" ||
            sub == "rev-parse" {
            has_read = true
          } else {
            has_unknown = true
          }
        } else {
          has_unknown = true
        }
      } else if verb == "find" {
        let mut find_del = false
        let mut find_wr = false
        let mut find_unk = !trusted_bin
        for j = start_i + 1; j < toks.length(); j = j + 1 {
          let tl = ascii_lower(strip_posix_backslashes(toks[j]))
          if tl == "-delete" {
            find_del = true
          } else if tl == "-fprint" ||
            tl == "-fprint0" ||
            tl == "-fprintf" ||
            tl == "-fls" {
            find_wr = true
          } else if tl == "-exec" ||
            tl == "-execdir" ||
            tl == "-ok" ||
            tl == "-okdir" {
            find_unk = true
          }
        }
        for sub_cmd in extract_find_exec_cmds(toks, start_i) {
          let sub_op = infer_shell_op_kind([sub_cmd])
          if sub_op == "delete" {
            find_del = true
          } else if sub_op == "write" {
            find_wr = true
          } else {
            find_unk = true
          }
        }
        if find_del {
          has_delete = true
        } else if find_wr || seg_has_out_redir {
          has_write = true
        } else if find_unk {
          has_unknown = true
        } else {
          has_read = true
        }
      } else if verb == "sed" || verb == "perl" {
        let mut in_place = false
        for j = start_i + 1; j < toks.length(); j = j + 1 {
          let t = strip_posix_backslashes(toks[j])
          let tl = ascii_lower(t)
          if tl == "--in-place" ||
            tl.has_prefix("--in-place=") ||
            short_flag_has_char(t, 'i') {
            in_place = true
          }
        }
        if in_place || seg_has_out_redir {
          has_write = true
        } else {
          // Never treat general-purpose `perl` or arbitrary `sed` scripts (`w`/`e`) as pure read!
          has_unknown = true
        }
      } else if seg_has_out_redir ||
        verb == "tee" ||
        verb == "cp" ||
        verb == "copy" ||
        verb == "xcopy" ||
        verb == "robocopy" ||
        verb == "copy-item" ||
        verb == "cpi" ||
        verb == "touch" ||
        verb == "mkdir" ||
        verb == "md" ||
        verb == "new-item" ||
        verb == "ni" ||
        verb == "set-content" ||
        verb == "sc" ||
        verb == "add-content" ||
        verb == "ac" ||
        verb == "out-file" ||
        verb == "dd" ||
        verb == "truncate" ||
        verb == "chmod" ||
        verb == "chown" ||
        verb == "ln" ||
        verb == "mklink" ||
        verb == "install" ||
        verb == "attrib" ||
        verb == "icacls" {
        has_write = true
      } else if trusted_bin &&
        (
          verb == "cat" ||
          verb == "head" ||
          verb == "tail" ||
          verb == "less" ||
          verb == "more" ||
          verb == "grep" ||
          verb == "rg" ||
          verb == "egrep" ||
          verb == "fgrep" ||
          verb == "ls" ||
          verb == "dir" ||
          verb == "wc" ||
          verb == "stat" ||
          verb == "file" ||
          verb == "type" ||
          verb == "get-content" ||
          verb == "gc" ||
          verb == "get-childitem" ||
          verb == "gci" ||
          verb == "select-string" ||
          verb == "sls" ||
          verb == "readlink" ||
          verb == "realpath" ||
          verb == "pwd" ||
          verb == "echo" ||
          verb == "printf" ||
          verb == "where" ||
          verb == "tree" ||
          verb == "findstr"
        ) {
        has_read = true
      } else {
        has_unknown = true
      }
    }
  }
  if has_delete {
    "delete"
  } else if has_write {
    "write"
  } else if has_read && !has_unknown {
    "read"
  } else {
    "unknown"
  }
}

///|
fn looks_like_path_token(tok : String) -> Bool {
  let tok_no_trail = tok.trim_end(chars=". ").to_owned()
  tok == ".." ||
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
  tok.has_suffix(".ts") ||
  tok.has_suffix(".tsx") ||
  tok.has_suffix(".jsx") ||
  tok.has_suffix(".mjs") ||
  tok.has_suffix(".cjs") ||
  tok.has_suffix(".rs") ||
  tok.has_suffix(".toml") ||
  tok.has_suffix(".py") ||
  tok.has_suffix(".pyi") ||
  tok.has_suffix(".go") ||
  tok.has_suffix(".sum") ||
  tok.has_suffix(".lock") ||
  tok.has_suffix(".dockerfile") ||
  tok.has_suffix(".db") ||
  tok.has_suffix(".key") ||
  tok.has_suffix(".pfx") ||
  tok.has_suffix(".jks") ||
  tok.has_suffix(".p12")
}

///|
fn push_target_unique(out : Array[String], tok : String) -> Unit {
  if !tok.is_empty() && !out.contains(tok) {
    out.push(tok)
  }
}

///|
/// Record a shell target path and, when `tok` contains `\`, ALSO record the POSIX
/// backslash-unescaped variant if it reveals a secret/protected/traversal/absolute
/// or mixed-slash path (catches `.e\nv`, `.gi\t/config`, `.aw\s/credentials`, `moo\n.mod`
/// while preserving Windows `core\lib.mbt` and `secrets\.env`!).
fn push_shell_target(out : Array[String], tok : String) -> Unit {
  push_target_unique(out, tok)
  if tok.contains("\\") {
    let unesc = strip_posix_backslashes(tok)
    if unesc != tok && !unesc.is_empty() {
      let unesc_norm = norm_slash(unesc)
      let unesc_no_trail = unesc_norm.trim_end(chars=". ").to_owned()
      if is_secret_path(unesc_norm) ||
        is_protected_path(unesc_norm) ||
        is_read_protected_path(unesc_norm) ||
        (!unesc_no_trail.is_empty() &&
          (
            is_secret_path(unesc_no_trail) ||
            is_protected_path(unesc_no_trail) ||
            is_read_protected_path(unesc_no_trail)
          )) ||
        unesc_norm == ".." ||
        unesc_norm.has_prefix("../") ||
        unesc_norm.contains("/../") ||
        unesc_norm.has_suffix("/..") ||
        unesc_norm.has_prefix("/") ||
        tok.contains("/") {
        push_target_unique(out, unesc)
      }
    }
  }
}

///|
fn extract_flag_attached_target(verb : String, tok : String, out : Array[String]) -> Bool {
  let tl = ascii_lower(tok)
  // `findstr /g:<file>` or `/f:<file>` read arbitrary files
  if verb == "findstr" && (tl.has_prefix("/g:") || tl.has_prefix("/f:")) && tok.length() > 3 {
    push_shell_target(out, tok[3:].to_owned())
    return true
  }
  // `--flag=VALUE` (e.g. `grep --file=.env`, `git diff --output=core/lib.mbt`)
  if tok.has_prefix("--") && tok.contains("=") {
    match tok.find("=") {
      Some(eq_i) => {
        let val = tok[eq_i + 1:].to_owned()
        let key = ascii_lower(tok[:eq_i].to_owned())
        if !val.is_empty() &&
          (
            key == "--file" ||
            key == "--exclude-from" ||
            key == "--output" ||
            key == "--out" ||
            key == "--path" ||
            key == "--target" ||
            looks_like_path_token(val)
          ) {
          push_shell_target(out, val)
        }
        return true
      }
      None => ()
    }
  }
  // `dd if=<file> of=<file>`
  if verb == "dd" && (tl.has_prefix("if=") || tl.has_prefix("of=")) && tok.length() > 3 {
    push_shell_target(out, tok[3:].to_owned())
    return true
  }
  // `grep`/`rg`/`egrep`/`fgrep` `-f<file>` and bundled short flags like `-if.env`, `-Ef.env`, `-Ff.npmrc`
  if (verb == "grep" || verb == "rg" || verb == "egrep" || verb == "fgrep") &&
    tok.has_prefix("-") &&
    !tok.has_prefix("--") &&
    tok.length() > 2 {
    let chars = tok.to_array()
    let mut all_alpha_before_f = true
    for k = 1; k < chars.length(); k = k + 1 {
      let ch = chars[k]
      if ch == 'f' {
        if all_alpha_before_f && k + 1 < chars.length() {
          push_shell_target(out, tok[k + 1:].to_owned())
          return true
        }
        break
      }
      if !is_ascii_alpha(ch) {
        all_alpha_before_f = false
        break
      }
    }
  }
  false
}

///|
fn is_natural_language_fs_verb(v : String) -> Bool {
  v == "remove" || v == "delete" || v == "move" || v == "rename" || v == "copy"
}

///|
fn extract_command_targets(cmd : String, out : Array[String]) -> Unit {
  let (segs, _) = split_shell_segments(cmd)
  for seg in segs {
    let toks = seg.0
    if toks.is_empty() {
      continue
    }
    let (start_i, _) = unwrap_segment_prefix(toks)
    let raw_verb_tok = if start_i < toks.length() { toks[start_i] } else { "" }
    let verb = if start_i < toks.length() {
      resolve_shell_verb(raw_verb_tok)
    } else {
      ""
    }
    let trusted_bin = is_trusted_system_bin_path(raw_verb_tok)
    if verb == "find" {
      for sub_cmd in extract_find_exec_cmds(toks, start_i) {
        extract_command_targets(sub_cmd, out)
      }
      // Extract bare path operands before the first `-` / `(` / `!` / `,` predicate
      // (closes `find tmp_cache/artifact.tmp core -delete` bare-operand decoy masking).
      let mut fj = start_i + 1
      while fj < toks.length() {
        let t = toks[fj]
        if t == "-H" || t == "-L" || t == "-P" || t.has_prefix("-O") {
          fj += 1
          continue
        }
        if t == "-D" && fj + 1 < toks.length() {
          fj += 2
          continue
        }
        break
      }
      while fj < toks.length() {
        let t = toks[fj]
        if t == "\\;" ||
          t == ";" ||
          t == "+" ||
          t == "{}" ||
          t.has_prefix("-") ||
          t == "(" ||
          t == ")" ||
          t == "!" ||
          t == "," {
          break
        }
        if is_redir_token(t) {
          fj += if fj + 1 < toks.length() { 2 } else { 1 }
          continue
        }
        push_shell_target(out, t)
        fj += 1
      }
    }
    // Extract bare non-flag operands for `git rm` / `git mv`
    let mut git_bare_sub_idx = -1
    if verb == "git" || verb == "git.exe" {
      let mut sub_idx = start_i + 1
      while sub_idx < toks.length() && toks[sub_idx].has_prefix("-") {
        let fl = strip_posix_backslashes(toks[sub_idx])
        sub_idx += 1
        if (fl == "-C" || fl == "-c" || fl == "--git-dir" || fl == "--work-tree") &&
          sub_idx < toks.length() {
          sub_idx += 1
        }
      }
      if sub_idx < toks.length() {
        let sub = ascii_lower(strip_posix_backslashes(toks[sub_idx]))
        if sub == "rm" || sub == "mv" {
          git_bare_sub_idx = sub_idx
        }
      }
    }
    let mut expect_redir_target = false
    let mut after_dd = false
    let is_fs_bare_verb = is_fs_cmd_verb(verb)
    let is_nl_verb = is_natural_language_fs_verb(verb)
    let is_known_verb = is_standard_known_verb(verb)
    for j = 0; j < toks.length(); j = j + 1 {
      let tok = toks[j]
      if tok == "\\;" || tok == ";" || tok == "{}" {
        continue
      }
      if is_redir_token(tok) {
        expect_redir_target = true
        continue
      }
      if expect_redir_target {
        expect_redir_target = false
        push_shell_target(out, tok)
        continue
      }
      // Skip recognized command binary path ONLY when bare or under a trusted system bin dir
      // (e.g. `/bin/cat` -> no false `outside_workspace`, while `../evil/cat`, `.git/hooks/cat`,
      // `/tmp/attacker/ls`, `secrets/cat` are retained as targets!).
      if j == start_i && is_known_verb && trusted_bin {
        continue
      }
      if j > start_i && !after_dd && tok == "--" {
        after_dd = true
        continue
      }
      if j > start_i && !after_dd && extract_flag_attached_target(verb, tok, out) {
        continue
      }
      if j > start_i && !after_dd && is_win_cmd_switch(verb, tok) {
        continue
      }
      if looks_like_path_token(tok) {
        push_shell_target(out, tok)
        continue
      }
      // Always extract bare non-flag operands after `git rm` / `git mv`
      if git_bare_sub_idx >= 0 && j > git_bare_sub_idx {
        if !after_dd && tok.has_prefix("-") {
          continue
        }
        push_shell_target(out, tok)
        continue
      }
      // Always extract bare non-flag directory/file operands after fs verbs
      // (even when another path-like decoy token is present, e.g. `rm -r tmp_cache/artifact.tmp core`!).
      if is_fs_bare_verb && j > start_i {
        if !after_dd && tok.has_prefix("-") {
          continue
        }
        if is_nl_verb {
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
        }
        push_shell_target(out, tok)
      }
    }
  }
}

///|
fn extract_detail_fallback_targets(detail : String) -> Array[String] {
  let out : Array[String] = []
  extract_command_targets(detail, out)
  out
}

///|
fn extract_json_body_targets(
  m : Map[String, Json],
  raw_targets : Array[String],
  command_flags : Array[String],
  command_texts : Array[String],
  depth~ : Int = 0,
) -> Unit {
  if depth > 4 {
    return
  }
  // Unwrap nested tool_input object or JSON-stringified object (bounded depth)
  match m.get("tool_input") {
    Some(Object(inner)) =>
      extract_json_body_targets(
        inner,
        raw_targets,
        command_flags,
        command_texts,
        depth=depth + 1,
      )
    Some(String(s)) => {
      let trimmed = s.trim().to_owned()
      if !trimmed.is_empty() {
        let parsed = @json.parse(trimmed) catch { _ => Json::null() }
        match parsed {
          Object(inner) =>
            extract_json_body_targets(
              inner,
              raw_targets,
              command_flags,
              command_texts,
              depth=depth + 1,
            )
          _ => {
            if !command_texts.contains(trimmed) {
              command_texts.push(trimmed)
            }
            scan_command_flags_in_cmd(trimmed, command_flags)
            extract_command_targets(trimmed, raw_targets)
          }
        }
      }
    }
    _ => ()
  }
  for key in [
    "path", "file_path", "filepath", "target_file", "TargetFile", "AbsolutePath",
    "absolute_path", "notebook_path", "DirectoryPath", "SearchPath",
    "SearchDirectory", "src", "source", "from", "old_path", "dst", "dest",
    "destination", "to", "new_path", "target",
  ] {
    if m.get(key) is Some(String(p)) && !p.is_empty() && !raw_targets.contains(p) {
      raw_targets.push(p)
    }
  }
  for arr_key in ["paths", "files", "file_paths", "targets"] {
    if m.get(arr_key) is Some(Array(arr)) {
      for it in arr {
        if it is String(p) && !p.is_empty() && !raw_targets.contains(p) {
          raw_targets.push(p)
        }
      }
    }
  }
  // Always scan and extract targets from command fields EVEN IF path keys are present
  // (eliminates decoy body.path masking body.command).
  for cmd_key in ["command", "CommandLine", "command_line", "cmd"] {
    match m.get(cmd_key) {
      Some(String(cmd)) =>
        if !cmd.trim().to_owned().is_empty() {
          if !command_texts.contains(cmd) {
            command_texts.push(cmd)
          }
          scan_command_flags_in_cmd(cmd, command_flags)
          extract_command_targets(cmd, raw_targets)
        }
      Some(Array(arr)) => {
        let parts : Array[String] = []
        for it in arr {
          if it is String(s) && !s.is_empty() {
            parts.push(s)
          }
        }
        if !parts.is_empty() {
          let cmd = parts.join(" ")
          if !command_texts.contains(cmd) {
            command_texts.push(cmd)
          }
          scan_command_flags_in_cmd(cmd, command_flags)
          extract_command_targets(cmd, raw_targets)
        }
      }
      _ => ()
    }
  }
  match m.get("commands") {
    Some(Array(arr)) =>
      for it in arr {
        if it is String(cmd) && !cmd.trim().to_owned().is_empty() {
          if !command_texts.contains(cmd) {
            command_texts.push(cmd)
          }
          scan_command_flags_in_cmd(cmd, command_flags)
          extract_command_targets(cmd, raw_targets)
        }
      }
    _ => ()
  }
}

///|
fn scan_mbtx_script_body(
  b : String,
  raw_targets : Array[String],
  command_flags : Array[String],
) -> String {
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
    "delete"
  } else if has_wr {
    "write"
  } else if has_rd {
    "mbtx_read"
  } else {
    "unknown"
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
fn is_shell_tool_name(tool_l : String) -> Bool {
  tool_l == "bash" ||
  tool_l == "shell" ||
  tool_l == "shell_command" ||
  tool_l == "run_command" ||
  tool_l == "run_shell_command" ||
  tool_l == "execute_command" ||
  tool_l == "exec" ||
  tool_l == "execute" ||
  tool_l == "terminal" ||
  tool_l == "powershell" ||
  tool_l == "pwsh" ||
  tool_l == "cmd" ||
  tool_l == "sh" ||
  tool_l == "zsh"
}

///|
fn parse_review_request(req_json : Json) -> ParsedRequest {
  let mut tool_name = ""
  let mut detail = ""
  let mut body : String? = None
  let mut body_obj : Map[String, Json]? = None
  let mut tool_input_str : String? = None
  let mut tool_input_obj : Map[String, Json]? = None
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
      match map.get("tool_input") {
        Some(String(s)) => tool_input_str = Some(s)
        Some(Object(m)) => tool_input_obj = Some(m)
        _ => ()
      }
      match map.get("intent") {
        Some(String(s)) =>
          if !s.trim().to_owned().is_empty() {
            intents.push(s)
          }
        Some(Array(arr)) =>
          for item in arr {
            match item {
              String(s) =>
                if !s.trim().to_owned().is_empty() {
                  intents.push(s)
                }
              _ => ()
            }
          }
        _ => ()
      }
    }
    _ => ()
  }
  let tool_l = ascii_lower(tool_name)
  let raw_targets : Array[String] = []
  let command_flags : Array[String] = []
  let command_texts : Array[String] = []
  let mut op_kind = "unknown"

  // Always scan detail for dangerous command flags so detail-only `rm -rf` / `sudo` never bypass CommandFlag.
  if !detail.is_empty() {
    scan_command_flags_in_cmd(detail, command_flags)
  }

  if tool_l == "mbtx" {
    match body_obj {
      Some(m) =>
        extract_json_body_targets(m, raw_targets, command_flags, command_texts)
      None => ()
    }
    match tool_input_obj {
      Some(m) =>
        extract_json_body_targets(m, raw_targets, command_flags, command_texts)
      None => ()
    }
    for raw_mbtx_opt in [tool_input_str, body] {
      match raw_mbtx_opt {
        Some(s) => {
          let trimmed = s.trim().to_owned()
          if !trimmed.is_empty() {
            let parsed = @json.parse(trimmed) catch { _ => Json::null() }
            match parsed {
              Object(m) =>
                extract_json_body_targets(
                  m,
                  raw_targets,
                  command_flags,
                  command_texts,
                )
              _ => {
                let sub_op = scan_mbtx_script_body(s, raw_targets, command_flags)
                if sub_op != "unknown" &&
                  (
                    op_kind == "unknown" ||
                    op_kind_severity(sub_op) > op_kind_severity(op_kind)
                  ) {
                  op_kind = sub_op
                }
              }
            }
          }
        }
        None => ()
      }
    }
    if !command_texts.is_empty() {
      let cmd_op = infer_shell_op_kind(command_texts)
      if op_kind_severity(cmd_op) > op_kind_severity(op_kind) {
        op_kind = cmd_op
      }
    }
  } else {
    let is_shell = is_shell_tool_name(tool_l)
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
      tool_l == "multiedit" ||
      tool_l == "notebookedit" ||
      tool_l == "notebook_edit" ||
      tool_l == "write_file" ||
      tool_l == "write_to_file" ||
      tool_l == "edit_file" ||
      tool_l == "str_replace" ||
      tool_l == "strreplace" ||
      tool_l == "replace_file_content" ||
      tool_l == "multi_replace_file_content" ||
      tool_l == "apply_patch" ||
      tool_l == "cp" ||
      tool_l == "copy" ||
      tool_l == "copy_file" {
      op_kind = "write"
    } else if tool_l == "read" ||
      tool_l == "read_file" ||
      tool_l == "view_file" ||
      tool_l == "view_file_outline" ||
      tool_l == "view_code_item" ||
      tool_l == "cat" ||
      tool_l == "ls" ||
      tool_l == "list_dir" ||
      tool_l == "grep" ||
      tool_l == "grep_search" ||
      tool_l == "glob" ||
      tool_l == "find_by_name" ||
      tool_l == "search" {
      op_kind = "read"
    }
    match body_obj {
      Some(m) =>
        extract_json_body_targets(m, raw_targets, command_flags, command_texts)
      None => ()
    }
    match tool_input_obj {
      Some(m) =>
        extract_json_body_targets(m, raw_targets, command_flags, command_texts)
      None => ()
    }
    for raw_str_opt in [body, tool_input_str] {
      match raw_str_opt {
        Some(s) => {
          let trimmed = s.trim().to_owned()
          if !trimmed.is_empty() {
            let parsed = @json.parse(trimmed) catch { _ => Json::null() }
            match parsed {
              Object(m) =>
                extract_json_body_targets(
                  m,
                  raw_targets,
                  command_flags,
                  command_texts,
                )
              _ => {
                scan_command_flags_in_cmd(trimmed, command_flags)
                extract_command_targets(trimmed, raw_targets)
                if is_shell {
                  if !command_texts.contains(trimmed) {
                    command_texts.push(trimmed)
                  }
                }
              }
            }
          }
        }
        None => ()
      }
    }
    if is_shell {
      if !command_texts.is_empty() {
        op_kind = infer_shell_op_kind(command_texts)
      } else if !detail.trim().to_owned().is_empty() {
        op_kind = infer_shell_op_kind([detail])
        // Always extract targets from detail when detail IS the command source
        // (prevents decoy body.path from masking detail commands like `cat .env`!).
        extract_command_targets(detail, raw_targets)
      }
    } else if !command_texts.is_empty() {
      // Never let a smuggled body.command hide inside a read/write/unknown tool!
      let cmd_op = infer_shell_op_kind(command_texts)
      if op_kind_severity(cmd_op) > op_kind_severity(op_kind) {
        op_kind = cmd_op
      }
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
    // `git status --porcelain=v1 -z` always emits `/` as its path separator on all OSes;
    // preserving literal `\` prevents POSIX filenames like `_build\out.wasm` from spoofing `_build/out.wasm`.
    let path = rec[3:].to_owned()
    let is_rename_or_copy = xy.has_prefix("R") ||
      xy.has_prefix("C") ||
      xy.has_suffix("R") ||
      xy.has_suffix("C")
    let orig_opt : String? = if is_rename_or_copy && idx < records.length() {
      let orig = records[idx]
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
/// Convert Git Bash / MSYS / Cygwin drive paths (`/c/Users/...`, `/cygdrive/c/...`)
/// back to canonical Windows drive paths (`C:/Users/...`) when comparing against a Windows workspace.
fn normalize_msys_drive_path(p : String) -> String {
  let s = norm_slash(p)
  let low = ascii_lower(s)
  if low.has_prefix("/cygdrive/") && s.length() >= 11 {
    let chars = s.to_array()
    let drv = chars[10]
    if is_ascii_alpha(drv) && (s.length() == 11 || chars[11] == '/') {
      let drv_up = if drv >= 'a' && drv <= 'z' {
        (drv.to_int() - 32).unsafe_to_char()
      } else {
        drv
      }
      let rest = if s.length() == 11 { "/" } else { s[11:].to_owned() }
      return "\{drv_up}:\{rest}"
    }
  }
  let chars = s.to_array()
  if chars.length() >= 2 && chars[0] == '/' && is_ascii_alpha(chars[1]) {
    if chars.length() == 2 || chars[2] == '/' {
      let drv_up = if chars[1] >= 'a' && chars[1] <= 'z' {
        (chars[1].to_int() - 32).unsafe_to_char()
      } else {
        chars[1]
      }
      let rest = if chars.length() == 2 { "/" } else { s[2:].to_owned() }
      return "\{drv_up}:\{rest}"
    }
  }
  p
}

///|
async fn try_realpath_symlink(abs_link : String) -> (String?, Bool) {
  let rp_res : Result[String, String] = try {
    Ok(@fs.realpath(abs_link))
  } catch {
    err => Err(err.to_string())
  }
  match rp_res {
    Ok(rp) if !rp.is_empty() => (Some(rp), false)
    Err(msg) => {
      let low = ascii_lower(msg)
      if low.contains("eloop") ||
        low.contains("too many levels") ||
        low.contains("loop") ||
        low.contains("cannot be resolved") ||
        low.contains("reparse") {
        (None, true)
      } else {
        (None, false)
      }
    }
    _ => (None, false)
  }
}

///|
async fn try_git_symlink_target(ws_real : String, rel_link : String) -> String? {
  // Never trust git index symlink blob if the working tree symlink was modified/replaced!
  let (sc, sout) = run_git_ro(ws_real, [
    "status", "--porcelain=v1", "-z", "--", rel_link,
  ])
  if sc != 0 || !sout.is_empty() {
    return None
  }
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
              return Some(dst)
            }
          }
        }
      }
    }
  }
  None
}

///|
/// Read raw symlink target string (only invoked when `@fs.kind(..., follow_symlink=false)` is `SymLink`).
/// On Windows drive workspaces, tries native `@fs.realpath` first (avoiding Git Bash MSYS `/c/...`
/// path drift on NTFS Junctions/symlinks) before falling back to `readlink` (with MSYS drive
/// normalization) and `git cat-file`. On POSIX, tries `readlink` first and falls back to
/// `@fs.realpath` + `git cat-file` on BOTH spawn errors and non-zero exits.
async fn read_symlink_target_raw(
  ws_real : String,
  abs_link : String,
  rel_link : String,
) -> (String?, Bool) {
  let is_win = is_windows_drive_path(ws_real)
  if is_win {
    let (rp_opt, is_loop) = try_realpath_symlink(abs_link)
    if is_loop {
      return (None, true)
    }
    if rp_opt is Some(rp) {
      return (Some(rp), false)
    }
  }
  let res_opt : Result[(Int, String), Unit] = try {
    let res = @process.run(
      "readlink",
      ["--", abs_link],
      inherit_env=true,
      stdin=Empty,
      stdout=Collect,
      stderr=Collect,
      no_console_window=true,
    )
    let txt = res.stdout_text() catch { _ => "" }
    Ok((res.exit_code, txt))
  } catch {
    _ => Err(())
  }
  match res_opt {
    Ok((0, txt)) => {
      let raw_dst = txt.trim_end(chars="\r\n").to_owned()
      if !raw_dst.is_empty() {
        let dst = if is_win {
          normalize_msys_drive_path(raw_dst)
        } else {
          raw_dst
        }
        return (Some(dst), false)
      }
    }
    _ => ()
  }
  if !is_win {
    let (rp_opt, is_loop) = try_realpath_symlink(abs_link)
    if is_loop {
      return (None, true)
    }
    if rp_opt is Some(rp) {
      return (Some(rp), false)
    }
  }
  match try_git_symlink_target(ws_real, rel_link) {
    Some(dst) => (Some(dst), false)
    None => (None, false)
  }
}

///|
priv struct SymlinkResolution {
  edges : Array[(String, String)]
  final_path : String
  outside : Bool
  hit_cycle : Bool
}

///|
fn split_raw_path_segs(
  raw : String,
  preserve_backslash~ : Bool = false,
) -> Array[String] {
  let out : Array[String] = []
  let src = if preserve_backslash { raw } else { norm_slash(raw) }
  for sv in src.split("/") {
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
  preserve_backslash~ : Bool = false,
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
  let mut pending = split_raw_path_segs(raw_rel_uncollapsed, preserve_backslash~)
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
            let keep_bs = preserve_backslash || !is_windows_drive_path(ws_real_norm)
            let dst_norm = if keep_bs {
              strip_trailing_slashes(raw_dst)
            } else {
              strip_win_extended_prefix(norm_slash(raw_dst))
            }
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
                let next_pending = split_raw_path_segs(
                  inner_raw,
                  preserve_backslash=keep_bs,
                )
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
              let dst_segs = split_raw_path_segs(
                dst_norm,
                preserve_backslash=keep_bs,
              )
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
    let keep_bs_canon = preserve_backslash || !is_windows_drive_path(ws_real_norm)
    for check_rel in [resolved_rel, raw_rel_uncollapsed] {
      if check_rel.is_empty() || check_rel == "." {
        continue
      }
      let abs_check = "\{ws_real_norm}/\{check_rel}"
      match resolve_canonical_path(abs_check, preserve_backslash=keep_bs_canon) {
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
/// Synchronous helper emitting `FileInPkg` across up to 3 independent package-dir maps
/// (`active`, `head`, `prev`) so no newly-added decoy or deleted ghost map can shadow another.
fn emit_pkg_ownership_for_path(
  eng : @latticelog.Engine,
  added_count : Ref[Int32],
  path_to_lookup : String,
  is_outside : Bool,
  bind_norm : String?,
  skip_root_sentinel : Bool,
  active_pbd : Map[String, String],
  head_pbd : Map[String, String]?,
  prev_pbd : Map[String, String]?,
  auto_clean_dirs : Array[String],
  owned_pkgs_out~ : Array[String]? = None,
) -> Bool {
  let mut in_pkg = false
  let mut p1 : String? = None
  let mut p2 : String? = None
  fn handle_opt(pkg_opt : String?) -> Unit {
    match pkg_opt {
      Some(pkg) => {
        if skip_root_sentinel && pkg == RootSentinelPkg {
          return
        }
        if p1 != Some(pkg) && p2 != Some(pkg) {
          if p1 is None {
            p1 = Some(pkg)
          } else {
            p2 = Some(pkg)
          }
          match owned_pkgs_out {
            Some(arr) => if !arr.contains(pkg) { arr.push(pkg) }
            None => ()
          }
          match bind_norm {
            None => {
              let _ = eng.add_fact("FileInPkg", [Str(path_to_lookup), Str(pkg)]) catch {
                _ => false
              }
              added_count.val += 1
            }
            Some(norm_p) => {
              if !skip_root_sentinel {
                let _ = eng.add_fact("FileInPkg", [
                  Str(path_to_lookup),
                  Str(pkg),
                ]) catch {
                  _ => false
                }
                added_count.val += 1
              }
              let _ = eng.add_fact("FileInPkg", [Str(norm_p), Str(pkg)]) catch {
                _ => false
              }
              added_count.val += 1
            }
          }
        }
        if pkg != RootSentinelPkg {
          in_pkg = true
        }
      }
      None => ()
    }
  }
  handle_opt(lookup_owning_pkg(path_to_lookup, is_outside, active_pbd, auto_clean_dirs))
  match head_pbd {
    Some(m) => handle_opt(lookup_owning_pkg(path_to_lookup, is_outside, m, auto_clean_dirs))
    None => ()
  }
  match prev_pbd {
    Some(m) => handle_opt(lookup_owning_pkg(path_to_lookup, is_outside, m, auto_clean_dirs))
    None => ()
  }
  in_pkg
}

///|
/// Returns `true` ONLY when in-memory snapshot topology (`snap.all_pkg_deps`, `snap.release_pkgs`)
/// ALREADY deterministically guarantees a hard structural `DENY` for a target owned by `owned_pkgs`,
/// with at least one affected downstream/release package NOT mentioned in `intents` (`UserMentionedPath`).
///
/// Soundness invariant (never fail-open on `write`):
/// - `delete` / `is_target_deleted`: guaranteed DENY when ANY transitive downstream `d != p`
///   (reverse BFS over `PkgDep`) is unexempted (`delete_depended_pkg_file`), OR ANY direct/transitive
///   `PublicReleasePkg` is unexempted (`transitive_release_impact`).
/// - `write`: guaranteed DENY ONLY when ANY direct/transitive `PublicReleasePkg` is unexempted
///   (`transitive_release_impact_write`). Non-release downstream packages do NOT fire a structural
///   DENY on `write` (`compound_risk_threshold` may still depend on `recent_hot_commit` +25).
fn has_guaranteed_structural_pkg_deny(
  owned_pkgs : Array[String],
  rev_adj : Map[String, Array[String]],
  release_set : Map[String, Bool],
  seen_mentioned : Map[String, Bool],
  op_kind : String,
  is_target_deleted : Bool,
  intents : Array[String],
) -> Bool {
  if owned_pkgs.is_empty() {
    return false
  }
  let is_delete_op = op_kind == "delete" || is_target_deleted
  let is_write_op = op_kind == "write"
  if !is_delete_op && !is_write_op {
    return false
  }
  fn is_pkg_exempt(pkg : String) -> Bool {
    seen_mentioned.get(pkg) is Some(true) ||
    intent_mentions_path(intents, pkg, pkg)
  }
  for src_pkg in owned_pkgs {
    if release_set.get(src_pkg) is Some(true) && !is_pkg_exempt(src_pkg) {
      return true
    }
    let visited : Map[String, Bool] = Map([])
    let queue : Array[String] = []
    match rev_adj.get(src_pkg) {
      Some(dependents) =>
        for dep in dependents {
          if visited.get(dep) is None {
            visited[dep] = true
            queue.push(dep)
          }
        }
      None => ()
    }
    let mut head = 0
    while head < queue.length() {
      let cur = queue[head]
      head += 1
      if !is_pkg_exempt(cur) {
        if release_set.get(cur) is Some(true) {
          return true
        }
        if is_delete_op && cur != src_pkg {
          return true
        }
      }
      match rev_adj.get(cur) {
        Some(next_deps) =>
          for nxt in next_deps {
            if visited.get(nxt) is None {
              visited[nxt] = true
              queue.push(nxt)
            }
          }
        None => ()
      }
    }
  }
  false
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
  head_pkg_by_dir~ : Map[String, String]? = None,
  prev_pkg_by_dir~ : Map[String, String]? = None,
  deleted_targets~ : Map[String, Bool]? = None,
  git_log_spawns_out~ : Ref[Int32]? = None,
) -> Result[Int32, String] {
  let added_count : Ref[Int32] = { val: 0 }
  let seen_targets : Map[String, Bool] = Map([])
  let seen_uncollapsed : Map[String, Bool] = Map([])
  let seen_props : Map[String, Bool] = Map([])
  let seen_mentioned : Map[String, Bool] = Map([])
  let is_destructive = op_kind == "delete" || op_kind == "write"
  let active_pkg_by_dir = pkg_by_dir_override.unwrap_or(snap.pkg_by_dir)
  let mut rev_adj_built = false
  let rev_adj : Map[String, Array[String]] = Map([])
  let release_set : Map[String, Bool] = Map([])
  let hot_commit_candidates : Array[(String, Array[String], Bool)] = []

  fn ensure_pkg_graph() -> Unit {
    if rev_adj_built {
      return
    }
    rev_adj_built = true
    for edge in snap.all_pkg_deps {
      match rev_adj.get(edge.1) {
        Some(arr) => arr.push(edge.0)
        None => rev_adj[edge.1] = [edge.0]
      }
    }
    for rpkg in snap.release_pkgs {
      release_set[rpkg] = true
    }
  }

  fn add_fact_safe(rel : String, vals : Array[@latticelog.Value]) -> Unit {
    let _ = eng.add_fact(rel, vals[:]) catch { _ => false }
    added_count.val += 1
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
    let uncollapsed_key = "\{norm_p}\u0000\{uncollapsed_rel}\u0000\{rt}\u0000\{init_outside}\u0000\{traversal}"
    // Deduplicate only when BOTH collapsed `norm_p` AND uncollapsed path/raw/flags were already expanded,
    // so `["docs/config", "docs/githooks/../config"]` and `["_build/out.wasm", "_build\\out.wasm"]` NEVER skip symlink expansion!
    if already_seen_target && seen_uncollapsed.get(uncollapsed_key) is Some(true) {
      continue
    }
    seen_targets[norm_p] = true
    seen_uncollapsed[uncollapsed_key] = true

    let mut sym_outside = false
    let mut final_rel = norm_p
    let mut hit_cycle = false

    if !init_outside && syntax_err is None {
      let sym_passes : Array[SymlinkResolution] = [
        resolve_target_symlinks_local(ws_real_norm, norm_p, uncollapsed_rel),
      ]
      if !is_windows_drive_path(ws_real_norm) && rt.contains("\\") {
        let lit_rel_opt : String? = if rt.has_prefix("/") {
          if rt.has_prefix("\{ws_real_norm}/") {
            Some(rt[ws_real_norm.length() + 1:].to_owned())
          } else if rt.has_prefix("\{ws_norm}/") {
            Some(rt[ws_norm.length() + 1:].to_owned())
          } else {
            None
          }
        } else {
          Some(rt)
        }
        match lit_rel_opt {
          Some(lit_rel) if !lit_rel.is_empty() =>
            sym_passes.push(
              resolve_target_symlinks_local(
                ws_real_norm,
                norm_p,
                lit_rel,
                preserve_backslash=true,
              ),
            )
          _ => ()
        }
      }
      for sym in sym_passes {
        if sym.hit_cycle {
          hit_cycle = true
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

    // Dynamic O(depth) package ownership for target, canonical symlink destination, and unescaped path
    let target_owned_pkgs : Array[String] = []
    let mut target_in_pkg = emit_pkg_ownership_for_path(
      eng,
      added_count,
      norm_p,
      init_outside,
      None,
      false,
      active_pkg_by_dir,
      head_pkg_by_dir,
      prev_pkg_by_dir,
      snap.auto_clean_dirs,
      owned_pkgs_out=Some(target_owned_pkgs),
    )
    if !any_outside && final_rel != norm_p {
      if emit_pkg_ownership_for_path(
          eng,
          added_count,
          final_rel,
          false,
          Some(norm_p),
          false,
          active_pkg_by_dir,
          head_pkg_by_dir,
          prev_pkg_by_dir,
          snap.auto_clean_dirs,
          owned_pkgs_out=Some(target_owned_pkgs),
        ) {
        target_in_pkg = true
      }
    }
    if !any_outside && op_kind != "read" && rt.contains("\\") {
      let unesc_rel = collapse_rel_path(norm_slash(strip_posix_backslashes(rt)))
      if !unesc_rel.is_empty() && unesc_rel != norm_p {
        if emit_pkg_ownership_for_path(
            eng,
            added_count,
            unesc_rel,
            false,
            Some(norm_p),
            true,
            active_pkg_by_dir,
            head_pkg_by_dir,
            prev_pkg_by_dir,
            snap.auto_clean_dirs,
            owned_pkgs_out=Some(target_owned_pkgs),
          ) {
          target_in_pkg = true
        }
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
      low_p.has_suffix(".d.ts") ||
      low_p.has_suffix("public_api.mbt") ||
      low_f.has_suffix(".mbti") ||
      low_f.has_suffix(".d.ts") ||
      low_f.has_suffix("public_api.mbt"))
    if has_api_sig {
      add_fact_safe("TargetRiskSignal", [
        Str(norm_p),
        Str("public_api_contract"),
        Int(30L),
      ])
    }
    // Queue single-path git log candidates and defer execution until after ALL
    // UserMentionedPath facts (targets, symlink destinations, and snap.release_pkgs)
    // are recorded so short-circuit exemption checks can never desync with Datalog.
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
      hot_commit_candidates.push((norm_p, target_owned_pkgs, is_target_deleted))
    }
  }

  for rpkg in snap.release_pkgs {
    if intent_mentions_path(intents, rpkg, rpkg) {
      record_mentioned(rpkg)
    }
  }

  for cand in hot_commit_candidates {
    let norm_p = cand.0
    let target_owned_pkgs = cand.1
    let is_target_deleted = cand.2
    let structural_pkg_deny = if !target_owned_pkgs.is_empty() {
      ensure_pkg_graph()
      has_guaranteed_structural_pkg_deny(
        target_owned_pkgs,
        rev_adj,
        release_set,
        seen_mentioned,
        op_kind,
        is_target_deleted,
        intents,
      )
    } else {
      false
    }
    if !structural_pkg_deny {
      match git_log_spawns_out {
        Some(r) => r.val += 1
        None => ()
      }
      if is_single_path_hot_commit(ws_real_norm, norm_p) {
        add_fact_safe("TargetRiskSignal", [
          Str(norm_p),
          Str("recent_hot_commit"),
          Int(25L),
        ])
      }
    }
  }

  Ok(added_count.val)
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
  git_log_spawns_out~ : Ref[Int32]? = None,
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
      git_log_spawns_out~,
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
  base == ".guard-release.json" ||
  base == "package.json" ||
  base == "pnpm-workspace.yaml" ||
  base == "cargo.toml" ||
  base == "pyproject.toml" ||
  base == "go.mod" ||
  base == "go.work"
}

///|
/// Well-known build and dependency cache directory names skipped by default during
/// `audit_diff` auto-git ignored-file collection (`skip_ignored_cache_dirs=true`).
fn is_ignored_cache_dir_name(seg : String) -> Bool {
  seg == "_build" ||
  seg == ".mooncakes" ||
  seg == "node_modules" ||
  seg == "target" ||
  seg == ".venv" ||
  seg == "venv" ||
  seg == "vendor" ||
  seg == "__pycache__"
}

///|
/// Return the first prefix ending at a well-known cache directory segment (e.g.
/// `playground/_build` or `ui/node_modules`). When `require_strict_parent` is true,
/// the final path segment is excluded so a bare symlink/file named `_build` is never
/// treated as a file inside a cache directory.
/// Never normalizes `\` to `/` and refuses any path containing `\` (git porcelain `-z`
/// always uses `/` as path separator on every OS, so `\` indicates a literal POSIX
/// filename that must never spoof a real cache path).
fn first_ignored_cache_dir_prefix(
  rel_path : String,
  require_strict_parent~ : Bool = false,
) -> String? {
  if rel_path.contains("\\") {
    return None
  }
  let clean = strip_trailing_slashes(rel_path)
  if clean.is_empty() {
    return None
  }
  let segs : Array[String] = []
  for part_v in clean.split("/") {
    let s = part_v.to_owned()
    if !s.is_empty() {
      segs.push(s)
    }
  }
  let limit = if require_strict_parent { segs.length() - 1 } else { segs.length() }
  if limit <= 0 {
    return None
  }
  let prefix_parts : Array[String] = []
  for i = 0; i < limit; i = i + 1 {
    let seg = segs[i]
    prefix_parts.push(seg)
    if is_ignored_cache_dir_name(seg) {
      return Some(prefix_parts.join("/"))
    }
  }
  None
}

///|
/// Verify every ancestor segment of `rel_dir` (including `rel_dir` itself) is a real
/// non-symlink `Directory` via `follow_symlink=false`.
/// - Returns `Ok(true)` ONLY when every segment is a confirmed non-symlink `Directory`.
/// - Returns `Err(symlink_rel_path)` if ANY segment along the path is a `SymLink`.
/// - Returns `Ok(false)` on any stat error, literal `\`, or non-directory component (fail closed).
async fn verify_cache_dir_chain_not_symlink(
  ws_real : String,
  rel_dir : String,
) -> Result[Bool, String] {
  if rel_dir.contains("\\") {
    return Ok(false)
  }
  let clean = strip_trailing_slashes(rel_dir)
  if clean.is_empty() {
    return Ok(false)
  }
  let parts : Array[String] = []
  for part_v in clean.split("/") {
    let s = part_v.to_owned()
    if !s.is_empty() {
      parts.push(s)
    }
  }
  if parts.is_empty() {
    return Ok(false)
  }
  let mut cur = ""
  for seg in parts {
    cur = if cur.is_empty() { seg } else { "\{cur}/\{seg}" }
    let abs = "\{ws_real}/\{cur}"
    let k = @fs.kind(abs, follow_symlink=false) catch { _ => return Ok(false) }
    match k {
      SymLink => return Err(cur)
      Directory => ()
      _ => return Ok(false)
    }
  }
  Ok(true)
}

///|
/// Verify every ancestor directory of an individual `!! <path>` file inside a cache dir
/// is a real non-symlink `Directory` and the leaf itself is NOT a `SymLink`.
/// Returns `Ok(true)` if safe to skip, `Err(symlink_rel_path)` if any symlink is found,
/// or `Ok(false)` on literal `\` or stat failure (fail closed).
async fn verify_cache_file_chain_not_symlink(
  ws_real : String,
  rel_path : String,
) -> Result[Bool, String] {
  if rel_path.contains("\\") {
    return Ok(false)
  }
  let clean = strip_trailing_slashes(rel_path)
  if clean.is_empty() {
    return Ok(false)
  }
  let parts : Array[String] = []
  for part_v in clean.split("/") {
    let s = part_v.to_owned()
    if !s.is_empty() {
      parts.push(s)
    }
  }
  if parts.length() < 2 {
    return Ok(false)
  }
  let mut cur = ""
  for i = 0; i < parts.length(); i = i + 1 {
    let seg = parts[i]
    cur = if cur.is_empty() { seg } else { "\{cur}/\{seg}" }
    let abs = "\{ws_real}/\{cur}"
    let k = @fs.kind(abs, follow_symlink=false) catch { _ => return Ok(false) }
    match k {
      SymLink => return Err(cur)
      Directory =>
        if i + 1 == parts.length() {
          return Ok(true)
        }
      _ =>
        if i + 1 < parts.length() {
          return Ok(false)
        }
    }
  }
  Ok(true)
}

///|
/// Bounded recursive walk inside a git-collapsed ignored directory (`!! dir/`) so
/// `audit_diff` detects malicious symlinks or secrets hidden under `.gitignore` rules.
/// Fail-Closed: charges BOTH files AND subdirectories against per-dir (`512`) and total (`2048`)
/// traversal budgets so an adversarial empty-directory tree cannot bypass truncation caps,
/// and records `root_ignored_dir` -> `AuditDiffTruncated` on any truncation or unreadable/unstatable dir.
async fn expand_ignored_dir_entries(
  ws_real : String,
  root_ignored_dir : String,
  rel_dir : String,
  out : Array[String],
  dir_budget : Ref[Int32],
  total_budget : Ref[Int32],
  truncated_dirs : Array[String],
  skip_ignored_cache_dirs~ : Bool = true,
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
  // Check whether the ignored directory path itself is a symlink (fail closed on stat error!)
  let dk_res : Result[@fs.FileKind, Error] = try {
    Ok(@fs.kind(abs_dir, follow_symlink=false))
  } catch {
    e => Err(e)
  }
  let dk = match dk_res {
    Ok(k) => k
    Err(_) => {
      if !truncated_dirs.contains(root_ignored_dir) {
        truncated_dirs.push(root_ignored_dir)
      }
      return
    }
  }
  if dk is SymLink {
    if !out.contains(clean_dir) {
      out.push(clean_dir)
      dir_budget.val -= 1
      total_budget.val -= 1
    }
    return
  }
  guard dk is Directory else {
    if !out.contains(clean_dir) {
      out.push(clean_dir)
      dir_budget.val -= 1
      total_budget.val -= 1
    }
    return
  }
  let dir_res : Result[@fs.Directory, Error] = try {
    Ok(@fs.opendir(abs_dir))
  } catch {
    e => Err(e)
  }
  let dir = match dir_res {
    Ok(d) => d
    Err(_) => {
      if !truncated_dirs.contains(root_ignored_dir) {
        truncated_dirs.push(root_ignored_dir)
      }
      return
    }
  }
  let subdirs : Array[String] = []
  let files : Array[String] = []
  let mut hit_cap = false
  while true {
    let entry_opt = dir.next(include_hidden=true, include_special=false) catch {
      _ => {
        hit_cap = true
        break
      }
    }
    match entry_opt {
      None => break
      Some(entry) => {
        let name = entry.name
        let child_rel = "\{clean_dir}/\{name}"
        let child_abs = "\{ws_real}/\{child_rel}"
        // Only probe `@fs.kind` ahead of budget accounting for candidate cache dirs
        // that are NOT inside secret/protected subtrees and contain no literal `\`.
        if skip_ignored_cache_dirs &&
          is_ignored_cache_dir_name(name) &&
          !child_rel.contains("\\") &&
          !is_secret_path(child_rel) &&
          !is_protected_path(child_rel) &&
          !is_read_protected_path(child_rel) {
          let probe_ok : Bool = try {
            @fs.kind(child_abs, follow_symlink=false) is Directory
          } catch {
            _ => false
          }
          if probe_ok {
            continue
          }
        }
        if out.length() + files.length() >= MaxAuditIgnoredEntries ||
          dir_budget.val <= 0 ||
          total_budget.val <= 0 {
          hit_cap = true
          break
        }
        // Charge EVERY discovered non-skipped entry (including subdirectories & unstatable entries)
        dir_budget.val -= 1
        total_budget.val -= 1
        let ck_res : Result[@fs.FileKind, Error] = try {
          Ok(@fs.kind(child_abs, follow_symlink=false))
        } catch {
          e => Err(e)
        }
        match ck_res {
          Ok(Directory) => subdirs.push(child_rel)
          Ok(_) => files.push(child_rel)
          Err(_) => {
            hit_cap = true
            files.push(child_rel)
          }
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
      skip_ignored_cache_dirs~,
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
/// 4. Fail-Closed on ignored-directory walk truncation (`AuditDiffTruncated`, counting both files & dirs),
///    while skipping verified non-symlink build/dependency cache directories when
///    `skip_ignored_cache_dirs=true` (default) without disabling `.env` / symlink auditing or
///    corrupting `saw_non_delete`.
///|
async fn read_git_head_manifest_bounded(
  ws_real_norm : String,
  mf_rel : String,
  valid_git_dir : String?,
) -> (String?, Bool) {
  let (sz_code, sz_out) = run_git_ro(
    ws_real_norm,
    ["cat-file", "-s", "HEAD:\{mf_rel}"],
    git_dir=valid_git_dir,
  )
  let head_size_opt : Int64? = if sz_code == 0 {
    let parsed_sz : Int64? = try {
      Some(parse_i64_strict(sz_out.trim().to_owned()))
    } catch {
      _ => None
    }
    parsed_sz
  } else {
    None
  }
  match head_size_opt {
    Some(sz) if sz >= 0L && sz <= MaxManifestBytes => {
      let (code, raw_bytes) = run_git_ro_bytes(
        ws_real_norm,
        ["show", "HEAD:\{mf_rel}"],
        git_dir=valid_git_dir,
      )
      if code == 0 && raw_bytes.length().to_int64() <= MaxManifestBytes {
        let dec : String? = try {
          Some(@utf8.decode(raw_bytes))
        } catch {
          _ => None
        }
        (dec.map(strip_utf8_bom), false)
      } else {
        (None, code == 0)
      }
    }
    Some(sz) if sz > MaxManifestBytes => (None, true)
    _ => (None, false)
  }
}

///|
/// Build an isolated L3 `audit_diff` snapshot (without mutating `WorkspaceSnapshotCache`),
/// gating `ignore_manifest_dirs` and `auto_clean_ignored_dirs` against git `HEAD` whenever
/// a root guard policy file changed or `include_ignored=false` could hide a `.gitignore`d policy.
async fn build_audit_diff_snapshot(
  ws_real_norm : String,
  prev_snap_opt : WorkspaceSnapshot?,
  valid_git_dir : String?,
  policy_file_changed : Bool,
  can_use_head_git : Bool,
) -> WorkspaceSnapshot {
  let mut verify_head_policy = policy_file_changed
  if !verify_head_policy && can_use_head_git {
    for fname in [".guard-policy.json", ".guard-release.json"] {
      let exists_on_disk : Bool = try {
        let _ = @fs.kind("\{ws_real_norm}/\{fname}", follow_symlink=false)
        true
      } catch {
        _ => false
      }
      if exists_on_disk {
        let (hcode, _) = run_git_ro(
          ws_real_norm,
          ["rev-parse", "--verify", "HEAD"],
          git_dir=valid_git_dir,
        )
        if hcode == 0 {
          verify_head_policy = true
        }
        break
      }
    }
  }
  if verify_head_policy {
    let trusted_ignore_dirs : Array[String] = []
    let trusted_auto_clean_dirs : Array[String] = []
    if can_use_head_git {
      for fname in [".guard-policy.json", ".guard-release.json"] {
        let (htxt_opt, _) = read_git_head_manifest_bounded(
          ws_real_norm,
          fname,
          valid_git_dir,
        )
        match htxt_opt {
          Some(txt) =>
            match parse_guard_policy_strict(txt) {
              Ok((ac, _, ign)) => {
                for d in ac {
                  if !trusted_auto_clean_dirs.contains(d) {
                    trusted_auto_clean_dirs.push(d)
                  }
                }
                for d in ign {
                  if !trusted_ignore_dirs.contains(d) {
                    trusted_ignore_dirs.push(d)
                  }
                }
              }
              Err(_) => ()
            }
          None => ()
        }
      }
    }
    build_workspace_snapshot(
      ws_real_norm,
      prev_snap_opt,
      ignore_dirs_override=Some(trusted_ignore_dirs),
      auto_clean_dirs_override=Some(trusted_auto_clean_dirs),
    )
  } else {
    build_workspace_snapshot(ws_real_norm, prev_snap_opt)
  }
}

///|
/// When `include_ignored=false` on a git repo, identify discovered manifests absent from `HEAD`
/// (e.g. `.gitignore`-hidden decoy manifests) and mark them in `changed_mf_set`.
async fn mark_non_head_ignored_manifests(
  ws_real_norm : String,
  valid_git_dir : String?,
  manifest_paths : Array[String],
  changed_mf_set : Map[String, Bool],
) -> Bool {
  let mut found_any = false
  let total_mfs = manifest_paths.length()
  let mut offset = 0
  while offset < total_mfs {
    let args : Array[String] = [
      "ls-tree", "-r", "--name-only", "-z", "HEAD", "--",
    ]
    let chunk : Array[String] = []
    let end_idx = if offset + 64 < total_mfs { offset + 64 } else { total_mfs }
    for idx = offset; idx < end_idx; idx = idx + 1 {
      let mp = manifest_paths[idx]
      args.push(mp)
      chunk.push(mp)
    }
    let (lcode, lout) = run_git_ro(ws_real_norm, args, git_dir=valid_git_dir)
    if lcode == 0 {
      let in_head_lower : Map[String, Bool] = Map([])
      for tok in lout.split("\u0000") {
        let s = tok.to_owned()
        if !s.is_empty() {
          in_head_lower[ascii_lower(s)] = true
        }
      }
      for mp in chunk {
        let low_mp = ascii_lower(mp)
        if !in_head_lower.contains(low_mp) && !changed_mf_set.contains(low_mp) {
          changed_mf_set[low_mp] = true
          found_any = true
        }
      }
    } else {
      break
    }
    offset = end_idx
  }
  found_any
}

///|
/// Pure async batch reader for git `HEAD` versions of changed manifests.
async fn read_changed_head_manifests(
  ws_real_norm : String,
  valid_git_dir : String?,
  changed_manifests : Array[(String, Bool)],
) -> Array[(String?, Bool)] {
  let out : Array[(String?, Bool)] = []
  for pair in changed_manifests {
    out.push(read_git_head_manifest_bounded(ws_real_norm, pair.0, valid_git_dir))
  }
  out
}

///|
/// Synchronous L3 HEAD manifest recovery & clean `head_pkg_by_dir` assembly.
fn recover_head_manifests_sync(
  staged : @latticelog.Engine,
  snap : WorkspaceSnapshot,
  prev_snap_opt : WorkspaceSnapshot?,
  changed_manifests : Array[(String, Bool)],
  changed_mf_set : Map[String, Bool],
  newly_added_targets : Map[String, Bool],
  can_use_head_git : Bool,
  head_reads : Array[(String?, Bool)],
  head_pkg_by_dir : Map[String, String],
) -> Unit {
  let merged_modules : Array[(String, String)] = []
  let merged_existing_pkgs : Map[String, Bool] = Map([])
  let merged_pkg_imports : Array[(String, Array[String])] = []
  let head_polyglot_records : Array[(String, String, ParsedManifest)] = []
  let recovered_raw_release_pkgs : Array[String] = []
  for rpkg in snap.release_pkgs {
    if !recovered_raw_release_pkgs.contains(rpkg) {
      recovered_raw_release_pkgs.push(rpkg)
    }
  }
  for _, rec in snap.manifest_records {
    let is_changed = changed_mf_set.contains(ascii_lower(rec.rel_path))
    match rec.parsed {
      ModOk(m) => merged_modules.push((rec.rel_dir, m))
      PkgOk(pkg_name, raw_imports) => {
        merged_existing_pkgs[pkg_name] = true
        merged_pkg_imports.push((pkg_name, raw_imports))
        if !is_changed {
          head_pkg_by_dir[rec.rel_dir] = pkg_name
        }
      }
      JsPkgOk(_)
      | PnpmWorkspaceOk(_)
      | CargoOk(_)
      | PyProjectOk(_)
      | GoModOk(_)
      | GoWorkOk(_) =>
        if !is_changed {
          head_polyglot_records.push((rec.rel_dir, rec.rel_path, rec.parsed))
        }
      _ => ()
    }
  }
  for _, pkg_name in snap.pkg_by_dir {
    merged_existing_pkgs[pkg_name] = true
  }
  match prev_snap_opt {
    Some(prev) =>
      for _, pkg_name in prev.pkg_by_dir {
        merged_existing_pkgs[pkg_name] = true
      }
    None => ()
  }

  let mut recovered_any_head = false
  let mut recovered_polyglot_head = false
  for idx = 0; idx < changed_manifests.length(); idx = idx + 1 {
    let pair = changed_manifests[idx]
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
      let (head_txt_opt, head_oversized) = head_reads[idx]
      if head_oversized {
        let _ = staged.add_fact("UnverifiedManifestChange", [Str(mf_rel)]) catch {
          _ => false
        }
      } else if head_txt_opt is Some(txt) {
        recovered_any_head = true
        if base == ".guard-policy.json" || base == ".guard-release.json" {
          match parse_guard_policy_strict(txt) {
            Ok((_, rp, _)) =>
              for rpkg in rp {
                if !recovered_raw_release_pkgs.contains(rpkg) {
                  recovered_raw_release_pkgs.push(rpkg)
                }
                let _ = staged.add_fact("PublicReleasePkg", [Str(rpkg)]) catch {
                  _ => false
                }
              }
            Err(_) => ()
          }
        } else {
          let pm = parse_manifest_text(rel_dir, base, txt)
          match pm {
            ModOk(mod_name) => merged_modules.push((rel_dir, mod_name))
            PkgOk(pkg_name, raw_imports) => {
              head_pkg_by_dir[rel_dir] = pkg_name
              merged_existing_pkgs[pkg_name] = true
              merged_pkg_imports.push((pkg_name, raw_imports))
            }
            JsPkgOk(_)
            | PnpmWorkspaceOk(_)
            | CargoOk(_)
            | PyProjectOk(_)
            | GoModOk(_)
            | GoWorkOk(_) => {
              recovered_polyglot_head = true
              head_polyglot_records.push((rel_dir, "HEAD:\{mf_rel}", pm))
            }
            _ => ()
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
    for entry in merged_pkg_imports {
      let pkg_name = entry.0
      let resolved = resolve_raw_imports_to_deps(
        pkg_name,
        entry.1,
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
  if recovered_polyglot_head || !head_polyglot_records.is_empty() {
    let merged_declared_names : Map[String, Array[String]] = Map([])
    let recovered_polyglot_edges : Map[String, Array[(String, String)]] = Map(
      [],
    )
    resolve_polyglot_manifests(
      head_polyglot_records,
      head_pkg_by_dir,
      merged_declared_names,
      recovered_polyglot_edges,
    )
    for _, edges in recovered_polyglot_edges {
      for edge in edges {
        let _ = staged.add_fact("PkgDep", [Str(edge.0), Str(edge.1)]) catch {
          _ => false
        }
      }
    }
    for rpkg in recovered_raw_release_pkgs {
      for mapped_pkg in merged_declared_names.get(rpkg).unwrap_or([]) {
        if !mapped_pkg.is_empty() {
          let _ = staged.add_fact("PublicReleasePkg", [Str(mapped_pkg)]) catch {
            _ => false
          }
        }
      }
      let norm_r = pep503_normalize(rpkg)
      if norm_r != rpkg {
        for mapped_pkg in merged_declared_names.get(norm_r).unwrap_or([]) {
          if !mapped_pkg.is_empty() {
            let _ = staged.add_fact("PublicReleasePkg", [Str(mapped_pkg)]) catch {
              _ => false
            }
          }
        }
      }
    }
  }
}

///|
async fn prepare_audit_diff_engine(
  cache : WorkspaceSnapshotCache,
  ws : String,
  changed_paths_opt : Array[String]?,
  git_dir_opt : String?,
  include_ignored~ : Bool = true,
  skip_ignored_cache_dirs~ : Bool = true,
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
        if (xy == "!!" || xy == "??") && p.has_suffix("/") {
          let root_dir = strip_trailing_slashes(p)
          if xy == "!!" && skip_ignored_cache_dirs && !p.contains("\\") {
            match first_ignored_cache_dir_prefix(root_dir) {
              Some(cache_prefix) =>
                if !is_secret_path(cache_prefix) &&
                  !is_protected_path(cache_prefix) &&
                  !is_read_protected_path(cache_prefix) &&
                  !is_secret_path(root_dir) &&
                  !is_protected_path(root_dir) &&
                  !is_read_protected_path(root_dir) {
                  match verify_cache_dir_chain_not_symlink(ws_real_norm, root_dir) {
                    Ok(true) => continue
                    Err(sym_path) => {
                      if !changed_paths.contains(sym_path) {
                        changed_paths.push(sym_path)
                      }
                      if sym_path != root_dir && !changed_paths.contains(root_dir) {
                        changed_paths.push(root_dir)
                      }
                      saw_non_delete = true
                      continue
                    }
                    Ok(false) => {
                      if !truncated_dirs.contains(root_dir) {
                        truncated_dirs.push(root_dir)
                      }
                      saw_non_delete = true
                      continue
                    }
                  }
                }
              None => ()
            }
          }
          let before_len = changed_paths.length()
          let before_trunc = truncated_dirs.length()
          let budget : Ref[Int32] = { val: MaxAuditIgnoredPerDir }
          expand_ignored_dir_entries(
            ws_real_norm,
            root_dir,
            root_dir,
            changed_paths,
            budget,
            total_ignored_budget,
            truncated_dirs,
            skip_ignored_cache_dirs=xy == "!!" && skip_ignored_cache_dirs,
          )
          if changed_paths.length() > before_len ||
            truncated_dirs.length() > before_trunc {
            saw_non_delete = true
          }
        } else {
          if xy == "!!" &&
            skip_ignored_cache_dirs &&
            !p.contains("\\") &&
            !is_secret_path(p) &&
            !is_read_protected_path(p) {
            match first_ignored_cache_dir_prefix(p, require_strict_parent=true) {
              Some(cache_prefix) =>
                if !is_secret_path(cache_prefix) &&
                  !is_protected_path(cache_prefix) &&
                  !is_read_protected_path(cache_prefix) {
                  match verify_cache_file_chain_not_symlink(ws_real_norm, p) {
                    Ok(true) => continue
                    Err(sym_path) => {
                      if !changed_paths.contains(sym_path) {
                        changed_paths.push(sym_path)
                      }
                      if sym_path != p && !changed_paths.contains(p) {
                        changed_paths.push(p)
                      }
                      saw_non_delete = true
                      continue
                    }
                    Ok(false) => ()
                  }
                }
              None => ()
            }
          }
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

  // Inspect changed manifests BEFORE building the snapshot so container edits to
  // `.guard-policy.json` (`ignore_manifest_dirs`) can NEVER blind BFS discovery!
  let can_use_head_git = changed_paths_opt is None || valid_git_dir is Some(_)
  let mut policy_file_changed = false
  let candidate_manifests : Array[(String, Bool)] = []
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
      let base_low = basename_posix(ascii_lower(np))
      if base_low == ".guard-policy.json" || base_low == ".guard-release.json" {
        policy_file_changed = true
      }
      let is_del = deleted_targets.get(np) is Some(true) ||
        deleted_targets.get(cp) is Some(true)
      candidate_manifests.push((np, is_del))
    }
  }

  let snap = build_audit_diff_snapshot(
    ws_real_norm,
    prev_snap_opt,
    valid_git_dir,
    policy_file_changed,
    can_use_head_git,
  )
  let cache_hit = false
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

  // Union pre-execution snapshot `PkgDep` and `PublicReleasePkg` facts (if cached) so container-side
  // deletion/emptying of manifests cannot erase blast-radius edges during audit_diff.
  // CRITICAL: NEVER merge `prev.pkg_by_dir` into `snap.pkg_by_dir` or `head_pkg_by_dir` — keep all
  // three maps strictly separate so neither a newly-added decoy nor a deleted ghost decoy cached in
  // `prev` can ever shadow parent ownership!
  let head_pkg_by_dir : Map[String, String] = Map([])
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
    }
    None => ()
  }

  // Cold-process L3 manifest protection & read-only HEAD recovery:
  // Defends against container deleting, emptying, or tampering with MoonBit or polyglot manifests
  // even when `audit_diff` runs in a fresh cold process with `prev_snap_opt == None`.
  let changed_manifests : Array[(String, Bool)] = []
  let changed_mf_set : Map[String, Bool] = Map([])
  for pair in candidate_manifests {
    let np = pair.0
    let base_low = basename_posix(ascii_lower(np))
    let d_raw = dirname_posix(np)
    let rel_dir = if d_raw == "." { "" } else { d_raw }
    let is_root_policy = rel_dir.is_empty() &&
      (base_low == ".guard-policy.json" || base_low == ".guard-release.json")
    if !is_root_policy &&
      !rel_dir.is_empty() &&
      is_ignored_manifest_dir_path(rel_dir, snap.ignore_manifest_dirs) {
      continue
    }
    changed_manifests.push(pair)
    changed_mf_set[ascii_lower(np)] = true
  }
  let has_non_head_ignored_mf = if can_use_head_git &&
    !snap.manifest_paths.is_empty() {
    mark_non_head_ignored_manifests(
      ws_real_norm,
      valid_git_dir,
      snap.manifest_paths,
      changed_mf_set,
    )
  } else {
    false
  }
  if !changed_manifests.is_empty() || has_non_head_ignored_mf {
    let head_reads = if can_use_head_git && !changed_manifests.is_empty() {
      read_changed_head_manifests(ws_real_norm, valid_git_dir, changed_manifests)
    } else {
      []
    }
    recover_head_manifests_sync(
      staged,
      snap,
      prev_snap_opt,
      changed_manifests,
      changed_mf_set,
      newly_added_targets,
      can_use_head_git,
      head_reads,
      head_pkg_by_dir,
    )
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
    let prev_pbd_opt : Map[String, String]? = match prev_snap_opt {
      Some(prev) =>
        if prev.pkg_by_dir.is_empty() {
          None
        } else {
          Some(prev.pkg_by_dir)
        }
      None => None
    }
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
        pkg_by_dir_override=Some(snap.pkg_by_dir),
        head_pkg_by_dir=if head_pkg_by_dir.is_empty() {
          None
        } else {
          Some(head_pkg_by_dir)
        },
        prev_pkg_by_dir=prev_pbd_opt,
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

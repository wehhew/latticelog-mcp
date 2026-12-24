///|
/// Immutable manifest snapshot cache (`WorkspaceSnapshotCache`) for `wehhew/latticelog_mcp`.
///
/// Tracks ONLY manifest files (`moon.mod`, `moon.mod.json`, `moon.pkg`, `moon.pkg.json`,
/// `.guard-policy.json`, `.guard-release.json`) — never walks or stores all `.mbt` files.
/// Whenever any tracked manifest is added, removed, or modified, a brand-new immutable
/// base `@latticelog.Engine` is built and atomically swapped in (dropping the old base to
/// eliminate `ValTable` `string_bytes` leakage and shared-fact `retract` hazards).
///
/// Fail-Closed guarantees:
/// - Corrupt manifest syntax preserves `last_good_deps` (preventing attackers from cutting
///   `PkgDep` chains) AND injects `ManifestParseError(pkg_dir, path)` -> `DenyReason("corrupt_manifest", path)`.
/// - Engine construction/loading failures (e.g. `E017`) store `snapshot_engine = None` +
///   `snapshot_error = Some(...)` so subsequent requests fail closed instead of reusing stale state.

///|
const MaxWorkspaceSnapshots : Int32 = 8

///|
const RootSentinelPkg : String = "<repo-root>"

///|
priv struct WorkspaceSnapshot {
  ws_real_norm : String
  manifest_hashes : Map[String, String]
  last_good_deps : Map[String, Array[(String, String)]]
  last_good_modules : Map[String, (String, String)]
  last_good_auto_clean : Map[String, Array[String]]
  last_good_release_pkgs : Map[String, Array[String]]
  all_pkg_deps : Array[(String, String)]
  pkg_by_dir : Map[String, String]
  auto_clean_dirs : Array[String]
  release_pkgs : Array[String]
  corrupt_manifests : Array[(String, String)]
  snapshot_rev : Int64
  snapshot_engine : @latticelog.Engine?
  snapshot_error : String?
  mut last_used_seq : Int64
}

///|
priv struct WorkspaceSnapshotCache {
  entries : Map[String, WorkspaceSnapshot]
  mut seq : Int64
}

///|
fn WorkspaceSnapshotCache::new() -> WorkspaceSnapshotCache {
  { entries: Map([]), seq: 0L }
}

///|
fn WorkspaceSnapshotCache::touch(
  self : WorkspaceSnapshotCache,
  snap : WorkspaceSnapshot,
) -> Unit {
  self.seq += 1L
  snap.last_used_seq = self.seq
}

///|
fn WorkspaceSnapshotCache::put(
  self : WorkspaceSnapshotCache,
  snap : WorkspaceSnapshot,
) -> Unit {
  if !self.entries.contains(snap.ws_real_norm) &&
    self.entries.length() >= MaxWorkspaceSnapshots {
    let mut victim_key : String? = None
    let mut victim_seq : Int64 = 9223372036854775807L
    for k, v in self.entries {
      if v.last_used_seq < victim_seq {
        victim_seq = v.last_used_seq
        victim_key = Some(k)
      }
    }
    match victim_key {
      Some(vk) => self.entries.remove(vk)
      None => ()
    }
  }
  self.touch(snap)
  self.entries[snap.ws_real_norm] = snap
}

///|
/// Fast deterministic FNV-1a 64-bit content fingerprint (`"<len>:<hash>"`) over raw bytes.
/// Ensures in-place manifest edits with identical mtime and byte length are always detected.
fn fingerprint_bytes(bytes : Bytes) -> String {
  let mut h : UInt64 = 0xcbf29ce484222325UL
  let prime : UInt64 = 0x100000001b3UL
  for b in bytes {
    h = (h ^ b.to_uint64()) * prime
  }
  "\{bytes.length()}:\{h}"
}

///|
fn fingerprint_text(s : String) -> String {
  fingerprint_bytes(@utf8.encode(s))
}

///|
fn is_ident_start_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

///|
fn is_ident_cont_char(c : Char) -> Bool {
  is_ident_start_char(c) || (c >= '0' && c <= '9') || c == '-'
}

///|
fn skip_ws_chars(h : Array[Char], start : Int) -> Int {
  let mut k = start
  let n = h.length()
  while k < n && (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r') {
    k += 1
  }
  k
}

///|
/// Strict structural check of balanced delimiters and string literals for MoonBit DSL manifests.
/// Strips `//` line comments while validating every string literal closes on the same line.
fn validate_dsl_lex_structure(text : String) -> Result[String, String] {
  let out = StringBuilder()
  let delim_stack : Array[Char] = []
  let lines : Array[String] = []
  for lv in text.split("\n") {
    lines.push(lv.to_owned())
  }
  for line in lines {
    let chars = line.to_array()
    let n = chars.length()
    let mut i = 0
    while i < n {
      let c = chars[i]
      if c == '/' && i + 1 < n && chars[i + 1] == '/' {
        break
      }
      if c == '"' {
        out.write_char(c)
        i += 1
        let mut esc = false
        let mut closed = false
        while i < n {
          let sc = chars[i]
          out.write_char(sc)
          if esc {
            esc = false
          } else if sc == '\\' {
            esc = true
          } else if sc == '"' {
            closed = true
            i += 1
            break
          }
          i += 1
        }
        if !closed {
          return Err("unterminated string literal")
        }
        continue
      }
      if c == '{' || c == '(' || c == '[' {
        delim_stack.push(c)
      } else if c == '}' || c == ')' || c == ']' {
        if delim_stack.is_empty() {
          return Err("unmatched closing delimiter '\{c}'")
        }
        let open = delim_stack.pop().unwrap()
        let ok = (open == '{' && c == '}') ||
          (open == '(' && c == ')') ||
          (open == '[' && c == ']')
        if !ok {
          return Err("mismatched delimiter '\{open}' vs '\{c}'")
        }
      }
      out.write_char(c)
      i += 1
    }
    out.write_char('\n')
  }
  if !delim_stack.is_empty() {
    let unclosed = delim_stack[delim_stack.length() - 1]
    return Err("unclosed delimiter '\{unclosed}'")
  }
  Ok(out.to_string())
}

///|
/// Strict `moon.mod` / `moon.mod.json` parser.
/// Returns `Ok(module_name)` or `Err(reason)` on syntax/structure corruption.
fn parse_moon_mod_strict(text : String, is_json : Bool) -> Result[String, String] {
  let trimmed = text.trim().to_owned()
  if trimmed.is_empty() {
    return Err("empty moon.mod manifest")
  }
  if is_json || trimmed.has_prefix("{") {
    let parsed = @json.parse(trimmed) catch {
      err => return Err("invalid JSON in moon.mod: \{err}")
    }
    match parsed {
      Object(m) =>
        match j_get_str(m, "name") {
          Some(n) if !n.trim().to_owned().is_empty() => Ok(n.trim().to_owned())
          _ => Err("moon.mod JSON missing non-empty string 'name'")
        }
      _ => Err("moon.mod JSON root must be an object")
    }
  } else {
    let clean = match validate_dsl_lex_structure(text) {
      Ok(s) => s
      Err(e) => return Err("moon.mod syntax error: \{e}")
    }
    match parse_moon_mod_name(clean) {
      Some(name) => Ok(name)
      None => Err("moon.mod missing valid name = \"...\"")
    }
  }
}

///|
/// Parse one quoted string starting at `h[start] == '"'`.
/// Returns `Ok((decoded, next_idx))` or `Err(reason)`.
fn read_quoted_string_at(
  h : Array[Char],
  start : Int,
) -> Result[(String, Int), String] {
  let n = h.length()
  if start >= n || h[start] != '"' {
    return Err("expected string literal")
  }
  let sb = StringBuilder()
  let mut i = start + 1
  let mut esc = false
  while i < n {
    let c = h[i]
    if esc {
      sb.write_char(c)
      esc = false
    } else if c == '\\' {
      esc = true
    } else if c == '"' {
      return Ok((sb.to_string(), i + 1))
    } else if c == '\n' || c == '\r' {
      return Err("unterminated string literal")
    } else {
      sb.write_char(c)
    }
    i += 1
  }
  Err("unterminated string literal")
}

///|
/// Strict `moon.pkg` / `moon.pkg.json` parser.
/// Validates top-level DSL structure and every `import { ... }` block; skips `for "test"` / `for "wbtest"`.
fn parse_moon_pkg_strict(
  text : String,
  is_json : Bool,
) -> Result[Array[String], String] {
  let out : Array[String] = []
  let trimmed = text.trim().to_owned()
  if trimmed.is_empty() {
    if is_json {
      return Err("empty moon.pkg.json")
    }
    return Ok(out)
  }
  if is_json || trimmed.has_prefix("{") {
    let parsed = @json.parse(trimmed) catch {
      err => return Err("invalid JSON in moon.pkg: \{err}")
    }
    guard parsed is Object(m) else {
      return Err("moon.pkg JSON root must be an object")
    }
    match m.get("import") {
      None => ()
      Some(Array(arr)) =>
        for item in arr {
          let path_opt = match item {
            String(s) => Some(s)
            Object(im) => j_get_str(im, "path")
            _ => return Err("invalid entry in moon.pkg.json 'import'")
          }
          match path_opt {
            Some(p) if !p.is_empty() => if !out.contains(p) { out.push(p) }
            _ => return Err("empty or invalid path in moon.pkg.json 'import'")
          }
        }
      Some(_) => return Err("moon.pkg.json 'import' must be an array")
    }
    for test_key in ["test-import", "wbtest-import"] {
      match m.get(test_key) {
        None => ()
        Some(Array(arr)) =>
          for item in arr {
            match item {
              String(_) => ()
              Object(im) =>
                if j_get_str(im, "path") is None {
                  return Err("invalid entry in moon.pkg.json '\{test_key}'")
                }
              _ => return Err("invalid entry in moon.pkg.json '\{test_key}'")
            }
          }
        Some(_) => return Err("moon.pkg.json '\{test_key}' must be an array")
      }
    }
    return Ok(out)
  }

  let clean = match validate_dsl_lex_structure(text) {
    Ok(s) => s
    Err(e) => return Err("moon.pkg syntax error: \{e}")
  }
  let h = clean.to_array()
  let n = h.length()
  let mut i = skip_ws_chars(h, 0)
  while i < n {
    // Support top-level attribute directives like `#cfg(not(target="js"))`
    if h[i] == '#' {
      i += 1
      if i >= n || !is_ident_start_char(h[i]) {
        return Err("expected attribute identifier after '#' in moon.pkg")
      }
      while i < n && is_ident_cont_char(h[i]) {
        i += 1
      }
      i = skip_ws_chars(h, i)
      if i < n && h[i] == '(' {
        let mut depth = 0
        while i < n {
          let ch = h[i]
          if ch == '"' {
            match read_quoted_string_at(h, i) {
              Ok((_, next_i)) => {
                i = next_i
                continue
              }
              Err(e) => return Err(e)
            }
          }
          if ch == '(' || ch == '{' || ch == '[' {
            depth += 1
          } else if ch == ')' || ch == '}' || ch == ']' {
            depth -= 1
            if depth == 0 {
              i += 1
              break
            }
          }
          i += 1
        }
        i = skip_ws_chars(h, i)
      }
      continue
    }
    if !is_ident_start_char(h[i]) {
      return Err("unexpected top-level token '\{h[i]}' in moon.pkg")
    }
    let id_sb = StringBuilder()
    while i < n && is_ident_cont_char(h[i]) {
      id_sb.write_char(h[i])
      i += 1
    }
    let ident = id_sb.to_string()
    i = skip_ws_chars(h, i)
    if ident == "import" {
      if i >= n || h[i] != '{' {
        return Err("expected '{' after 'import' in moon.pkg")
      }
      i += 1
      let block_imports : Array[String] = []
      while true {
        i = skip_ws_chars(h, i)
        if i >= n {
          return Err("unclosed import block in moon.pkg")
        }
        if h[i] == '}' {
          i += 1
          break
        }
        if h[i] == ',' {
          i += 1
          continue
        }
        if h[i] != '"' {
          return Err("expected quoted import path inside import block, got '\{h[i]}'")
        }
        let (imp_raw, next_i) = match read_quoted_string_at(h, i) {
          Ok(pair) => pair
          Err(e) => return Err("invalid import string in moon.pkg: \{e}")
        }
        let imp = imp_raw.trim().to_owned()
        if imp.is_empty() {
          return Err("empty import path in moon.pkg")
        }
        if !block_imports.contains(imp) {
          block_imports.push(imp)
        }
        i = skip_ws_chars(h, next_i)
        // Optional alias: `@alias`, `@pkg/alias`, `as @alias`, `as @pkg/alias`, or `as alias`
        if i < n && h[i] == '@' {
          i += 1
          if i >= n || !is_ident_start_char(h[i]) {
            return Err("expected alias identifier after '@' in import block")
          }
          while i < n {
            while i < n && is_ident_cont_char(h[i]) {
              i += 1
            }
            if i < n && h[i] == '/' {
              i += 1
              if i >= n || !is_ident_start_char(h[i]) {
                return Err("expected alias segment after '/' in import block")
              }
            } else {
              break
            }
          }
          i = skip_ws_chars(h, i)
        } else if i + 2 <= n &&
          h[i] == 'a' &&
          h[i + 1] == 's' &&
          (i + 2 == n || !is_ident_cont_char(h[i + 2])) {
          i = skip_ws_chars(h, i + 2)
          if i < n && h[i] == '@' {
            i += 1
          }
          if i >= n || !is_ident_start_char(h[i]) {
            return Err("expected alias identifier after 'as' in import block")
          }
          while i < n {
            while i < n && is_ident_cont_char(h[i]) {
              i += 1
            }
            if i < n && h[i] == '/' {
              i += 1
              if i >= n || !is_ident_start_char(h[i]) {
                return Err("expected alias segment after '/' in import block")
              }
            } else {
              break
            }
          }
          i = skip_ws_chars(h, i)
        }
        if i < n && h[i] == ',' {
          i += 1
        } else if i < n && h[i] != '}' && h[i] != '"' {
          return Err("unexpected token '\{h[i]}' in import block")
        }
      }
      // Check optional `for "test"` / `for "wbtest"` / `for "..."`
      let after_ws = skip_ws_chars(h, i)
      if after_ws + 3 <= n &&
        h[after_ws] == 'f' &&
        h[after_ws + 1] == 'o' &&
        h[after_ws + 2] == 'r' &&
        (after_ws + 3 == n || !is_ident_cont_char(h[after_ws + 3])) {
        let scope_pos = skip_ws_chars(h, after_ws + 3)
        let (scope_raw, next_after_scope) = match read_quoted_string_at(h, scope_pos) {
          Ok(pair) => pair
          Err(e) => return Err("invalid 'for' scope in moon.pkg: \{e}")
        }
        let scope = scope_raw.trim().to_owned()
        if scope != "test" && scope != "wbtest" {
          for imp in block_imports {
            if !out.contains(imp) {
              out.push(imp)
            }
          }
        }
        i = skip_ws_chars(h, next_after_scope)
      } else {
        for imp in block_imports {
          if !out.contains(imp) {
            out.push(imp)
          }
        }
        i = after_ws
      }
    } else if i < n && (h[i] == '(' || h[i] == '{') {
      // Skip balanced call/block declaration: options(...), pkgtype(...), rule(...), dev_build(...)
      let mut depth = 0
      while i < n {
        let ch = h[i]
        if ch == '"' {
          match read_quoted_string_at(h, i) {
            Ok((_, next_i)) => {
              i = next_i
              continue
            }
            Err(e) => return Err(e)
          }
        }
        if ch == '(' || ch == '{' || ch == '[' {
          depth += 1
        } else if ch == ')' || ch == '}' || ch == ']' {
          depth -= 1
          if depth == 0 {
            i += 1
            break
          }
        }
        i += 1
      }
      i = skip_ws_chars(h, i)
    } else if i < n && h[i] == '=' {
      // Key = value assignment (string, number, bool, array, or object)
      i = skip_ws_chars(h, i + 1)
      if i >= n {
        return Err("missing value after '=' for '\{ident}' in moon.pkg")
      }
      if h[i] == '"' {
        match read_quoted_string_at(h, i) {
          Ok((_, next_i)) => i = skip_ws_chars(h, next_i)
          Err(e) => return Err(e)
        }
      } else if h[i] == '[' || h[i] == '{' || h[i] == '(' {
        let mut depth = 0
        while i < n {
          let ch = h[i]
          if ch == '"' {
            match read_quoted_string_at(h, i) {
              Ok((_, next_i)) => {
                i = next_i
                continue
              }
              Err(e) => return Err(e)
            }
          }
          if ch == '[' || ch == '{' || ch == '(' {
            depth += 1
          } else if ch == ']' || ch == '}' || ch == ')' {
            depth -= 1
            if depth == 0 {
              i += 1
              break
            }
          }
          i += 1
        }
        i = skip_ws_chars(h, i)
      } else {
        // Primitive literal (number / bool / ident) until whitespace or newline
        let val_start = i
        while i < n &&
          h[i] != ' ' &&
          h[i] != '\t' &&
          h[i] != '\n' &&
          h[i] != '\r' {
          i += 1
        }
        if i == val_start {
          return Err("empty value for '\{ident}' in moon.pkg")
        }
        i = skip_ws_chars(h, i)
      }
    } else {
      return Err("unexpected statement syntax after '\{ident}' in moon.pkg")
    }
  }
  Ok(out)
}

///|
/// Strict `.guard-policy.json` / `.guard-release.json` parser.
fn parse_guard_policy_strict(
  text : String,
) -> Result[(Array[String], Array[String]), String] {
  let parsed = @json.parse(text) catch {
    err => return Err("invalid JSON in guard policy: \{err}")
  }
  guard parsed is Object(m) else {
    return Err("guard policy JSON root must be an object")
  }
  let auto_clean : Array[String] = []
  let release_pkgs : Array[String] = []
  match m.get("auto_clean_ignored_dirs") {
    None => ()
    Some(Array(arr)) =>
      for it in arr {
        match it {
          String(s) => {
            let n = norm_slash(s)
            if !n.is_empty() && !auto_clean.contains(n) {
              auto_clean.push(n)
            }
          }
          _ => return Err("auto_clean_ignored_dirs entries must be strings")
        }
      }
    Some(_) => return Err("auto_clean_ignored_dirs must be an array")
  }
  match m.get("public_release_pkgs") {
    None => ()
    Some(Array(arr)) =>
      for it in arr {
        match it {
          String(s) =>
            if !s.is_empty() && !release_pkgs.contains(s) {
              release_pkgs.push(s)
            }
          _ => return Err("public_release_pkgs entries must be strings")
        }
      }
    Some(_) => return Err("public_release_pkgs must be an array")
  }
  Ok((auto_clean, release_pkgs))
}

///|
fn is_skipped_manifest_dir(name : String) -> Bool {
  name == ".git" ||
  name == "_build" ||
  name == ".mooncakes" ||
  name == "dist" ||
  name == "target" ||
  name == "node_modules" ||
  name == ".venv" ||
  name == "__pycache__"
}

///|
/// Fast directory walk discovering ONLY manifest files (`moon.mod`, `moon.mod.json`,
/// `moon.pkg`, `moon.pkg.json`) using `opendir` + `Directory::next()` (`d_type` fast path).
/// Never traverses symlinked directories and never collects ordinary `.mbt` source files.
async fn discover_moon_manifests_rec(
  ws_real : String,
  rel_dir : String,
  out : Array[(String, String)],
) -> Unit {
  let abs_dir = if rel_dir.is_empty() { ws_real } else { "\{ws_real}/\{rel_dir}" }
  let dir = @fs.opendir(abs_dir) catch { _ => return }
  let subdirs : Array[String] = []
  let local_manifests : Array[String] = []
  while true {
    let entry_opt = dir.next(include_hidden=false, include_special=false) catch {
      _ => break
    }
    match entry_opt {
      None => break
      Some(entry) => {
        let name = entry.name
        if is_skipped_manifest_dir(name) {
          continue
        }
        if name == "moon.mod" ||
          name == "moon.mod.json" ||
          name == "moon.pkg" ||
          name == "moon.pkg.json" {
          local_manifests.push(name)
        } else if entry.is_dir {
          let child_rel = if rel_dir.is_empty() {
            name
          } else {
            "\{rel_dir}/\{name}"
          }
          // Never follow symlinked directories during manifest discovery
          let k = @fs.kind("\{ws_real}/\{child_rel}", follow_symlink=false) catch {
            _ => continue
          }
          if k is Directory {
            subdirs.push(child_rel)
          }
        }
      }
    }
  }
  dir.close()
  local_manifests.sort()
  for mf in local_manifests {
    let mf_rel = if rel_dir.is_empty() { mf } else { "\{rel_dir}/\{mf}" }
    out.push((rel_dir, mf_rel))
  }
  subdirs.sort()
  for sub in subdirs {
    discover_moon_manifests_rec(ws_real, sub, out)
  }
}

///|
/// Read a manifest file ONLY if `@fs.kind(..., follow_symlink=false)` is `Regular`.
/// Rejects symlinks, FIFOs, devices, and directories without opening them (prevents symlink DoS / outside reads).
/// Returns `Ok(text)` or `Err(sentinel)` where sentinel is `"<non_regular>"` or `"<unreadable>"`.
async fn read_regular_manifest_text(abs_p : String) -> Result[String, String] {
  let k_opt : @fs.FileKind? = try {
    Some(@fs.kind(abs_p, follow_symlink=false))
  } catch {
    _ => None
  }
  match k_opt {
    Some(Regular) =>
      try {
        Ok(@fs.read_text(abs_p))
      } catch {
        _ => Err("<unreadable>")
      }
    _ => Err("<non_regular>")
  }
}

///|
/// Fast `"auto"` freshness check:
/// 1. Checks 6 fixed root manifest paths for newly created root policies/manifests.
/// 2. Checks O(depth) ancestor directories of current request targets for newly created
///    `moon.pkg*` / `moon.mod*` manifests not yet tracked in `snap.manifest_hashes`.
/// 3. Verifies `@fs.kind(..., follow_symlink=false)` and raw-byte FNV-1a fingerprints for
///    every tracked manifest (also detects deletion or repair of `<unreadable>`/`<non_regular>` files).
async fn snapshot_manifests_unchanged(
  ws_real : String,
  snap : WorkspaceSnapshot,
  target_hints : Array[String],
) -> Bool {
  // Check fixed root manifest files in case one was newly created since last build
  for root_mf in [
    ".guard-policy.json", ".guard-release.json", "moon.mod", "moon.mod.json",
    "moon.pkg", "moon.pkg.json",
  ] {
    if !snap.manifest_hashes.contains(root_mf) {
      let k_opt : @fs.FileKind? = try {
        Some(@fs.kind("\{ws_real}/\{root_mf}", follow_symlink=false))
      } catch {
        _ => None
      }
      if k_opt is Some(_) {
        return false
      }
    }
  }
  // Check O(depth) ancestor directories of target hints for newly created subdirectory manifests
  let checked_dirs : Map[String, Bool] = Map([])
  for hint in target_hints {
    let mut cur = strip_trailing_slashes(collapse_rel_path(hint))
    if cur == "." || cur == ".." || cur.has_prefix("../") || is_abs_path(cur) {
      continue
    }
    while !cur.is_empty() && cur != "." {
      if checked_dirs.get(cur) is None {
        checked_dirs[cur] = true
        for mf in ["moon.pkg", "moon.pkg.json", "moon.mod", "moon.mod.json"] {
          let cand_rel = "\{cur}/\{mf}"
          if !snap.manifest_hashes.contains(cand_rel) {
            let k_opt : @fs.FileKind? = try {
              Some(@fs.kind("\{ws_real}/\{cand_rel}", follow_symlink=false))
            } catch {
              _ => None
            }
            if k_opt is Some(_) {
              return false
            }
          }
        }
      }
      cur = dirname_posix(cur)
    }
  }
  for rel_path, expected_hash in snap.manifest_hashes {
    let abs_p = "\{ws_real}/\{rel_path}"
    let k_opt : @fs.FileKind? = try {
      Some(@fs.kind(abs_p, follow_symlink=false))
    } catch {
      _ => None
    }
    match k_opt {
      None => return false
      Some(Regular) => {
        if expected_hash == "<non_regular>" {
          return false
        }
        if expected_hash == "<unreadable>" {
          let ok_now : Bool = try {
            let _ = @fs.read_text(abs_p)
            true
          } catch {
            _ => false
          }
          if ok_now {
            return false
          }
          continue
        }
        let raw = @fs.read_binary(abs_p) catch { _ => return false }
        if fingerprint_bytes(raw) != expected_hash {
          return false
        }
      }
      Some(_) =>
        if expected_hash != "<non_regular>" {
          return false
        }
    }
  }
  true
}

///|
/// Build a fresh immutable `WorkspaceSnapshot` and preload static facts
/// (`PkgDep`, `PublicReleasePkg`, `ManifestParseError`) into a brand-new
/// `@latticelog.Engine` with `enable_provenance=true`.
/// (`PolicyMode` is injected per request on the forked engine so toggling `deny_only`
/// never thrashes the snapshot cache.)
async fn build_workspace_snapshot(
  ws_real_norm : String,
  prev_opt : WorkspaceSnapshot?,
) -> WorkspaceSnapshot {
  let prev_rev = match prev_opt {
    Some(p) => p.snapshot_rev
    None => 0L
  }
  let manifest_hashes : Map[String, String] = Map([])
  let last_good_deps : Map[String, Array[(String, String)]] = Map([])
  let last_good_modules : Map[String, (String, String)] = Map([])
  let last_good_auto_clean : Map[String, Array[String]] = Map([])
  let last_good_release_pkgs : Map[String, Array[String]] = Map([])
  let pkg_by_dir : Map[String, String] = Map([])
  let auto_clean_dirs : Array[String] = []
  let release_pkgs : Array[String] = []
  let corrupt_manifests : Array[(String, String)] = []

  // Carry over prior known-good maps so corrupting a manifest preserves old edges/policy
  match prev_opt {
    Some(prev) => {
      for k, v in prev.last_good_deps {
        last_good_deps[k] = v
      }
      for k, v in prev.last_good_modules {
        last_good_modules[k] = v
      }
      for k, v in prev.last_good_auto_clean {
        last_good_auto_clean[k] = v
      }
      for k, v in prev.last_good_release_pkgs {
        last_good_release_pkgs[k] = v
      }
    }
    None => ()
  }

  // 1. Read root policy manifests (`.guard-policy.json`, `.guard-release.json`)
  for fname in [".guard-policy.json", ".guard-release.json"] {
    let abs_p = "\{ws_real_norm}/\{fname}"
    let k_opt : @fs.FileKind? = try {
      Some(@fs.kind(abs_p, follow_symlink=false))
    } catch {
      _ => None
    }
    if k_opt is Some(_) {
      match read_regular_manifest_text(abs_p) {
        Ok(txt) => {
          manifest_hashes[fname] = fingerprint_text(txt)
          match parse_guard_policy_strict(txt) {
            Ok((ac, rp)) => {
              last_good_auto_clean[fname] = ac
              last_good_release_pkgs[fname] = rp
              for d in ac {
                if !auto_clean_dirs.contains(d) {
                  auto_clean_dirs.push(d)
                }
              }
              for r in rp {
                if !release_pkgs.contains(r) {
                  release_pkgs.push(r)
                }
              }
            }
            Err(_) => {
              corrupt_manifests.push(("", fname))
              for d in last_good_auto_clean.get(fname).unwrap_or([]) {
                if !auto_clean_dirs.contains(d) {
                  auto_clean_dirs.push(d)
                }
              }
              for r in last_good_release_pkgs.get(fname).unwrap_or([]) {
                if !release_pkgs.contains(r) {
                  release_pkgs.push(r)
                }
              }
            }
          }
        }
        Err(sentinel) => {
          manifest_hashes[fname] = sentinel
          corrupt_manifests.push(("", fname))
          for d in last_good_auto_clean.get(fname).unwrap_or([]) {
            if !auto_clean_dirs.contains(d) {
              auto_clean_dirs.push(d)
            }
          }
          for r in last_good_release_pkgs.get(fname).unwrap_or([]) {
            if !release_pkgs.contains(r) {
              release_pkgs.push(r)
            }
          }
        }
      }
    } else {
      last_good_auto_clean.remove(fname)
      last_good_release_pkgs.remove(fname)
    }
  }

  // 2. Discover all `moon.mod*` and `moon.pkg*` manifests (zero `.mbt` enumeration)
  // Parse BOTH `.pkg` and `.pkg.json` (and `.mod`/`.mod.json`) if both coexist in a dir
  // so creating an empty `moon.pkg` cannot silently shadow `moon.pkg.json`.
  let discovered : Array[(String, String)] = []
  discover_moon_manifests_rec(ws_real_norm, "", discovered)

  let modules : Array[(String, String)] = []
  let existing_pkgs : Map[String, Bool] = Map([])
  // Valid parsed packages: (pkg_dir, manifest_rel, pkg_name, raw_imports)
  let valid_pkg_imports : Array[(String, String, String, Array[String])] = []
  // Corrupt packages whose last_good_deps must be preserved: (pkg_dir, manifest_rel)
  let corrupt_pkg_manifests : Array[(String, String)] = []
  let active_mod_keys : Map[String, Bool] = Map([])
  let active_pkg_keys : Map[String, Bool] = Map([])

  for pair in discovered {
    let rel_dir = pair.0
    let mf_rel = pair.1
    let base = basename_posix(mf_rel)
    let abs_p = "\{ws_real_norm}/\{mf_rel}"
    let txt_res = read_regular_manifest_text(abs_p)
    if base == "moon.mod" || base == "moon.mod.json" {
      active_mod_keys[mf_rel] = true
      let is_json = base == "moon.mod.json"
      match txt_res {
        Ok(txt) => {
          manifest_hashes[mf_rel] = fingerprint_text(txt)
          match parse_moon_mod_strict(txt, is_json) {
            Ok(mod_name) => {
              modules.push((rel_dir, mod_name))
              last_good_modules[mf_rel] = (rel_dir, mod_name)
            }
            Err(_) => {
              corrupt_manifests.push((rel_dir, mf_rel))
              match last_good_modules.get(mf_rel) {
                Some(prev_mod) => modules.push(prev_mod)
                None => ()
              }
            }
          }
        }
        Err(sentinel) => {
          manifest_hashes[mf_rel] = sentinel
          corrupt_manifests.push((rel_dir, mf_rel))
          match last_good_modules.get(mf_rel) {
            Some(prev_mod) => modules.push(prev_mod)
            None => ()
          }
        }
      }
    } else if base == "moon.pkg" || base == "moon.pkg.json" {
      active_pkg_keys[mf_rel] = true
      let pkg_name = if rel_dir.is_empty() { "root" } else { rel_dir }
      pkg_by_dir[rel_dir] = pkg_name
      existing_pkgs[pkg_name] = true
      let is_json = base == "moon.pkg.json"
      match txt_res {
        Ok(txt) => {
          manifest_hashes[mf_rel] = fingerprint_text(txt)
          match parse_moon_pkg_strict(txt, is_json) {
            Ok(raw_imports) =>
              valid_pkg_imports.push((rel_dir, mf_rel, pkg_name, raw_imports))
            Err(_) => {
              corrupt_manifests.push((rel_dir, mf_rel))
              corrupt_pkg_manifests.push((rel_dir, mf_rel))
            }
          }
        }
        Err(sentinel) => {
          manifest_hashes[mf_rel] = sentinel
          corrupt_manifests.push((rel_dir, mf_rel))
          corrupt_pkg_manifests.push((rel_dir, mf_rel))
        }
      }
    }
  }

  // Prune deleted manifests from last_good_* maps
  let stale_mod_keys : Array[String] = []
  for k, _ in last_good_modules {
    if active_mod_keys.get(k) is None {
      stale_mod_keys.push(k)
    }
  }
  for k in stale_mod_keys {
    last_good_modules.remove(k)
  }
  let stale_pkg_keys : Array[String] = []
  for k, _ in last_good_deps {
    if active_pkg_keys.get(k) is None {
      stale_pkg_keys.push(k)
    }
  }
  for k in stale_pkg_keys {
    last_good_deps.remove(k)
  }

  // 3. Resolve PkgDep edges (valid manifests overwrite last_good_deps; corrupt keep last_good_deps!)
  let all_pkg_deps : Array[(String, String)] = []
  let seen_dep_edges : Map[String, Bool] = Map([])
  fn add_dep_edge(src : String, dst : String) -> Unit {
    let key = "\{src}=>\{dst}"
    if seen_dep_edges.get(key) is Some(true) {
      return
    }
    seen_dep_edges[key] = true
    all_pkg_deps.push((src, dst))
  }

  for entry in valid_pkg_imports {
    let mf_rel = entry.1
    let pkg_name = entry.2
    let raw_imports = entry.3
    let resolved = resolve_raw_imports_to_deps(
      pkg_name,
      raw_imports,
      modules,
      existing_pkgs,
    )
    let edges : Array[(String, String)] = []
    for dep in resolved {
      edges.push((pkg_name, dep))
      add_dep_edge(pkg_name, dep)
    }
    last_good_deps[mf_rel] = edges
  }

  for cp in corrupt_pkg_manifests {
    let mf_rel = cp.1
    for edge in last_good_deps.get(mf_rel).unwrap_or([]) {
      add_dep_edge(edge.0, edge.1)
    }
  }

  all_pkg_deps.sort()
  auto_clean_dirs.sort()
  release_pkgs.sort()
  corrupt_manifests.sort()

  // 4. Construct a fresh immutable base Engine with ONLY static manifest facts
  let (_, _, _, cfg) = make_engine_config(None, None, None)
  let build_res : Result[@latticelog.Engine, String] = try {
    let eng = @latticelog.Engine::new(config=cfg)
    eng.load_program(workspace_guard_program)
    for edge in all_pkg_deps {
      let _ = eng.add_fact("PkgDep", [Str(edge.0), Str(edge.1)])
    }
    for rpkg in release_pkgs {
      let _ = eng.add_fact("PublicReleasePkg", [Str(rpkg)])
    }
    for cm in corrupt_manifests {
      let _ = eng.add_fact("ManifestParseError", [Str(cm.0), Str(cm.1)])
    }
    Ok(eng)
  } catch {
    err => Err(format_datalog_error(err))
  }

  let (snapshot_engine, snapshot_error) = match build_res {
    Ok(eng) => (Some(eng), None)
    Err(msg) => (None, Some(msg))
  }

  {
    ws_real_norm,
    manifest_hashes,
    last_good_deps,
    last_good_modules,
    last_good_auto_clean,
    last_good_release_pkgs,
    all_pkg_deps,
    pkg_by_dir,
    auto_clean_dirs,
    release_pkgs,
    corrupt_manifests,
    snapshot_rev: prev_rev + 1L,
    snapshot_engine,
    snapshot_error,
    last_used_seq: 0L,
  }
}

///|
fn WorkspaceSnapshotCache::peek(
  self : WorkspaceSnapshotCache,
  ws_real_norm : String,
) -> WorkspaceSnapshot? {
  self.entries.get(ws_real_norm)
}

///|
/// Get or refresh the immutable `WorkspaceSnapshot` for `ws_real_norm`.
/// `refresh_mode`:
/// - `"force"`: always rediscover manifests and rebuild immutable base engine.
/// - `"cached"`: reuse existing snapshot if present & healthy, else build.
/// - `"auto"`: verify known manifest content fingerprints, root manifests, and target ancestor dirs.
/// Returns `(snapshot, cache_hit)`.
async fn WorkspaceSnapshotCache::get_or_refresh(
  self : WorkspaceSnapshotCache,
  ws_real_norm : String,
  refresh_mode~ : String,
  target_hints~ : Array[String] = [],
) -> (WorkspaceSnapshot, Bool) {
  let prev_opt = self.entries.get(ws_real_norm)
  match (refresh_mode, prev_opt) {
    ("cached", Some(prev)) if prev.snapshot_engine is Some(_) => {
      self.touch(prev)
      (prev, true)
    }
    ("auto", Some(prev)) if prev.snapshot_engine is Some(_) => {
      if snapshot_manifests_unchanged(ws_real_norm, prev, target_hints) {
        self.touch(prev)
        (prev, true)
      } else {
        let fresh = build_workspace_snapshot(ws_real_norm, Some(prev))
        self.put(fresh)
        (fresh, false)
      }
    }
    _ => {
      let fresh = build_workspace_snapshot(ws_real_norm, prev_opt)
      self.put(fresh)
      (fresh, false)
    }
  }
}

///|
/// O(path depth) longest-prefix package ownership lookup via `pkg_by_dir`.
/// - Checks exact directory match FIRST so directory targets like `rm -r core` map to `"core"`.
/// - Skips `*_test.mbt` / `*_wbtest.mbt` (prevents false blocks when pruning tests).
/// - Skips files inside `auto_clean_dirs`.
/// - Maps non-protected, non-secret rootless files (no root `moon.pkg`) to `"<repo-root>"`.
fn lookup_owning_pkg(
  rel_path : String,
  outside : Bool,
  pkg_by_dir : Map[String, String],
  auto_clean_dirs : Array[String],
) -> String? {
  if outside || rel_path.is_empty() || rel_path == "." {
    return None
  }
  let clean = strip_trailing_slashes(norm_slash(rel_path))
  let base = basename_posix(clean)
  if is_moon_test_file(base) {
    return None
  }
  if is_in_auto_clean_dir(clean, auto_clean_dirs) {
    return None
  }
  // Check exact directory match first (handles directory targets like `rm -r core`)
  match pkg_by_dir.get(clean) {
    Some(pkg_name) => return Some(pkg_name)
    None => ()
  }
  let mut cur = dirname_posix(clean)
  while true {
    match pkg_by_dir.get(cur) {
      Some(pkg_name) => return Some(pkg_name)
      None => ()
    }
    if cur.is_empty() {
      break
    }
    cur = dirname_posix(cur)
  }
  if !is_protected_path(clean) && !is_secret_path(clean) {
    Some(RootSentinelPkg)
  } else {
    None
  }
}

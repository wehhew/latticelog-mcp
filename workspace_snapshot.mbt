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
const SnapshotIoWorkers : Int = 12

///|
const SmallRepoFullHashThreshold : Int = 64

///|
priv enum ParsedManifest {
  ModOk(String)
  PkgOk(String, Array[String])
  PolicyOk(Array[String], Array[String], Array[String])
  JsPkgOk(JsManifestData)
  PnpmWorkspaceOk(Array[String])
  CargoOk(CargoManifestData)
  PyProjectOk(PyManifestData)
  GoModOk(GoModData)
  GoWorkOk(GoWorkData)
  ParseFailed
}

///|
priv struct ManifestRecord {
  rel_dir : String
  rel_path : String
  ctime_sec : Int64
  ctime_nsec : Int32
  content_hash : String
  parsed : ParsedManifest
}

///|
priv struct WorkspaceSnapshot {
  ws_real_norm : String
  manifest_records : Map[String, ManifestRecord]
  manifest_paths : Array[String]
  dir_ctimes : Map[String, (Int64, Int32)]
  dir_paths : Array[String]
  recently_changed : Map[String, Bool]
  last_good_deps : Map[String, Array[(String, String)]]
  last_good_declared_names : Map[String, Array[(String, String)]]
  last_good_parsed : Map[String, ParsedManifest]
  last_good_modules : Map[String, (String, String)]
  last_good_auto_clean : Map[String, Array[String]]
  last_good_release_pkgs : Map[String, Array[String]]
  last_good_ignore_manifest_dirs : Map[String, Array[String]]
  all_pkg_deps : Array[(String, String)]
  pkg_by_dir : Map[String, String]
  auto_clean_dirs : Array[String]
  release_pkgs : Array[String]
  ignore_manifest_dirs : Array[String]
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
const MaxManifestBytes : Int64 = 2097152L

///|
fn strip_utf8_bom(text : String) -> String {
  if text.has_prefix("\u{feff}") {
    text[1:].to_owned()
  } else {
    text
  }
}

///|
/// Strict `moon.mod` / `moon.mod.json` parser.
/// Returns `Ok(module_name)` or `Err(reason)` on syntax/structure corruption.
fn parse_moon_mod_strict(text : String, is_json : Bool) -> Result[String, String] {
  let clean_text = strip_utf8_bom(text)
  let trimmed = clean_text.trim().to_owned()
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
    let clean = match validate_dsl_lex_structure(clean_text) {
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
  let clean_text = strip_utf8_bom(text)
  let trimmed = clean_text.trim().to_owned()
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

  let clean = match validate_dsl_lex_structure(clean_text) {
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
) -> Result[(Array[String], Array[String], Array[String]), String] {
  let parsed = @json.parse(strip_utf8_bom(text)) catch {
    err => return Err("invalid JSON in guard policy: \{err}")
  }
  guard parsed is Object(m) else {
    return Err("guard policy JSON root must be an object")
  }
  let auto_clean : Array[String] = []
  let release_pkgs : Array[String] = []
  let ignore_manifest_dirs : Array[String] = []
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
  match m.get("ignore_manifest_dirs") {
    None => ()
    Some(Array(arr)) =>
      for it in arr {
        match it {
          String(s) =>
            match validate_ignore_manifest_dir(s) {
              Ok(clean) =>
                if !ignore_manifest_dirs.contains(clean) {
                  ignore_manifest_dirs.push(clean)
                }
              Err(e) => return Err(e)
            }
          _ => return Err("ignore_manifest_dirs entries must be strings")
        }
      }
    Some(_) => return Err("ignore_manifest_dirs must be an array")
  }
  Ok((auto_clean, release_pkgs, ignore_manifest_dirs))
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
  name == "venv" ||
  name == "vendor" ||
  name == "coverage" ||
  name == "__pycache__"
}

///|
/// Run `f(i)` for `i in 0..<count` across up to `worker_count` concurrent async tasks.
/// Uses a shared cooperative index counter so only `<= worker_count` tasks & OS workers are active.
async fn parallel_for_indices(
  count : Int,
  worker_count : Int,
  f : async (Int) -> Unit,
) -> Unit {
  if count <= 0 {
    return
  }
  let n_workers = if count < worker_count { count } else { worker_count }
  if n_workers <= 1 {
    for i = 0; i < count; i = i + 1 {
      f(i)
    }
    return
  }
  let next_idx : Ref[Int] = { val: 0 }
  @async.with_task_group(group => {
    for _w = 0; _w < n_workers; _w = _w + 1 {
      group.spawn_bg(() => {
        while true {
          let i = next_idx.val
          if i >= count {
            break
          }
          next_idx.val = i + 1
          f(i)
        }
      })
    }
  })
}

///|
/// Concurrent level-by-level BFS discovering ONLY manifest files (`moon.mod*`, `moon.pkg*`,
/// `package.json`, `pnpm-workspace.yaml`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `go.work`)
/// and recording directory `ctime`s.
/// Uses `DirectoryEntry.is_dir` (guaranteed non-symlink by `moonbitlang/core/async/fs`) so
/// symlinked directories are never traversed and zero ordinary source files are opened.
/// Directories matching `ignore_manifest_dirs` are never descended.
async fn discover_moon_manifests_from_frontier(
  ws_real : String,
  initial_frontier : Array[String],
  known_dirs_opt : Map[String, (Int64, Int32)]?,
  ignore_manifest_dirs : Array[String],
  out_manifests : Array[(String, String)],
  out_dir_ctimes : Map[String, (Int64, Int32)],
) -> Unit {
  let mut frontier : Array[String] = []
  for d in initial_frontier {
    if d.is_empty() || !is_ignored_manifest_dir_path(d, ignore_manifest_dirs) {
      frontier.push(d)
    }
  }
  while !frontier.is_empty() {
    let batch = frontier
    let n = batch.length()
    let per_dir_manifests : Array[Array[(String, String)]] = Array::makei(
      n,
      fn(_) { [] },
    )
    let per_dir_subdirs : Array[Array[String]] = Array::makei(n, fn(_) { [] })
    let per_dir_ctimes : Array[(Int64, Int32)?] = Array::make(n, None)
    parallel_for_indices(n, SnapshotIoWorkers, async fn(i) {
      let rel_dir = batch[i]
      let abs_dir = if rel_dir.is_empty() {
        ws_real
      } else {
        "\{ws_real}/\{rel_dir}"
      }
      let ct_opt : (Int64, Int32)? = try {
        let ct = @fs.ctime(abs_dir, follow_symlink=false)
        Some((ct.sec(), ct.subsec_nanos()))
      } catch {
        _ => None
      }
      per_dir_ctimes[i] = ct_opt
      let dir = @fs.opendir(abs_dir) catch { _ => return }
      let local_mfs : Array[String] = []
      let local_subs : Array[String] = []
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
            if is_discovered_manifest_name(name) {
              local_mfs.push(name)
            } else if entry.is_dir {
              let child_rel = if rel_dir.is_empty() {
                name
              } else {
                "\{rel_dir}/\{name}"
              }
              if is_ignored_manifest_dir_path(child_rel, ignore_manifest_dirs) {
                continue
              }
              let already_known = match known_dirs_opt {
                Some(known) => known.contains(child_rel)
                None => false
              }
              if !already_known {
                local_subs.push(child_rel)
              }
            }
          }
        }
      }
      dir.close()
      local_mfs.sort()
      for mf in local_mfs {
        let mf_rel = if rel_dir.is_empty() { mf } else { "\{rel_dir}/\{mf}" }
        per_dir_manifests[i].push((rel_dir, mf_rel))
      }
      local_subs.sort()
      for sub in local_subs {
        per_dir_subdirs[i].push(sub)
      }
    })
    let next_frontier : Array[String] = []
    for i = 0; i < n; i = i + 1 {
      let rel_dir = batch[i]
      match per_dir_ctimes[i] {
        Some(ct) => out_dir_ctimes[rel_dir] = ct
        None => ()
      }
      for pair in per_dir_manifests[i] {
        out_manifests.push(pair)
      }
      for sub in per_dir_subdirs[i] {
        next_frontier.push(sub)
      }
    }
    frontier = next_frontier
  }
}

///|
/// Read a regular manifest file with an explicit `MaxManifestBytes` (2 MiB) pre-read size cap.
/// Fails closed if `file_size` is unavailable, negative, or exceeds `MaxManifestBytes`.
async fn read_manifest_bytes_bounded(abs_p : String) -> Result[Bytes, String] {
  let sz_opt : Int64? = try {
    Some(@fs.file_size(abs_p))
  } catch {
    _ => None
  }
  match sz_opt {
    None => return Err("<unreadable>")
    Some(sz) => {
      if sz < 0L {
        return Err("<unreadable>")
      }
      if sz > MaxManifestBytes {
        return Err("<oversized>")
      }
    }
  }
  let raw_opt : Bytes? = try {
    Some(@fs.read_binary(abs_p))
  } catch {
    _ => None
  }
  match raw_opt {
    None => Err("<unreadable>")
    Some(b) =>
      if b.length().to_int64() > MaxManifestBytes {
        Err("<oversized>")
      } else {
        Ok(b)
      }
  }
}

///|
/// Read and parse a single manifest file ONLY if `@fs.kind(..., follow_symlink=false)` is `Regular`.
/// Rejects symlinks, FIFOs, devices, and directories without opening them.
async fn read_and_parse_manifest(
  ws_real_norm : String,
  rel_dir : String,
  mf_rel : String,
) -> ManifestRecord {
  let abs_p = "\{ws_real_norm}/\{mf_rel}"
  let k_opt : @fs.FileKind? = try {
    Some(@fs.kind(abs_p, follow_symlink=false))
  } catch {
    _ => None
  }
  guard k_opt is Some(Regular) else {
    return {
      rel_dir,
      rel_path: mf_rel,
      ctime_sec: 0L,
      ctime_nsec: 0,
      content_hash: "<non_regular>",
      parsed: ParseFailed,
    }
  }
  let (ctime_sec, ctime_nsec) = try {
    let ct = @fs.ctime(abs_p, follow_symlink=false)
    (ct.sec(), ct.subsec_nanos())
  } catch {
    _ => (0L, 0)
  }
  let raw = match read_manifest_bytes_bounded(abs_p) {
    Ok(b) => b
    Err(err_tag) =>
      return {
        rel_dir,
        rel_path: mf_rel,
        ctime_sec,
        ctime_nsec,
        content_hash: err_tag,
        parsed: ParseFailed,
      }
  }
  let content_hash = fingerprint_bytes(raw)
  let txt_opt : String? = try {
    Some(@utf8.decode(raw))
  } catch {
    _ => None
  }
  let txt = match txt_opt {
    Some(s) => strip_utf8_bom(s)
    None =>
      return {
        rel_dir,
        rel_path: mf_rel,
        ctime_sec,
        ctime_nsec,
        content_hash,
        parsed: ParseFailed,
      }
  }
  let parsed = parse_manifest_text(rel_dir, mf_rel, txt)
  { rel_dir, rel_path: mf_rel, ctime_sec, ctime_nsec, content_hash, parsed }
}

///|
priv enum FreshnessResult {
  Fresh
  IncrementalChanges(Array[String], Array[String])
  NeedsFullDiscovery
}

///|
fn path_has_skipped_or_hidden_dir(rel_path : String) -> Bool {
  for sv in rel_path.split("/") {
    let seg = sv.to_owned()
    if seg.is_empty() {
      continue
    }
    if seg.has_prefix(".") || is_skipped_manifest_dir(seg) {
      return true
    }
  }
  false
}

///|
/// Fast concurrent `"auto"` freshness check:
/// 1. Checks fixed root manifest paths (MoonBit + polyglot + guard policy) for newly created files.
/// 2. Checks O(depth) ancestor directories of current request targets (skipping `ignore_manifest_dirs`
///    and skipped/hidden build/dependency dirs to avoid cache thrashing).
/// 3. Checks all tracked manifests concurrently across `SnapshotIoWorkers`.
///    Any change/deletion of `.guard-policy.json` or `.guard-release.json` triggers full discovery
///    so `ignore_manifest_dirs` edits immediately re-scan cleanly.
async fn check_snapshot_freshness(
  ws_real : String,
  snap : WorkspaceSnapshot,
  target_hints : Array[String],
) -> FreshnessResult {
  let known_mf_lower : Map[String, Bool] = Map([])
  for k, _ in snap.manifest_records {
    known_mf_lower[ascii_lower(k)] = true
  }
  // 1. Check fixed root manifest files in case one was newly created since last build
  for root_mf in [
    ".guard-policy.json", ".guard-release.json", "moon.mod", "moon.mod.json",
    "moon.pkg", "moon.pkg.json", "package.json", "pnpm-workspace.yaml",
    "Cargo.toml", "pyproject.toml", "go.mod", "go.work",
  ] {
    if !known_mf_lower.contains(ascii_lower(root_mf)) {
      let k_opt : @fs.FileKind? = try {
        Some(@fs.kind("\{ws_real}/\{root_mf}", follow_symlink=false))
      } catch {
        _ => None
      }
      if k_opt is Some(_) {
        return NeedsFullDiscovery
      }
    }
  }
  // 2. Check O(depth) ancestor directories of target hints for newly created subdirectory manifests
  let checked_dirs : Map[String, Bool] = Map([])
  for hint in target_hints {
    let mut cur = strip_trailing_slashes(collapse_rel_path(hint))
    if cur == "." || cur == ".." || cur.has_prefix("../") || is_abs_path(cur) {
      continue
    }
    while !cur.is_empty() && cur != "." {
      if checked_dirs.get(cur) is None {
        checked_dirs[cur] = true
        if !path_has_skipped_or_hidden_dir(cur) &&
          !is_ignored_manifest_dir_path(cur, snap.ignore_manifest_dirs) {
          for mf in [
            "moon.pkg", "moon.pkg.json", "moon.mod", "moon.mod.json",
            "package.json", "pnpm-workspace.yaml", "Cargo.toml",
            "pyproject.toml", "go.mod", "go.work",
          ] {
            let cand_rel = "\{cur}/\{mf}"
            if !known_mf_lower.contains(ascii_lower(cand_rel)) {
              let k_opt : @fs.FileKind? = try {
                Some(@fs.kind("\{ws_real}/\{cand_rel}", follow_symlink=false))
              } catch {
                _ => None
              }
              if k_opt is Some(_) {
                return NeedsFullDiscovery
              }
            }
          }
        }
      }
      cur = dirname_posix(cur)
    }
  }
  // 3. Concurrent check of all tracked manifests (0 = fresh, 1 = modified, 2 = deleted)
  let paths = snap.manifest_paths
  let n = paths.length()
  let states : Array[Int] = Array::make(n, 0)
  let force_full_hash = n <= SmallRepoFullHashThreshold
  parallel_for_indices(n, SnapshotIoWorkers, async fn(i) {
    let rel_path = paths[i]
    guard snap.manifest_records.get(rel_path) is Some(rec) else { return }
    let abs_p = "\{ws_real}/\{rel_path}"
    if rec.content_hash == "<non_regular>" ||
      rec.content_hash == "<unreadable>" ||
      rec.content_hash == "<oversized>" {
      let k_opt : @fs.FileKind? = try {
        Some(@fs.kind(abs_p, follow_symlink=false))
      } catch {
        _ => None
      }
      match k_opt {
        None => states[i] = 2
        Some(Regular) =>
          if rec.content_hash == "<non_regular>" {
            states[i] = 1
          } else {
            match read_manifest_bytes_bounded(abs_p) {
              Ok(_) => states[i] = 1
              Err(tag) =>
                if tag != rec.content_hash {
                  states[i] = 1
                }
            }
          }
        Some(_) =>
          if rec.content_hash != "<non_regular>" {
            states[i] = 1
          }
      }
    } else if force_full_hash || snap.recently_changed.contains(rel_path) {
      let k_opt : @fs.FileKind? = try {
        Some(@fs.kind(abs_p, follow_symlink=false))
      } catch {
        _ => None
      }
      match k_opt {
        None => states[i] = 2
        Some(Regular) =>
          match read_manifest_bytes_bounded(abs_p) {
            Ok(raw) =>
              if fingerprint_bytes(raw) != rec.content_hash {
                states[i] = 1
              }
            Err(_) => states[i] = 1
          }
        Some(_) => states[i] = 1
      }
    } else {
      let ct_opt : @fs.Timestamp? = try {
        Some(@fs.ctime(abs_p, follow_symlink=false))
      } catch {
        _ => None
      }
      match ct_opt {
        None => states[i] = 2
        Some(ct) =>
          if ct.sec() != rec.ctime_sec || ct.subsec_nanos() != rec.ctime_nsec {
            states[i] = 1
          }
      }
    }
  })
  let modified : Array[String] = []
  let deleted : Array[String] = []
  for i = 0; i < n; i = i + 1 {
    if states[i] == 1 {
      let p = paths[i]
      if p == ".guard-policy.json" || p == ".guard-release.json" {
        return NeedsFullDiscovery
      }
      modified.push(p)
    } else if states[i] == 2 {
      let p = paths[i]
      if p == ".guard-policy.json" || p == ".guard-release.json" {
        return NeedsFullDiscovery
      }
      deleted.push(p)
    }
  }
  if modified.is_empty() && deleted.is_empty() {
    Fresh
  } else {
    IncrementalChanges(modified, deleted)
  }
}

///|
/// Assemble a fresh immutable `WorkspaceSnapshot` + brand-new `@latticelog.Engine` purely in memory
/// from parsed `manifest_records` and prior `last_good_*` fallback maps.
fn assemble_workspace_snapshot(
  ws_real_norm : String,
  prev_opt : WorkspaceSnapshot?,
  manifest_records : Map[String, ManifestRecord],
  dir_ctimes : Map[String, (Int64, Int32)],
  recently_changed : Map[String, Bool],
  ignore_dirs_override~ : Array[String]? = None,
  auto_clean_dirs_override~ : Array[String]? = None,
) -> WorkspaceSnapshot {
  let prev_rev = match prev_opt {
    Some(p) => p.snapshot_rev
    None => 0L
  }
  let last_good_deps : Map[String, Array[(String, String)]] = Map([])
  let last_good_declared_names : Map[String, Array[(String, String)]] = Map([])
  let last_good_parsed : Map[String, ParsedManifest] = Map([])
  let last_good_modules : Map[String, (String, String)] = Map([])
  let last_good_auto_clean : Map[String, Array[String]] = Map([])
  let last_good_release_pkgs : Map[String, Array[String]] = Map([])
  let last_good_ignore_manifest_dirs : Map[String, Array[String]] = Map([])

  // Carry over prior known-good maps so corrupting a manifest preserves old edges/policy
  match prev_opt {
    Some(prev) => {
      for k, v in prev.last_good_deps {
        last_good_deps[k] = v
      }
      for k, v in prev.last_good_declared_names {
        last_good_declared_names[k] = v
      }
      for k, v in prev.last_good_parsed {
        last_good_parsed[k] = v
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
      for k, v in prev.last_good_ignore_manifest_dirs {
        last_good_ignore_manifest_dirs[k] = v
      }
    }
    None => ()
  }

  let manifest_paths : Array[String] = []
  for k, _ in manifest_records {
    manifest_paths.push(k)
  }
  manifest_paths.sort()

  let dir_paths : Array[String] = []
  for k, _ in dir_ctimes {
    dir_paths.push(k)
  }
  dir_paths.sort()

  let pkg_by_dir : Map[String, String] = Map([])
  let declared_name_to_pkg : Map[String, Array[String]] = Map([])
  let auto_clean_dirs : Array[String] = []
  let raw_release_pkgs : Array[String] = []
  let ignore_manifest_dirs : Array[String] = []
  let corrupt_manifests : Array[(String, String)] = []
  let modules : Array[(String, String)] = []
  let existing_pkgs : Map[String, Bool] = Map([])
  let valid_pkg_imports : Array[(String, String, String, Array[String])] = []
  let polyglot_records : Array[(String, String, ParsedManifest)] = []
  let corrupt_pkg_manifests : Array[(String, String)] = []
  let active_policy_keys : Map[String, Bool] = Map([])
  let active_mod_keys : Map[String, Bool] = Map([])
  let active_pkg_keys : Map[String, Bool] = Map([])

  // Pass 1: process root policy files first so `ignore_manifest_dirs` is known
  for mf_rel in manifest_paths {
    guard manifest_records.get(mf_rel) is Some(rec) else { continue }
    let base = ascii_lower(basename_posix(mf_rel))
    if base == ".guard-policy.json" || base == ".guard-release.json" {
      active_policy_keys[mf_rel] = true
      match rec.parsed {
        PolicyOk(ac, rp, ign) => {
          last_good_auto_clean[mf_rel] = ac
          last_good_release_pkgs[mf_rel] = rp
          last_good_ignore_manifest_dirs[mf_rel] = ign
          for d in ac {
            if !auto_clean_dirs.contains(d) {
              auto_clean_dirs.push(d)
            }
          }
          for r in rp {
            if !raw_release_pkgs.contains(r) {
              raw_release_pkgs.push(r)
            }
          }
          for idir in ign {
            if !ignore_manifest_dirs.contains(idir) {
              ignore_manifest_dirs.push(idir)
            }
          }
        }
        _ => {
          corrupt_manifests.push(("", mf_rel))
          for d in last_good_auto_clean.get(mf_rel).unwrap_or([]) {
            if !auto_clean_dirs.contains(d) {
              auto_clean_dirs.push(d)
            }
          }
          for r in last_good_release_pkgs.get(mf_rel).unwrap_or([]) {
            if !raw_release_pkgs.contains(r) {
              raw_release_pkgs.push(r)
            }
          }
          for idir in last_good_ignore_manifest_dirs.get(mf_rel).unwrap_or([]) {
            if !ignore_manifest_dirs.contains(idir) {
              ignore_manifest_dirs.push(idir)
            }
          }
        }
      }
    }
  }
  let effective_ignore_dirs = match ignore_dirs_override {
    Some(ov) => ov
    None => ignore_manifest_dirs
  }
  let effective_auto_clean_dirs = match auto_clean_dirs_override {
    Some(ov) => ov
    None => auto_clean_dirs
  }

  // Pass 2: process MoonBit and polyglot manifests (skipping any inside `effective_ignore_dirs`)
  for mf_rel in manifest_paths {
    guard manifest_records.get(mf_rel) is Some(rec) else { continue }
    let rel_dir = rec.rel_dir
    let base = ascii_lower(basename_posix(mf_rel))
    if base == ".guard-policy.json" || base == ".guard-release.json" {
      continue
    }
    if !rel_dir.is_empty() &&
      is_ignored_manifest_dir_path(rel_dir, effective_ignore_dirs) {
      continue
    }
    if base == "moon.mod" || base == "moon.mod.json" {
      active_mod_keys[mf_rel] = true
      match rec.parsed {
        ModOk(mod_name) => {
          modules.push((rel_dir, mod_name))
          last_good_modules[mf_rel] = (rel_dir, mod_name)
        }
        _ => {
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
      match rec.parsed {
        PkgOk(_, raw_imports) => {
          pkg_by_dir[rel_dir] = pkg_name
          existing_pkgs[pkg_name] = true
          valid_pkg_imports.push((rel_dir, mf_rel, pkg_name, raw_imports))
        }
        _ => {
          corrupt_manifests.push((rel_dir, mf_rel))
          corrupt_pkg_manifests.push((rel_dir, mf_rel))
          // Only preserve prior pkg_by_dir ownership; never let a brand-new decoy directory
          // or corrupt moon.pkg shadow an enclosing parent package!
          match prev_opt {
            Some(prev) =>
              match prev.pkg_by_dir.get(rel_dir) {
                Some(old_pkg) => {
                  pkg_by_dir[rel_dir] = old_pkg
                  existing_pkgs[old_pkg] = true
                }
                None => ()
              }
            None => ()
          }
        }
      }
    } else if is_discovered_manifest_name(base) {
      active_pkg_keys[mf_rel] = true
      let pkg_id = dir_to_pkg_id(rel_dir)
      match rec.parsed {
        JsPkgOk(js) => {
          polyglot_records.push((rel_dir, mf_rel, rec.parsed))
          last_good_parsed[mf_rel] = rec.parsed
          match js.pkg_name {
            Some(nm) => last_good_declared_names[mf_rel] = [(nm, pkg_id)]
            None => last_good_declared_names[mf_rel] = []
          }
        }
        CargoOk(c) => {
          polyglot_records.push((rel_dir, mf_rel, rec.parsed))
          last_good_parsed[mf_rel] = rec.parsed
          match c.pkg_name {
            Some(nm) => last_good_declared_names[mf_rel] = [(nm, pkg_id)]
            None => last_good_declared_names[mf_rel] = []
          }
        }
        PyProjectOk(py) => {
          polyglot_records.push((rel_dir, mf_rel, rec.parsed))
          last_good_parsed[mf_rel] = rec.parsed
          let names : Array[(String, String)] = []
          match py.pkg_name {
            Some(raw_nm) => {
              names.push((raw_nm, pkg_id))
              match py.norm_name {
                Some(nm) => names.push((nm, pkg_id))
                None => ()
              }
            }
            None => ()
          }
          last_good_declared_names[mf_rel] = names
        }
        GoModOk(gm) => {
          polyglot_records.push((rel_dir, mf_rel, rec.parsed))
          last_good_parsed[mf_rel] = rec.parsed
          last_good_declared_names[mf_rel] = [(gm.mod_path, pkg_id)]
        }
        PnpmWorkspaceOk(_) | GoWorkOk(_) => {
          polyglot_records.push((rel_dir, mf_rel, rec.parsed))
          last_good_parsed[mf_rel] = rec.parsed
        }
        _ => {
          corrupt_manifests.push((rel_dir, mf_rel))
          corrupt_pkg_manifests.push((rel_dir, mf_rel))
          // Replay last-known-good parsed manifest so corrupting a target package OR
          // workspace root manifest preserves callers' PkgDep edges & PublicReleasePkg!
          match last_good_parsed.get(mf_rel) {
            Some(old_parsed) =>
              polyglot_records.push((rel_dir, mf_rel, old_parsed))
            None => ()
          }
          // Also preserve prior pkg_by_dir ownership on corruption so FileInPkg stays intact
          match prev_opt {
            Some(prev) =>
              match prev.pkg_by_dir.get(rel_dir) {
                Some(old_pkg) => pkg_by_dir[rel_dir] = old_pkg
                None => ()
              }
            None => ()
          }
        }
      }
    }
  }

  // Prune deleted manifests from last_good_* maps
  let stale_policy_keys : Array[String] = []
  for k, _ in last_good_auto_clean {
    if active_policy_keys.get(k) is None {
      stale_policy_keys.push(k)
    }
  }
  for k in stale_policy_keys {
    last_good_auto_clean.remove(k)
    last_good_release_pkgs.remove(k)
    last_good_ignore_manifest_dirs.remove(k)
  }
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
  let stale_name_keys : Array[String] = []
  for k, _ in last_good_declared_names {
    if active_pkg_keys.get(k) is None {
      stale_name_keys.push(k)
    }
  }
  for k in stale_name_keys {
    last_good_declared_names.remove(k)
  }
  let stale_parsed_keys : Array[String] = []
  for k, _ in last_good_parsed {
    if active_pkg_keys.get(k) is None {
      stale_parsed_keys.push(k)
    }
  }
  for k in stale_parsed_keys {
    last_good_parsed.remove(k)
  }

  // Resolve PkgDep edges (valid manifests overwrite last_good_deps only when no manifest is corrupt!)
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

  let has_any_corrupt = !corrupt_manifests.is_empty()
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
    if !has_any_corrupt {
      last_good_deps[mf_rel] = edges
    }
  }

  // Resolve all polyglot (JS/TS, Rust, Python, Go) edges via unified pure resolver
  let polyglot_edges_by_mf : Map[String, Array[(String, String)]] = Map([])
  resolve_polyglot_manifests(
    polyglot_records,
    pkg_by_dir,
    declared_name_to_pkg,
    polyglot_edges_by_mf,
  )
  for mf_rel, edges in polyglot_edges_by_mf {
    for edge in edges {
      add_dep_edge(edge.0, edge.1)
    }
    if !has_any_corrupt {
      last_good_deps[mf_rel] = edges
    }
  }

  for cp in corrupt_pkg_manifests {
    let mf_rel = cp.1
    for edge in last_good_deps.get(mf_rel).unwrap_or([]) {
      add_dep_edge(edge.0, edge.1)
    }
    for pair in last_good_declared_names.get(mf_rel).unwrap_or([]) {
      record_declared_pkg_name(declared_name_to_pkg, pair.0, pair.1)
    }
  }
  if has_any_corrupt {
    for _, edges in last_good_deps {
      for edge in edges {
        add_dep_edge(edge.0, edge.1)
      }
    }
  }

  // Resolve `public_release_pkgs` supporting directory paths, declared package names,
  // and PEP 503 normalized Python spellings (fail-closed: map to ALL matching packages).
  let release_pkgs : Array[String] = []
  for r in raw_release_pkgs {
    if !release_pkgs.contains(r) {
      release_pkgs.push(r)
    }
    for mapped_pkg in declared_name_to_pkg.get(r).unwrap_or([]) {
      if !mapped_pkg.is_empty() && !release_pkgs.contains(mapped_pkg) {
        release_pkgs.push(mapped_pkg)
      }
    }
    let norm_r = pep503_normalize(r)
    if norm_r != r {
      for mapped_pkg in declared_name_to_pkg.get(norm_r).unwrap_or([]) {
        if !mapped_pkg.is_empty() && !release_pkgs.contains(mapped_pkg) {
          release_pkgs.push(mapped_pkg)
        }
      }
    }
  }

  all_pkg_deps.sort()
  auto_clean_dirs.sort()
  release_pkgs.sort()
  ignore_manifest_dirs.sort()
  corrupt_manifests.sort()

  // Construct a fresh immutable base Engine with ONLY static manifest facts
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
    manifest_records,
    manifest_paths,
    dir_ctimes,
    dir_paths,
    recently_changed,
    last_good_deps,
    last_good_declared_names,
    last_good_parsed,
    last_good_modules,
    last_good_auto_clean,
    last_good_release_pkgs,
    last_good_ignore_manifest_dirs,
    all_pkg_deps,
    pkg_by_dir,
    auto_clean_dirs: effective_auto_clean_dirs,
    release_pkgs,
    ignore_manifest_dirs: effective_ignore_dirs,
    corrupt_manifests,
    snapshot_rev: prev_rev + 1L,
    snapshot_engine,
    snapshot_error,
    last_used_seq: 0L,
  }
}

///|
/// Full concurrent manifest discovery + concurrent manifest read/parse + immutable Engine build.
/// Used for cold start, `refresh_mode="force"`, `audit_diff`, and newly discovered root/ancestor manifests.
/// When `ignore_dirs_override` / `auto_clean_dirs_override` are `Some(dirs)` (e.g. cold L3 `audit_diff`
/// when `.guard-policy.json` was modified in the working tree), BFS & ownership use trusted overrides.
async fn build_workspace_snapshot(
  ws_real_norm : String,
  prev_opt : WorkspaceSnapshot?,
  ignore_dirs_override~ : Array[String]? = None,
  auto_clean_dirs_override~ : Array[String]? = None,
) -> WorkspaceSnapshot {
  let manifest_records : Map[String, ManifestRecord] = Map([])
  let dir_ctimes : Map[String, (Int64, Int32)] = Map([])
  let ignore_manifest_dirs : Array[String] = []

  // 1. Read & parse root policy manifests FIRST so `ignore_manifest_dirs` gates BFS discovery
  for fname in [".guard-policy.json", ".guard-release.json"] {
    let abs_p = "\{ws_real_norm}/\{fname}"
    let k_opt : @fs.FileKind? = try {
      Some(@fs.kind(abs_p, follow_symlink=false))
    } catch {
      _ => None
    }
    if k_opt is Some(_) {
      let rec = read_and_parse_manifest(ws_real_norm, "", fname)
      manifest_records[rec.rel_path] = rec
      match rec.parsed {
        PolicyOk(_, _, ign) =>
          for d in ign {
            if !ignore_manifest_dirs.contains(d) {
              ignore_manifest_dirs.push(d)
            }
          }
        _ =>
          match prev_opt {
            Some(prev) =>
              for d in prev.last_good_ignore_manifest_dirs
                .get(fname)
                .unwrap_or([]) {
                if !ignore_manifest_dirs.contains(d) {
                  ignore_manifest_dirs.push(d)
                }
              }
            None => ()
          }
      }
    }
  }
  let bfs_ignore_dirs = match ignore_dirs_override {
    Some(ov) => ov
    None => ignore_manifest_dirs
  }

  // 2. Parallel BFS discovery of all MoonBit & polyglot manifests (skipping `bfs_ignore_dirs`)
  let discovered : Array[(String, String)] = []
  discover_moon_manifests_from_frontier(
    ws_real_norm,
    [""],
    None,
    bfs_ignore_dirs,
    discovered,
    dir_ctimes,
  )

  // 3. Read & parse all discovered manifests concurrently
  let n = discovered.length()
  let parsed_slots : Array[ManifestRecord?] = Array::make(n, None)
  parallel_for_indices(n, SnapshotIoWorkers, async fn(i) {
    let pair = discovered[i]
    parsed_slots[i] = Some(
      read_and_parse_manifest(ws_real_norm, pair.0, pair.1),
    )
  })
  for slot in parsed_slots {
    match slot {
      Some(rec) => manifest_records[rec.rel_path] = rec
      None => ()
    }
  }

  assemble_workspace_snapshot(
    ws_real_norm,
    prev_opt,
    manifest_records,
    dir_ctimes,
    Map([]),
    ignore_dirs_override~,
    auto_clean_dirs_override~,
  )
}

///|
/// Fast incremental metadata rebuild when one or more tracked manifests changed:
/// 1. Checks tracked `dir_ctimes` concurrently and walks ONLY directories whose `ctime` changed
///    (plus any brand-new subdirectories) to catch newly created manifests anywhere in the repo.
/// 2. Reuses cached `ManifestRecord`s for all unchanged manifests (0 reads / 0 parses).
/// 3. Re-reads & re-parses ONLY `modified_paths` + newly discovered manifests concurrently.
/// 4. Atomically constructs a brand-new immutable `@latticelog.Engine` from the merged metadata.
async fn rebuild_snapshot_incremental(
  ws_real_norm : String,
  prev : WorkspaceSnapshot,
  modified_paths : Array[String],
  deleted_paths : Array[String],
) -> WorkspaceSnapshot {
  // 1. Check tracked directory ctimes concurrently to detect any new manifests or subdirs
  let dir_paths = prev.dir_paths
  let dn = dir_paths.length()
  // 0 = unchanged, 1 = changed, 2 = deleted
  let dir_states : Array[Int] = Array::make(dn, 0)
  let new_dir_ctimes : Map[String, (Int64, Int32)] = Map([])
  parallel_for_indices(dn, SnapshotIoWorkers, async fn(i) {
    let rel_dir = dir_paths[i]
    let abs_dir = if rel_dir.is_empty() {
      ws_real_norm
    } else {
      "\{ws_real_norm}/\{rel_dir}"
    }
    let ct_opt : @fs.Timestamp? = try {
      Some(@fs.ctime(abs_dir, follow_symlink=false))
    } catch {
      _ => None
    }
    match ct_opt {
      None => dir_states[i] = 2
      Some(ct) =>
        match prev.dir_ctimes.get(rel_dir) {
          Some((old_s, old_ns)) if ct.sec() == old_s &&
            ct.subsec_nanos() == old_ns => ()
          _ => dir_states[i] = 1
        }
    }
  })

  let dirty_dirs : Array[String] = []
  let removed_dirs : Map[String, Bool] = Map([])
  for i = 0; i < dn; i = i + 1 {
    let rel_dir = dir_paths[i]
    if dir_states[i] == 0 {
      match prev.dir_ctimes.get(rel_dir) {
        Some(ct) => new_dir_ctimes[rel_dir] = ct
        None => ()
      }
    } else if dir_states[i] == 1 {
      dirty_dirs.push(rel_dir)
    } else {
      removed_dirs[rel_dir] = true
    }
  }

  let newly_discovered : Array[(String, String)] = []
  if !dirty_dirs.is_empty() {
    discover_moon_manifests_from_frontier(
      ws_real_norm,
      dirty_dirs,
      Some(prev.dir_ctimes),
      prev.ignore_manifest_dirs,
      newly_discovered,
      new_dir_ctimes,
    )
  }

  // 2. Start from unchanged cached ManifestRecords
  let deleted_set : Map[String, Bool] = Map([])
  for p in deleted_paths {
    deleted_set[p] = true
  }
  let to_read_map : Map[String, String] = Map([]) // mf_rel -> rel_dir
  for p in modified_paths {
    match prev.manifest_records.get(p) {
      Some(rec) => to_read_map[p] = rec.rel_dir
      None => {
        let d = dirname_posix(p)
        to_read_map[p] = if d == "." { "" } else { d }
      }
    }
  }
  for pair in newly_discovered {
    let rel_dir = pair.0
    let mf_rel = pair.1
    if !prev.manifest_records.contains(mf_rel) {
      to_read_map[mf_rel] = rel_dir
    }
  }

  let manifest_records : Map[String, ManifestRecord] = Map([])
  for k, rec in prev.manifest_records {
    if deleted_set.contains(k) || to_read_map.contains(k) {
      continue
    }
    if removed_dirs.contains(rec.rel_dir) {
      continue
    }
    manifest_records[k] = rec
  }

  // 3. Re-read & re-parse ONLY changed / newly discovered manifests
  let to_read_list : Array[(String, String)] = []
  for mf_rel, rel_dir in to_read_map {
    to_read_list.push((rel_dir, mf_rel))
  }
  to_read_list.sort()
  let rn = to_read_list.length()
  let fresh_slots : Array[ManifestRecord?] = Array::make(rn, None)
  parallel_for_indices(rn, SnapshotIoWorkers, async fn(i) {
    let pair = to_read_list[i]
    fresh_slots[i] = Some(
      read_and_parse_manifest(ws_real_norm, pair.0, pair.1),
    )
  })
  let recently_changed : Map[String, Bool] = Map([])
  for slot in fresh_slots {
    match slot {
      Some(rec) => {
        manifest_records[rec.rel_path] = rec
        recently_changed[rec.rel_path] = true
      }
      None => ()
    }
  }

  assemble_workspace_snapshot(
    ws_real_norm,
    Some(prev),
    manifest_records,
    new_dir_ctimes,
    recently_changed,
  )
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
/// - `"auto"`: fast concurrent freshness check (ctime statx for large repos, full FNV-1a hash for
///   small repos and recently-changed manifests) + incremental metadata rebuild on edits.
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
    ("auto", Some(prev)) if prev.snapshot_engine is Some(_) =>
      match check_snapshot_freshness(ws_real_norm, prev, target_hints) {
        Fresh => {
          self.touch(prev)
          (prev, true)
        }
        IncrementalChanges(modified, deleted) => {
          let fresh = rebuild_snapshot_incremental(
            ws_real_norm,
            prev,
            modified,
            deleted,
          )
          self.put(fresh)
          (fresh, false)
        }
        NeedsFullDiscovery => {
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
/// - Skips polyglot test files (`*_test.mbt`, `*_wbtest.mbt`, `*.test.*`, `*.spec.*`, `*_test.go`,
///   `test_*.py`, `*_test.py`, Rust `tests/*.rs`/`benches/*.rs`/`examples/*.rs`).
/// - Skips files inside `auto_clean_dirs`.
/// - Maps non-protected, non-secret rootless files to `"<repo-root>"`.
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
  if is_moon_test_file(base) || is_polyglot_test_file(clean, base) {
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

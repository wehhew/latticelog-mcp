///|
/// Zero-dependency polyglot manifest extractors and unified workspace graph
/// resolution for `wehhew/latticelog_mcp` (Issue #15):
/// - JS/TS: `package.json` + `pnpm-workspace.yaml`
/// - Rust: `Cargo.toml` (members, virtual workspaces, `[workspace.dependencies]`)
/// - Python: `pyproject.toml` (PEP 621, PEP 503/508, `[tool.uv.sources]`, Poetry)
/// - Go: `go.mod` + `go.work` (single- & multi-line blocks, `=> .`, backtick literals)
///
/// All types and helpers are package-private (`priv`, 0 `.mbti` diff) and strictly
/// reuse `toml_parse_11` (`toml.mbt`), `@json.parse`, and `MaxManifestBytes` (2 MiB).

///|
const MaxGlobSteps : Int32 = 4096

///|
const MaxWorkspacePatterns : Int32 = 512

///|
const MaxSnapshotGlobOps : Int32 = 65536

///|
priv enum JsDepSpec {
  ByName(String)
  ByRelPath(String)
}

///|
priv struct JsManifestData {
  pkg_name : String?
  is_package_root : Bool
  has_workspaces : Bool
  workspace_patterns : Array[String]
  deps : Array[JsDepSpec]
}

///|
priv struct CargoDepSpec {
  dep_key : String
  pkg_name : String?
  rel_path : String?
  workspace : Bool
}

///|
priv struct CargoManifestData {
  pkg_name : String?
  is_package_root : Bool
  has_workspace : Bool
  ws_deps : Map[String, CargoDepSpec]
  deps : Array[CargoDepSpec]
}

///|
priv struct PyDepSpec {
  norm_name : String
  rel_path : String?
  from_ws_root : Bool
}

///|
priv struct PyUvSource {
  workspace : Bool
  rel_path : String?
}

///|
priv struct PyManifestData {
  pkg_name : String?
  norm_name : String?
  is_package_root : Bool
  has_uv_workspace : Bool
  deps : Array[PyDepSpec]
  uv_sources : Map[String, Array[PyUvSource]]
}

///|
priv struct GoModData {
  mod_path : String
  requires : Array[String]
  replaces : Array[(String, String?)]
}

///|
priv struct GoWorkData {
  use_dirs : Array[String]
  replaces : Array[(String, String?)]
}

///|
fn is_discovered_manifest_name(name : String) -> Bool {
  let low = ascii_lower(name)
  low == "moon.mod" ||
  low == "moon.mod.json" ||
  low == "moon.pkg" ||
  low == "moon.pkg.json" ||
  low == "package.json" ||
  low == "pnpm-workspace.yaml" ||
  low == "cargo.toml" ||
  low == "pyproject.toml" ||
  low == "go.mod" ||
  low == "go.work"
}

///|
fn has_control_char(s : String) -> Bool {
  for c in s {
    let code = c.to_int()
    if code < 0x20 || code == 0x7f {
      return true
    }
  }
  false
}

///|
/// Strictly validate a single `.guard-policy.json` `ignore_manifest_dirs` entry:
/// must be non-empty, relative (no leading `/` or `\` or drive letter), contain no
/// `..` / `.` / empty segments, and contain no control characters.
fn validate_ignore_manifest_dir(raw : String) -> Result[String, String] {
  if raw.is_empty() || raw.trim().is_empty() || raw != raw.trim().to_owned() {
    return Err(
      "ignore_manifest_dirs entry must be non-empty without surrounding whitespace",
    )
  }
  if has_control_char(raw) {
    return Err("ignore_manifest_dirs entry contains control character")
  }
  if raw.has_prefix("/") || raw.has_prefix("\\") || is_abs_path(raw) {
    return Err("ignore_manifest_dirs entry must be relative: '\{raw}'")
  }
  let norm = strip_trailing_slashes(norm_slash(raw))
  if norm.is_empty() || norm == "." || norm == ".." {
    return Err("ignore_manifest_dirs entry invalid: '\{raw}'")
  }
  for sv in norm.split("/") {
    let seg = sv.to_owned()
    if seg.is_empty() ||
      seg.trim().is_empty() ||
      seg == "." ||
      seg == ".." {
      return Err(
        "ignore_manifest_dirs entry contains forbidden segment: '\{raw}'",
      )
    }
  }
  Ok(norm)
}

///|
fn is_ignored_manifest_dir_path(
  rel_path : String,
  ignore_dirs : Array[String],
) -> Bool {
  if ignore_dirs.is_empty() {
    return false
  }
  let clean = strip_trailing_slashes(norm_slash(rel_path))
  for dir in ignore_dirs {
    if clean == dir || clean.has_prefix("\{dir}/") {
      return true
    }
  }
  false
}

///|
/// Resolve a manifest-local relative path against `base_dir` (relative to workspace root).
/// Refuses absolute paths, control characters, and any path escaping the workspace root (`..`).
/// Returns `Some("")` for the workspace root itself, `Some("a/b")` for a subdir, or `None`.
fn resolve_rel_inside_ws(base_dir : String, raw_rel : String) -> String? {
  let trimmed = raw_rel.trim().to_owned()
  if trimmed.is_empty() || has_control_char(trimmed) {
    return None
  }
  let norm = norm_slash(trimmed)
  if norm.has_prefix("/") || is_abs_path(norm) {
    return None
  }
  let joined = if base_dir.is_empty() { norm } else { "\{base_dir}/\{norm}" }
  let collapsed = strip_trailing_slashes(collapse_rel_path(joined))
  if collapsed == ".." || collapsed.has_prefix("../") {
    return None
  }
  if collapsed == "." || collapsed.is_empty() {
    Some("")
  } else {
    Some(collapsed)
  }
}

///|
fn is_archive_target(spec : String) -> Bool {
  let low = ascii_lower(spec.trim().to_owned())
  low.has_suffix(".tgz") || low.has_suffix(".tar.gz") || low.has_suffix(".zip")
}

///|
/// Extract real package name from `npm:@scope/pkg@^1.0.0` or `npm:pkg@1.0.0`.
fn parse_npm_alias_pkg_name(spec : String) -> String? {
  if !spec.has_prefix("npm:") {
    return None
  }
  let rest = spec[4:].to_owned().trim().to_owned()
  if rest.is_empty() {
    return None
  }
  let chars = rest.to_array()
  let n = chars.length()
  let start_search = if chars[0] == '@' { 1 } else { 0 }
  let mut at_idx = -1
  for i = start_search; i < n; i = i + 1 {
    if chars[i] == '@' {
      at_idx = i
      break
    }
  }
  let name = if at_idx > 0 {
    let buf = StringBuilder()
    for i = 0; i < at_idx; i = i + 1 {
      buf.write_char(chars[i])
    }
    buf.to_string()
  } else {
    rest
  }
  if name.is_empty() {
    None
  } else {
    Some(name)
  }
}

///|
fn validate_workspace_glob_pattern(raw : String) -> Result[String, String] {
  let trimmed = raw.trim().to_owned()
  if trimmed.is_empty() || has_control_char(trimmed) {
    return Err("invalid workspace glob pattern")
  }
  let body = if trimmed.has_prefix("!") {
    trimmed[1:].to_owned().trim().to_owned()
  } else {
    trimmed
  }
  if body.is_empty() ||
    body.has_prefix("/") ||
    body.has_prefix("\\") ||
    is_abs_path(body) {
    return Err("workspace glob pattern must be relative: '\{raw}'")
  }
  let norm = strip_trailing_slashes(norm_slash(body))
  for sv in norm.split("/") {
    let seg = sv.to_owned()
    if seg == ".." {
      return Err("workspace glob pattern may not contain '..': '\{raw}'")
    }
  }
  Ok(trimmed)
}

///|
/// Strict `package.json` parser (JS/TS).
/// - Fails closed on JSON syntax errors or non-object dependency sections.
/// - Excludes `devDependencies` from production blast-radius edges.
/// - Distinguishes `workspace:<semver>` (package name) from `workspace:./...` (relative path).
/// - Sets `is_package_root = false` on subpath-export proxy & module-marker `package.json` files
///   lacking both `"name"` and `"workspaces"`.
fn parse_package_json_strict(txt : String) -> Result[JsManifestData, String] {
  let parsed = @json.parse(strip_utf8_bom(txt)) catch {
    err => return Err("invalid JSON in package.json: \{err}")
  }
  guard parsed is Object(m) else {
    return Err("package.json root must be a JSON object")
  }
  let pkg_name : String? = match m.get("name") {
    None | Some(Null) => None
    Some(String(s)) => {
      let t = s.trim().to_owned()
      if t.is_empty() {
        None
      } else {
        Some(t)
      }
    }
    Some(_) => return Err("package.json 'name' must be a string")
  }
  let workspace_patterns : Array[String] = []
  let mut has_workspaces = false
  match m.get("workspaces") {
    None | Some(Null) => ()
    Some(Array(arr)) => {
      has_workspaces = true
      if arr.length() > MaxWorkspacePatterns {
        return Err("package.json workspaces exceeds pattern limit")
      }
      for it in arr {
        match it {
          String(s) =>
            match validate_workspace_glob_pattern(s) {
              Ok(p) => workspace_patterns.push(p)
              Err(e) => return Err(e)
            }
          _ => return Err("package.json workspaces entries must be strings")
        }
      }
    }
    Some(Object(wm)) =>
      match wm.get("packages") {
        None => ()
        Some(Array(arr)) => {
          has_workspaces = true
          if arr.length() > MaxWorkspacePatterns {
            return Err("package.json workspaces.packages exceeds pattern limit")
          }
          for it in arr {
            match it {
              String(s) =>
                match validate_workspace_glob_pattern(s) {
                  Ok(p) => workspace_patterns.push(p)
                  Err(e) => return Err(e)
                }
              _ =>
                return Err(
                  "package.json workspaces.packages entries must be strings",
                )
            }
          }
        }
        Some(_) =>
          return Err("package.json workspaces.packages must be an array")
      }
    Some(_) =>
      return Err("package.json 'workspaces' must be an array or object")
  }

  let deps : Array[JsDepSpec] = []
  for section in ["dependencies", "peerDependencies", "optionalDependencies"] {
    match m.get(section) {
      None | Some(Null) => ()
      Some(Object(dm)) =>
        for dep_name, val in dm {
          guard val is String(spec_raw) else {
            return Err("package.json \{section}[\{dep_name}] must be a string")
          }
          let spec = spec_raw.trim().to_owned()
          if spec.is_empty() || is_archive_target(spec) {
            continue
          }
          if spec.has_prefix("npm:") {
            match parse_npm_alias_pkg_name(spec) {
              Some(real_name) => deps.push(ByName(real_name))
              None => deps.push(ByName(dep_name))
            }
          } else if spec.has_prefix("file:") {
            let p = spec[5:].to_owned().trim().to_owned()
            if !p.is_empty() && !is_archive_target(p) {
              deps.push(ByRelPath(p))
            }
          } else if spec.has_prefix("link:") {
            let p = spec[5:].to_owned().trim().to_owned()
            if !p.is_empty() && !is_archive_target(p) {
              deps.push(ByRelPath(p))
            }
          } else if spec.has_prefix("portal:") {
            let p = spec[7:].to_owned().trim().to_owned()
            if !p.is_empty() && !is_archive_target(p) {
              deps.push(ByRelPath(p))
            }
          } else if spec.has_prefix("workspace:") {
            let rest = spec[10:].to_owned().trim().to_owned()
            if rest == "." ||
              rest == ".." ||
              rest.has_prefix("./") ||
              rest.has_prefix("../") {
              if !is_archive_target(rest) {
                deps.push(ByRelPath(rest))
              }
            } else if rest.has_prefix("@") || rest.contains("@") {
              // pnpm/Yarn workspace alias: `"my-alias": "workspace:@acme/core@^1.0.0"` or `"workspace:core@^1.0.0"`
              match parse_npm_alias_pkg_name("npm:\{rest}") {
                Some(real_name) => deps.push(ByName(real_name))
                None => deps.push(ByName(dep_name))
              }
            } else {
              deps.push(ByName(dep_name))
            }
          } else {
            deps.push(ByName(dep_name))
          }
        }
      Some(_) => return Err("package.json '\{section}' must be a JSON object")
    }
  }

  let is_package_root = pkg_name is Some(_) || has_workspaces
  Ok({ pkg_name, is_package_root, has_workspaces, workspace_patterns, deps })
}

///|
/// Strip an unquoted `# ...` comment from a YAML scalar line and parse optional single/double quotes.
/// Rejects YAML anchors (`&`), aliases (`*`), merge keys (`<<:`), and unclosed quotes.
fn parse_yaml_scalar_strict(raw : String) -> Result[String, String] {
  let trimmed = raw.trim().to_owned()
  if trimmed.is_empty() {
    return Err("empty YAML list item in pnpm-workspace.yaml")
  }
  if trimmed.has_prefix("&") ||
    trimmed.has_prefix("*") ||
    trimmed.has_prefix("<<") {
    return Err("YAML anchors/aliases/merge keys are forbidden")
  }
  let chars = trimmed.to_array()
  let n = chars.length()
  if chars[0] == '\'' {
    let buf = StringBuilder()
    let mut i = 1
    let mut closed = false
    while i < n {
      if chars[i] == '\'' {
        if i + 1 < n && chars[i + 1] == '\'' {
          buf.write_char('\'')
          i += 2
          continue
        }
        closed = true
        i += 1
        break
      }
      buf.write_char(chars[i])
      i += 1
    }
    if !closed {
      return Err("unclosed single-quoted scalar in pnpm-workspace.yaml")
    }
    while i < n && chars[i] == ' ' {
      i += 1
    }
    if i < n && chars[i] != '#' {
      return Err("unexpected trailing tokens in pnpm-workspace.yaml")
    }
    return Ok(buf.to_string())
  }
  if chars[0] == '"' {
    let buf = StringBuilder()
    let mut i = 1
    let mut closed = false
    while i < n {
      let c = chars[i]
      if c == '\\' {
        if i + 1 >= n {
          return Err("unterminated escape in pnpm-workspace.yaml")
        }
        let esc = chars[i + 1]
        if esc == '\\' || esc == '"' || esc == '/' {
          buf.write_char(esc)
          i += 2
          continue
        }
        return Err("unsupported escape sequence in pnpm-workspace.yaml")
      }
      if c == '"' {
        closed = true
        i += 1
        break
      }
      buf.write_char(c)
      i += 1
    }
    if !closed {
      return Err("unclosed double-quoted scalar in pnpm-workspace.yaml")
    }
    while i < n && chars[i] == ' ' {
      i += 1
    }
    if i < n && chars[i] != '#' {
      return Err("unexpected trailing tokens in pnpm-workspace.yaml")
    }
    return Ok(buf.to_string())
  }
  // Bare scalar: reject flow containers/anchors/aliases; strip trailing ` # comment`
  let buf = StringBuilder()
  let mut i = 0
  while i < n {
    let c = chars[i]
    if c == '#' && (i == 0 || chars[i - 1] == ' ') {
      break
    }
    if c == '{' || c == '}' || c == '[' || c == ']' || c == '&' {
      return Err("unsupported YAML construct in pnpm-workspace.yaml")
    }
    buf.write_char(c)
    i += 1
  }
  let out = buf.to_string().trim().to_owned()
  if out.is_empty() {
    return Err("empty scalar in pnpm-workspace.yaml")
  }
  Ok(out)
}

///|
/// Check an arbitrary YAML line (outside structurally-delimited quoted strings and `#` comments)
/// for forbidden YAML anchors (`&name`), aliases (`*name`), merge keys (`<<:` / `<< :`), or unclosed quotes.
fn yaml_line_has_forbidden_alias_or_merge(line : String) -> Bool {
  let chars = line.to_array()
  let n = chars.length()
  let mut i = 0
  let mut in_sq = false
  let mut in_dq = false
  let mut at_line_start = true
  let mut at_tok_start = true
  let mut just_closed_json_key = false
  let mut flow_depth = 0
  // In YAML grammar, quoted scalars can only begin at start-of-line, after block `- ` at line start,
  // after structural `:`, or after flow `[`/`{`/`,` inside flow context — NEVER mid-plain-scalar.
  let mut can_open_quote = true
  while i < n {
    let c = chars[i]
    if in_sq {
      if c == '\'' {
        if i + 1 < n && chars[i + 1] == '\'' {
          i += 2
          continue
        }
        in_sq = false
        at_tok_start = false
        can_open_quote = false
        just_closed_json_key = true
      }
      i += 1
      continue
    }
    if in_dq {
      if c == '\\' {
        i += 2
        continue
      }
      if c == '"' {
        in_dq = false
        at_tok_start = false
        can_open_quote = false
        just_closed_json_key = true
      }
      i += 1
      continue
    }
    if c == ' ' || c == '\t' {
      at_tok_start = true
      i += 1
      continue
    }
    if c == '#' && at_tok_start {
      break
    }
    if can_open_quote {
      if c == '\'' {
        in_sq = true
        can_open_quote = false
        at_tok_start = false
        at_line_start = false
        just_closed_json_key = false
        i += 1
        continue
      }
      if c == '"' {
        in_dq = true
        can_open_quote = false
        at_tok_start = false
        at_line_start = false
        just_closed_json_key = false
        i += 1
        continue
      }
      if c == '[' || c == '{' {
        flow_depth += 1
        can_open_quote = true
        at_tok_start = true
        at_line_start = false
        just_closed_json_key = false
        i += 1
        continue
      }
      if c == '!' {
        // YAML tags (`!`, `!!str`, `!<uri>`, `!custom`) are forbidden; quote negation globs as `"!..."`
        return true
      }
      if c == '?' &&
        (flow_depth > 0 ||
        i + 1 == n ||
        chars[i + 1] == ' ' ||
        chars[i + 1] == '\t') {
        // YAML explicit complex mapping keys (`?`) are forbidden (YAML 1.1 & 1.2)
        return true
      }
      if at_line_start && c == '%' {
        // YAML directives (`%TAG`, `%YAML`) are forbidden
        return true
      }
    }
    if at_tok_start {
      if c == '&' && i + 1 < n && chars[i + 1] != ' ' && chars[i + 1] != '\t' {
        return true
      }
      if c == '*' &&
        i + 1 < n &&
        chars[i + 1] != ' ' &&
        chars[i + 1] != '\t' &&
        chars[i + 1] != ',' &&
        chars[i + 1] != ']' &&
        chars[i + 1] != '}' {
        // In YAML 1.1/1.2 an unquoted scalar may never start with `*` (always an alias indicator).
        return true
      }
      if c == '<' && i + 1 < n && chars[i + 1] == '<' {
        let mut k = i + 2
        while k < n && (chars[k] == ' ' || chars[k] == '\t') {
          k += 1
        }
        if k < n &&
          chars[k] == ':' &&
          (k + 1 == n ||
          chars[k + 1] == ' ' ||
          chars[k + 1] == '\t' ||
          flow_depth > 0) {
          return true
        }
      }
      if c == '-' &&
        at_line_start &&
        (i + 1 == n || chars[i + 1] == ' ' || chars[i + 1] == '\t') {
        // Keep `at_line_start = true` so compact nested sequences (`- - ...`) stay in indicator mode
        can_open_quote = true
        at_tok_start = false
        just_closed_json_key = false
        i += 1
        continue
      }
    }
    if c == ':' {
      let next_is_ws_or_eol = i + 1 == n ||
        chars[i + 1] == ' ' ||
        chars[i + 1] == '\t'
      if at_line_start && flow_depth == 0 && next_is_ws_or_eol {
        // Explicit block mapping value indicator (`: - ...`) without key is forbidden
        return true
      }
      let next_is_flow_ind = flow_depth > 0 &&
        i + 1 < n &&
        (chars[i + 1] == ',' ||
        chars[i + 1] == '[' ||
        chars[i + 1] == ']' ||
        chars[i + 1] == '{' ||
        chars[i + 1] == '}')
      if just_closed_json_key || next_is_ws_or_eol || next_is_flow_ind {
        can_open_quote = true
        at_tok_start = just_closed_json_key || next_is_flow_ind
        at_line_start = false
        just_closed_json_key = false
        i += 1
        continue
      }
    }
    if flow_depth > 0 {
      if c == ',' {
        can_open_quote = true
        at_tok_start = true
        just_closed_json_key = false
        i += 1
        continue
      }
      if c == ']' || c == '}' {
        flow_depth -= 1
        can_open_quote = false
        at_tok_start = false
        just_closed_json_key = true
        i += 1
        continue
      }
    }
    at_line_start = false
    at_tok_start = false
    can_open_quote = false
    just_closed_json_key = false
    i += 1
  }
  in_sq || in_dq || flow_depth > 0
}

///|
/// Parse an inline YAML flow sequence such as `["packages/*", 'apps/**']` after `packages:`.
fn parse_yaml_flow_seq_strict(raw : String) -> Result[Array[String], String] {
  let chars = raw.to_array()
  let n = chars.length()
  if n < 2 || chars[0] != '[' {
    return Err("invalid flow sequence in pnpm-workspace.yaml")
  }
  let items : Array[String] = []
  let mut i = 1
  let mut closed = false
  while i < n {
    while i < n && (chars[i] == ' ' || chars[i] == '\t') {
      i += 1
    }
    if i >= n {
      break
    }
    if chars[i] == ']' {
      closed = true
      i += 1
      break
    }
    let start = i
    let mut tok_end = i
    if chars[i] == '\'' || chars[i] == '"' {
      let q = chars[i]
      i += 1
      let mut quote_closed = false
      while i < n {
        if q == '\'' && chars[i] == '\'' {
          if i + 1 < n && chars[i + 1] == '\'' {
            i += 2
            continue
          }
          i += 1
          quote_closed = true
          break
        } else if q == '"' {
          if chars[i] == '\\' {
            i += 2
            continue
          }
          if chars[i] == '"' {
            i += 1
            quote_closed = true
            break
          }
        }
        i += 1
      }
      if !quote_closed {
        return Err("unclosed quote in pnpm-workspace.yaml flow sequence")
      }
      tok_end = i
      while i < n && (chars[i] == ' ' || chars[i] == '\t') {
        i += 1
      }
      if i >= n || (chars[i] != ',' && chars[i] != ']') {
        return Err("unexpected token after quoted entry in pnpm-workspace.yaml flow sequence")
      }
    } else {
      // Unquoted flow scalar: mid-token quotes are ordinary characters, never quote openers
      while i < n && chars[i] != ',' && chars[i] != ']' {
        i += 1
      }
      tok_end = i
    }
    let tok_buf = StringBuilder()
    for k = start; k < tok_end; k = k + 1 {
      tok_buf.write_char(chars[k])
    }
    let tok = tok_buf.to_string().trim().to_owned()
    if tok.is_empty() {
      return Err("empty entry in pnpm-workspace.yaml flow sequence")
    }
    match parse_yaml_scalar_strict(tok) {
      Ok(s) =>
        match validate_workspace_glob_pattern(s) {
          Ok(pat) => {
            if items.length() >= MaxWorkspacePatterns {
              return Err("pnpm-workspace.yaml exceeds pattern limit")
            }
            items.push(pat)
          }
          Err(e) => return Err(e)
        }
      Err(e) => return Err(e)
    }
    if i < n && chars[i] == ',' {
      i += 1
    }
  }
  if !closed {
    return Err("unclosed '[' in pnpm-workspace.yaml")
  }
  while i < n && chars[i] == ' ' {
    i += 1
  }
  if i < n && chars[i] != '#' {
    return Err("unexpected trailing tokens after ']' in pnpm-workspace.yaml")
  }
  Ok(items)
}

///|
fn is_yaml_doc_marker(rest : String) -> Bool {
  if rest == "---" || rest == "..." {
    return true
  }
  if rest.has_prefix("--- ") ||
    rest.has_prefix("---\t") ||
    rest.has_prefix("... ") ||
    rest.has_prefix("...\t") {
    let tail = rest[3:].to_owned().trim().to_owned()
    return tail.is_empty() || tail.has_prefix("#")
  }
  false
}

///|
/// Strict bounded indentation parser for `pnpm-workspace.yaml`:
/// extracts `packages:` sequence entries (block at indent 0 or >0, or inline flow `[...]`),
/// safely skips valid pnpm v9/v10 top-level sections (`catalog:`, `onlyBuiltDependencies:`, etc.),
/// and rejects YAML anchors (`&`), aliases (`*`), merge keys (`<<:`), tab indentation,
/// illegal nesting inside `packages:`, and pattern counts above `MaxWorkspacePatterns`.
fn parse_pnpm_workspace_yaml_strict(
  txt : String,
) -> Result[Array[String], String] {
  let clean = strip_utf8_bom(txt)
  let patterns : Array[String] = []
  let mut in_packages = false
  let mut in_other_section = false
  let mut saw_packages = false
  let mut list_indent = -1
  let mut line_count = 0
  for lv in clean.split("\n") {
    line_count += 1
    if line_count > 4096 {
      return Err("pnpm-workspace.yaml exceeds line limit")
    }
    let raw_line = lv.to_owned().trim_end(chars="\r").to_owned()
    if raw_line.contains("\r") {
      return Err("bare CR line break is forbidden in pnpm-workspace.yaml")
    }
    let chars = raw_line.to_array()
    let n = chars.length()
    let mut indent = 0
    while indent < n && chars[indent] == ' ' {
      indent += 1
    }
    if indent < n && chars[indent] == '\t' {
      return Err("tab indentation is forbidden in pnpm-workspace.yaml")
    }
    if indent >= n || chars[indent] == '#' {
      continue
    }
    let rest = raw_line[indent:].to_owned()
    if indent == 0 {
      if is_yaml_doc_marker(rest) {
        in_packages = false
        in_other_section = false
        list_indent = -1
        continue
      }
      if rest.has_prefix("--- ") ||
        rest.has_prefix("---\t") ||
        rest.has_prefix("... ") ||
        rest.has_prefix("...\t") {
        return Err("inline document marker payload is forbidden in pnpm-workspace.yaml")
      }
    }
    if rest.has_prefix("&") ||
      rest.has_prefix("*") ||
      rest.has_prefix("<<:") ||
      yaml_line_has_forbidden_alias_or_merge(rest) {
      return Err("YAML anchors/aliases/merge keys are forbidden")
    }
    if indent == 0 {
      // Allow zero-indented sequence items (`packages:\n- "packages/*"`) when inside `packages:`
      if in_packages && (rest.has_prefix("- ") || rest == "-") {
        if list_indent < 0 {
          list_indent = 0
        } else if list_indent != 0 {
          return Err("inconsistent indentation in pnpm-workspace.yaml")
        }
        let item_raw = if rest.length() > 2 { rest[2:].to_owned() } else { "" }
        let item = match parse_yaml_scalar_strict(item_raw) {
          Ok(s) => s
          Err(e) => return Err(e)
        }
        match validate_workspace_glob_pattern(item) {
          Ok(pat) => {
            if patterns.length() >= MaxWorkspacePatterns {
              return Err("pnpm-workspace.yaml exceeds pattern limit")
            }
            patterns.push(pat)
          }
          Err(e) => return Err(e)
        }
        continue
      }
      // Allow zero-indented list items under a skipped top-level section (e.g. `onlyBuiltDependencies:\n- esbuild`)
      if in_other_section && (rest.has_prefix("- ") || rest == "-") {
        continue
      }
      if rest.has_prefix("packages:") {
        let after = rest[9:].to_owned().trim().to_owned()
        saw_packages = true
        in_other_section = false
        list_indent = -1
        if after.is_empty() || after.has_prefix("#") {
          in_packages = true
        } else if after.has_prefix("[") {
          match parse_yaml_flow_seq_strict(after) {
            Ok(flow_pats) =>
              for p in flow_pats {
                if patterns.length() >= MaxWorkspacePatterns {
                  return Err("pnpm-workspace.yaml exceeds pattern limit")
                }
                patterns.push(p)
              }
            Err(e) => return Err(e)
          }
          in_packages = false
        } else {
          return Err("unsupported inline value after 'packages:'")
        }
        continue
      }
      // Top-level YAML key for pnpm v9/v10 settings (e.g. `catalog:`, `onlyBuiltDependencies:`)
      match rest.find(":") {
        Some(cidx) if cidx > 0 => {
          in_packages = false
          in_other_section = true
          list_indent = -1
          continue
        }
        _ =>
          return Err("unexpected top-level syntax in pnpm-workspace.yaml")
      }
    }
    if in_other_section {
      continue
    }
    if !in_packages {
      return Err("unexpected indented line before 'packages:'")
    }
    if !rest.has_prefix("- ") && rest != "-" {
      return Err("expected '- <pattern>' entry under 'packages:'")
    }
    if list_indent < 0 {
      list_indent = indent
    } else if indent != list_indent {
      return Err("inconsistent or nested indentation in pnpm-workspace.yaml")
    }
    let item_raw = if rest.length() > 2 { rest[2:].to_owned() } else { "" }
    let item = match parse_yaml_scalar_strict(item_raw) {
      Ok(s) => s
      Err(e) => return Err(e)
    }
    match validate_workspace_glob_pattern(item) {
      Ok(pat) => {
        if patterns.length() >= MaxWorkspacePatterns {
          return Err("pnpm-workspace.yaml exceeds pattern limit")
        }
        patterns.push(pat)
      }
      Err(e) => return Err(e)
    }
  }
  if !saw_packages {
    return Err("pnpm-workspace.yaml missing 'packages:' section")
  }
  Ok(patterns)
}

///|
/// Match a single path segment against a glob segment containing `*` and `?` with a shared step budget.
/// Sets `exhausted.val = true` if `MaxGlobSteps` is exceeded so callers can fail closed.
fn glob_match_segment(
  seg : String,
  pat : String,
  steps : Ref[Int32],
  exhausted : Ref[Bool],
) -> Bool {
  let s = seg.to_array()
  let p = pat.to_array()
  let sn = s.length()
  let pn = p.length()
  let mut si = 0
  let mut pi = 0
  let mut star_pi = -1
  let mut star_si = 0
  while si < sn {
    steps.val += 1
    if steps.val > MaxGlobSteps {
      exhausted.val = true
      return false
    }
    if pi < pn && (p[pi] == '?' || p[pi] == s[si]) {
      si += 1
      pi += 1
    } else if pi < pn && p[pi] == '*' {
      star_pi = pi
      star_si = si
      pi += 1
    } else if star_pi >= 0 {
      pi = star_pi + 1
      star_si += 1
      si = star_si
    } else {
      return false
    }
  }
  while pi < pn && p[pi] == '*' {
    pi += 1
  }
  pi == pn
}

///|
/// Bounded, non-recursive segment glob matcher supporting `*`, `?`, and `**`.
/// Uses `Int64` multiplication to prevent `Int32` overflow, enforces `MaxGlobSteps`,
/// and sets `exhausted.val = true` whenever a step/grid limit aborts evaluation.
fn glob_match_rel_dir(
  rel_dir : String,
  raw_pat : String,
  exhausted~ : Ref[Bool] = { val: false },
) -> Bool {
  let clean_dir = strip_trailing_slashes(norm_slash(rel_dir))
  let mut clean_pat = strip_trailing_slashes(norm_slash(raw_pat))
  while clean_pat.has_prefix("./") {
    clean_pat = clean_pat[2:].to_owned()
  }
  if clean_pat == "." {
    return clean_dir.is_empty()
  }
  let dir_segs : Array[String] = []
  if !clean_dir.is_empty() {
    for sv in clean_dir.split("/") {
      let s = sv.to_owned()
      if !s.is_empty() {
        dir_segs.push(s)
      }
    }
  }
  let pat_segs : Array[String] = []
  if !clean_pat.is_empty() {
    for sv in clean_pat.split("/") {
      let s = sv.to_owned()
      if !s.is_empty() {
        pat_segs.push(s)
      }
    }
  }
  let dn = dir_segs.length()
  let pn = pat_segs.length()
  let steps : Ref[Int32] = { val: 0 }
  // Guard with Int64 multiplication so adversarial patterns cannot overflow Int32
  if pn > MaxGlobSteps ||
    dn > MaxGlobSteps ||
    (pn.to_int64() + 1L) * (dn.to_int64() + 1L) > MaxGlobSteps.to_int64() {
    exhausted.val = true
    return false
  }
  let dp : Array[Bool] = Array::make((pn + 1) * (dn + 1), false)
  let cols = dn + 1
  dp[0] = true
  for pi = 0; pi < pn; pi = pi + 1 {
    if pat_segs[pi] == "**" {
      if dp[pi * cols] {
        dp[(pi + 1) * cols] = true
      }
    }
    for di = 0; di < dn; di = di + 1 {
      steps.val += 1
      if steps.val > MaxGlobSteps {
        exhausted.val = true
        return false
      }
      if pat_segs[pi] == "**" {
        if dp[pi * cols + di] ||
          dp[pi * cols + di + 1] ||
          dp[(pi + 1) * cols + di] {
          dp[(pi + 1) * cols + di + 1] = true
        }
      } else if dp[pi * cols + di] {
        let seg_ok = glob_match_segment(dir_segs[di], pat_segs[pi], steps, exhausted)
        if exhausted.val {
          return false
        }
        if seg_ok {
          dp[(pi + 1) * cols + di + 1] = true
        }
      }
    }
  }
  dp[pn * cols + dn]
}

///|
fn parse_cargo_dep_entry(
  dep_key : String,
  val : TomlValue,
) -> Result[CargoDepSpec, String] {
  match val {
    String(_) => Ok({ dep_key, pkg_name: None, rel_path: None, workspace: false })
    Table(t) => {
      let pkg_name : String? = match t.get("package") {
        None => None
        Some(String(s)) => {
          let tr = s.trim().to_owned()
          if tr.is_empty() {
            return Err("Cargo.toml dependency '\{dep_key}.package' is empty")
          }
          Some(tr)
        }
        Some(_) =>
          return Err("Cargo.toml dependency '\{dep_key}.package' must be string")
      }
      let rel_path : String? = match t.get("path") {
        None => None
        Some(String(s)) => {
          let tr = s.trim().to_owned()
          if tr.is_empty() {
            return Err("Cargo.toml dependency '\{dep_key}.path' is empty")
          }
          Some(tr)
        }
        Some(_) =>
          return Err("Cargo.toml dependency '\{dep_key}.path' must be string")
      }
      let workspace : Bool = match t.get("workspace") {
        None => false
        Some(Boolean(b)) => b
        Some(_) =>
          return Err(
            "Cargo.toml dependency '\{dep_key}.workspace' must be bool",
          )
      }
      Ok({ dep_key, pkg_name, rel_path, workspace })
    }
    _ => Err("Cargo.toml dependency '\{dep_key}' must be string or table")
  }
}

///|
fn collect_cargo_dep_table(
  tbl : Map[String, TomlValue],
  out : Array[CargoDepSpec],
) -> Result[Unit, String] {
  for dep_key, val in tbl {
    match parse_cargo_dep_entry(dep_key, val) {
      Ok(spec) => out.push(spec)
      Err(e) => return Err(e)
    }
  }
  Ok(())
}

///|
/// Strict `Cargo.toml` parser backed by hardened `toml_parse_11`.
/// Extracts `[package].name`, `[workspace.dependencies]`, `[dependencies]`,
/// `[build-dependencies]`, and `[target.<cfg>.(build-)dependencies]`.
/// Excludes `[dev-dependencies]` and `[target.<cfg>.dev-dependencies]`.
fn parse_cargo_toml_strict(txt : String) -> Result[CargoManifestData, String] {
  let root = match toml_parse_11(strip_utf8_bom(txt)) {
    Ok(t) => t
    Err(e) => return Err("invalid TOML in Cargo.toml: \{e}")
  }
  let pkg_name : String? = match root.get("package") {
    None => None
    Some(Table(pt)) =>
      match pt.get("name") {
        None => None
        Some(String(s)) => {
          let tr = s.trim().to_owned()
          if tr.is_empty() {
            return Err("Cargo.toml [package].name must be non-empty")
          }
          Some(tr)
        }
        Some(_) => return Err("Cargo.toml [package].name must be a string")
      }
    Some(_) => return Err("Cargo.toml [package] must be a table")
  }

  let mut has_workspace = false
  let ws_deps : Map[String, CargoDepSpec] = Map([])
  match root.get("workspace") {
    None => ()
    Some(Table(wt)) => {
      has_workspace = true
      match wt.get("dependencies") {
        None => ()
        Some(Table(wdt)) =>
          for dep_key, val in wdt {
            match parse_cargo_dep_entry(dep_key, val) {
              Ok(spec) => ws_deps[dep_key] = spec
              Err(e) => return Err(e)
            }
          }
        Some(_) =>
          return Err("Cargo.toml [workspace.dependencies] must be a table")
      }
    }
    Some(_) => return Err("Cargo.toml [workspace] must be a table")
  }

  let deps : Array[CargoDepSpec] = []
  for sec in ["dependencies", "build-dependencies"] {
    match root.get(sec) {
      None => ()
      Some(Table(dt)) =>
        match collect_cargo_dep_table(dt, deps) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
      Some(_) => return Err("Cargo.toml [\{sec}] must be a table")
    }
  }
  match root.get("target") {
    None => ()
    Some(Table(targets)) =>
      for _, tval in targets {
        match tval {
          Table(tt) =>
            for sec in ["dependencies", "build-dependencies"] {
              match tt.get(sec) {
                None => ()
                Some(Table(dt)) =>
                  match collect_cargo_dep_table(dt, deps) {
                    Ok(_) => ()
                    Err(e) => return Err(e)
                  }
                Some(_) =>
                  return Err("Cargo.toml [target.*.\{sec}] must be a table")
              }
            }
          _ => return Err("Cargo.toml [target.*] entry must be a table")
        }
      }
    Some(_) => return Err("Cargo.toml [target] must be a table")
  }

  let is_package_root = pkg_name is Some(_)
  Ok({ pkg_name, is_package_root, has_workspace, ws_deps, deps })
}

///|
/// PEP 503 Python package name normalization: lowercase ASCII + collapse runs of `[-_.]` to `-`.
fn pep503_normalize(name : String) -> String {
  let low = ascii_lower(name.trim().to_owned())
  let buf = StringBuilder()
  let mut prev_dash = false
  for c in low {
    if c == '-' || c == '_' || c == '.' {
      if !prev_dash {
        buf.write_char('-')
        prev_dash = true
      }
    } else {
      buf.write_char(c)
      prev_dash = false
    }
  }
  buf.to_string()
}

///|
/// Parse a PEP 508 dependency specifier into normalized name + optional local relative path.
fn parse_pep508_dep(spec : String) -> PyDepSpec? {
  let trimmed = spec.trim().to_owned()
  if trimmed.is_empty() {
    return None
  }
  // Drop environment marker `; ...`
  let before_marker = match trimmed.find(";") {
    Some(idx) => trimmed[:idx].to_owned().trim().to_owned()
    None => trimmed
  }
  let chars = before_marker.to_array()
  let n = chars.length()
  let mut name_end = 0
  while name_end < n {
    let c = chars[name_end]
    let ok = (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') ||
      c == '-' ||
      c == '_' ||
      c == '.'
    if ok {
      name_end += 1
    } else {
      break
    }
  }
  if name_end == 0 {
    return None
  }
  let norm_name = pep503_normalize(before_marker[:name_end].to_owned())
  let mut rel_path : String? = None
  let mut from_ws_root = false
  match before_marker.find("@") {
    Some(at_idx) => {
      let url = before_marker[at_idx + 1:].to_owned().trim().to_owned()
      if url.has_prefix("file:///") {
        let rest = url[8:].to_owned()
        if rest.has_prefix("${PROJECT_ROOT}/") {
          rel_path = Some(rest[16:].to_owned())
          from_ws_root = true
        } else if rest.has_prefix("$PROJECT_ROOT/") {
          rel_path = Some(rest[14:].to_owned())
          from_ws_root = true
        }
      } else if url.has_prefix("file://./") || url.has_prefix("file://../") {
        rel_path = Some(url[7:].to_owned())
      } else if url.has_prefix("file:./") || url.has_prefix("file:../") {
        rel_path = Some(url[5:].to_owned())
      } else if url.has_prefix("./") || url.has_prefix("../") {
        rel_path = Some(url)
      }
    }
    None => ()
  }
  Some({ norm_name, rel_path, from_ws_root })
}

///|
fn parse_uv_source_table(t : Map[String, TomlValue]) -> Result[PyUvSource, String] {
  let workspace = match t.get("workspace") {
    None => false
    Some(Boolean(b)) => b
    Some(_) => return Err("pyproject.toml uv source 'workspace' must be bool")
  }
  let rel_path : String? = match t.get("path") {
    None => None
    Some(String(s)) => {
      let tr = s.trim().to_owned()
      if tr.is_empty() {
        None
      } else {
        Some(tr)
      }
    }
    Some(_) => return Err("pyproject.toml uv source 'path' must be string")
  }
  Ok({ workspace, rel_path })
}

///|
/// Strict `pyproject.toml` parser backed by hardened `toml_parse_11`.
/// Supports PEP 621 `[project]`, `[tool.uv.sources]`, `[tool.uv.workspace]`, and
/// Poetry `[tool.poetry.dependencies]` (including array-of-tables multi-constraints).
/// Tool-config-only `pyproject.toml` files without `[project].name` or `[tool.poetry].name`
/// set `is_package_root = false` so they do not fragment `FileInPkg`.
fn parse_pyproject_toml_strict(txt : String) -> Result[PyManifestData, String] {
  let root = match toml_parse_11(strip_utf8_bom(txt)) {
    Ok(t) => t
    Err(e) => return Err("invalid TOML in pyproject.toml: \{e}")
  }
  let mut pkg_name : String? = None
  let deps : Array[PyDepSpec] = []
  let uv_sources : Map[String, Array[PyUvSource]] = Map([])
  let mut has_uv_workspace = false

  match root.get("project") {
    None => ()
    Some(Table(pt)) => {
      match pt.get("name") {
        None => ()
        Some(String(s)) => {
          let tr = s.trim().to_owned()
          if !tr.is_empty() {
            pkg_name = Some(tr)
          }
        }
        Some(Scalar | Boolean(_) | Array(_) | Table(_)) =>
          return Err("pyproject.toml [project].name must be a string")
      }
      match pt.get("dependencies") {
        None => ()
        Some(Array(arr)) =>
          for it in arr {
            match it {
              String(s) =>
                match parse_pep508_dep(s) {
                  Some(dep) => deps.push(dep)
                  None => ()
                }
              _ =>
                return Err(
                  "pyproject.toml [project].dependencies entries must be strings",
                )
            }
          }
        Some(_) =>
          return Err("pyproject.toml [project].dependencies must be an array")
      }
    }
    Some(_) => return Err("pyproject.toml [project] must be a table")
  }

  match root.get("tool") {
    None => ()
    Some(Table(tool)) => {
      // [tool.uv.workspace] and [tool.uv.sources]
      match tool.get("uv") {
        None => ()
        Some(Table(uv)) => {
          if uv.get("workspace") is Some(Table(_)) {
            has_uv_workspace = true
          }
          match uv.get("sources") {
            None => ()
            Some(Table(srcs)) =>
              for k, v in srcs {
                let nk = pep503_normalize(k)
                let entries : Array[PyUvSource] = []
                match v {
                  Table(st) =>
                    match parse_uv_source_table(st) {
                      Ok(src) => entries.push(src)
                      Err(e) => return Err(e)
                    }
                  Array(arr) =>
                    for it in arr {
                      match it {
                        Table(st) =>
                          match parse_uv_source_table(st) {
                            Ok(src) => entries.push(src)
                            Err(e) => return Err(e)
                          }
                        _ =>
                          return Err(
                            "pyproject.toml [tool.uv.sources.\{k}] array entries must be tables",
                          )
                      }
                    }
                  _ =>
                    return Err(
                      "pyproject.toml [tool.uv.sources.\{k}] must be a table or array of tables",
                    )
                }
                uv_sources[nk] = entries
              }
            Some(_) =>
              return Err("pyproject.toml [tool.uv.sources] must be a table")
          }
        }
        Some(_) => return Err("pyproject.toml [tool.uv] must be a table")
      }

      // [tool.poetry] & [tool.poetry.dependencies] (exclude dev/test groups)
      match tool.get("poetry") {
        None => ()
        Some(Table(poetry)) => {
          if pkg_name is None {
            match poetry.get("name") {
              None => ()
              Some(String(s)) => {
                let tr = s.trim().to_owned()
                if !tr.is_empty() {
                  pkg_name = Some(tr)
                }
              }
              Some(_) =>
                return Err("pyproject.toml [tool.poetry].name must be a string")
            }
          }
          fn collect_poetry_deps(
            pdeps : Map[String, TomlValue],
            out : Array[PyDepSpec],
          ) -> Result[Unit, String] {
            for dk, dv in pdeps {
              let nk = pep503_normalize(dk)
              if nk == "python" {
                continue
              }
              match dv {
                String(_) =>
                  out.push({
                    norm_name: nk,
                    rel_path: None,
                    from_ws_root: false,
                  })
                Table(dt) => {
                  let rel_path : String? = match dt.get("path") {
                    Some(String(p)) => Some(p.trim().to_owned())
                    None => None
                    Some(_) =>
                      return Err(
                        "pyproject.toml poetry dep '\{dk}.path' must be string",
                      )
                  }
                  out.push({ norm_name: nk, rel_path, from_ws_root: false })
                }
                Array(arr) => {
                  let mut pushed = false
                  for it in arr {
                    match it {
                      Table(dt) => {
                        let rel_path : String? = match dt.get("path") {
                          Some(String(p)) => Some(p.trim().to_owned())
                          None => None
                          Some(_) =>
                            return Err(
                              "pyproject.toml poetry dep '\{dk}.path' must be string",
                            )
                        }
                        out.push({
                          norm_name: nk,
                          rel_path,
                          from_ws_root: false,
                        })
                        pushed = true
                      }
                      String(_) => {
                        out.push({
                          norm_name: nk,
                          rel_path: None,
                          from_ws_root: false,
                        })
                        pushed = true
                      }
                      _ =>
                        return Err(
                          "pyproject.toml poetry dep '\{dk}' array entries must be tables or strings",
                        )
                    }
                  }
                  if !pushed {
                    out.push({
                      norm_name: nk,
                      rel_path: None,
                      from_ws_root: false,
                    })
                  }
                }
                _ =>
                  return Err(
                    "pyproject.toml poetry dep '\{dk}' must be string, table, or array",
                  )
              }
            }
            Ok(())
          }
          match poetry.get("dependencies") {
            None => ()
            Some(Table(pdeps)) =>
              match collect_poetry_deps(pdeps, deps) {
                Ok(_) => ()
                Err(e) => return Err(e)
              }
            Some(_) =>
              return Err(
                "pyproject.toml [tool.poetry.dependencies] must be a table",
              )
          }
          // Poetry 1.2+ `[tool.poetry.group.main.dependencies]` (exclude dev/test groups)
          match poetry.get("group") {
            None => ()
            Some(Table(groups)) =>
              match groups.get("main") {
                None => ()
                Some(Table(main_grp)) =>
                  match main_grp.get("dependencies") {
                    None => ()
                    Some(Table(mdeps)) =>
                      match collect_poetry_deps(mdeps, deps) {
                        Ok(_) => ()
                        Err(e) => return Err(e)
                      }
                    Some(_) =>
                      return Err(
                        "pyproject.toml [tool.poetry.group.main.dependencies] must be a table",
                      )
                  }
                Some(_) => ()
              }
            Some(_) => ()
          }
        }
        Some(_) => return Err("pyproject.toml [tool.poetry] must be a table")
      }
    }
    Some(_) => return Err("pyproject.toml [tool] must be a table")
  }

  let norm_name = pkg_name.map(pep503_normalize)
  let is_package_root = pkg_name is Some(_)
  Ok({
    pkg_name,
    norm_name,
    is_package_root,
    has_uv_workspace,
    deps,
    uv_sources,
  })
}

///|
/// Tokenize a single line of a Go `go.mod` / `go.work` file.
/// Supports `//` comments, `"..."` double-quoted strings, `` `...` `` backtick literals,
/// and separate `(` / `)` punctuation tokens (handling single-line `require ( a v1.0.0 )`).
fn lex_go_line(line : String) -> Result[Array[String], String] {
  let chars = line.to_array()
  let n = chars.length()
  let toks : Array[String] = []
  let mut i = 0
  while i < n {
    let c = chars[i]
    if c == ' ' || c == '\t' || c == '\r' {
      i += 1
      continue
    }
    if c == '/' && i + 1 < n && chars[i + 1] == '/' {
      break
    }
    if c == '(' {
      toks.push("(")
      i += 1
      continue
    }
    if c == ')' {
      toks.push(")")
      i += 1
      continue
    }
    if c == '"' {
      let buf = StringBuilder()
      i += 1
      let mut closed = false
      while i < n {
        let sc = chars[i]
        if sc == '\\' {
          if i + 1 >= n {
            return Err("unterminated escape in go manifest string")
          }
          buf.write_char(chars[i + 1])
          i += 2
          continue
        }
        if sc == '"' {
          closed = true
          i += 1
          break
        }
        buf.write_char(sc)
        i += 1
      }
      if !closed {
        return Err("unterminated double-quoted string in go manifest")
      }
      toks.push(buf.to_string())
      continue
    }
    if c == '`' {
      let buf = StringBuilder()
      i += 1
      let mut closed = false
      while i < n {
        let sc = chars[i]
        if sc == '`' {
          closed = true
          i += 1
          break
        }
        buf.write_char(sc)
        i += 1
      }
      if !closed {
        return Err("unterminated backtick string in go manifest")
      }
      toks.push(buf.to_string())
      continue
    }
    let buf = StringBuilder()
    while i < n {
      let sc = chars[i]
      if sc == ' ' ||
        sc == '\t' ||
        sc == '\r' ||
        sc == '(' ||
        sc == ')' ||
        sc == '"' ||
        sc == '`' {
        break
      }
      if sc == '/' && i + 1 < n && chars[i + 1] == '/' {
        break
      }
      buf.write_char(sc)
      i += 1
    }
    let tok = buf.to_string()
    if !tok.is_empty() {
      toks.push(tok)
    }
  }
  Ok(toks)
}

///|
/// Parse Go block syntax (`go.mod` / `go.work`) into flattened `(directive, args)` rows.
/// Handles both multi-line `require (\n a v1 \n)` and single-line `require ( a v1 )`.
fn parse_go_directives_strict(
  txt : String,
) -> Result[Array[(String, Array[String])], String] {
  let clean = strip_utf8_bom(txt)
  let out : Array[(String, Array[String])] = []
  let mut active_block : String? = None
  for lv in clean.split("\n") {
    let toks = match lex_go_line(lv.to_owned()) {
      Ok(t) => t
      Err(e) => return Err(e)
    }
    if toks.is_empty() {
      continue
    }
    match active_block {
      None => {
        let kw = toks[0]
        if kw == "(" || kw == ")" {
          return Err("unexpected '\{kw}' outside block in go manifest")
        }
        if toks.length() >= 2 && toks[1] == "(" {
          // Check for single-line block: `kw ( ... )`
          let mut close_idx = -1
          for j = 2; j < toks.length(); j = j + 1 {
            if toks[j] == "(" {
              return Err("nested '(' in go manifest")
            }
            if toks[j] == ")" {
              close_idx = j
              break
            }
          }
          if close_idx >= 0 {
            if close_idx != toks.length() - 1 {
              return Err("unexpected tokens after ')' in go manifest")
            }
            let args : Array[String] = []
            for j = 2; j < close_idx; j = j + 1 {
              args.push(toks[j])
            }
            if !args.is_empty() {
              out.push((kw, args))
            }
          } else {
            let args : Array[String] = []
            for j = 2; j < toks.length(); j = j + 1 {
              args.push(toks[j])
            }
            if !args.is_empty() {
              out.push((kw, args))
            }
            active_block = Some(kw)
          }
        } else {
          for j = 1; j < toks.length(); j = j + 1 {
            if toks[j] == "(" || toks[j] == ")" {
              return Err("misplaced '\{toks[j]}' in go manifest")
            }
          }
          let args : Array[String] = []
          for j = 1; j < toks.length(); j = j + 1 {
            args.push(toks[j])
          }
          out.push((kw, args))
        }
      }
      Some(block_kw) => {
        let mut close_idx = -1
        for j = 0; j < toks.length(); j = j + 1 {
          if toks[j] == "(" {
            return Err("nested '(' inside go manifest block")
          }
          if toks[j] == ")" {
            close_idx = j
            break
          }
        }
        if close_idx >= 0 {
          if close_idx != toks.length() - 1 {
            return Err("unexpected tokens after ')' in go manifest")
          }
          let args : Array[String] = []
          for j = 0; j < close_idx; j = j + 1 {
            args.push(toks[j])
          }
          if !args.is_empty() {
            out.push((block_kw, args))
          }
          active_block = None
        } else {
          out.push((block_kw, toks))
        }
      }
    }
  }
  if active_block is Some(kw) {
    return Err("unclosed '\{kw} (' block in go manifest")
  }
  Ok(out)
}

///|
/// Parse a `replace old [old_ver] => new [new_ver]` argument list.
/// Returns `(old_mod, Some(local_path))` for local filesystem replaces, or
/// `(old_mod, None)` for remote module replaces (`=> example.com/fork v1.2.3`)
/// so the resolver suppresses silent fallback to in-repo `go_pkg_by_mod`.
fn parse_go_replace_args(
  args : Array[String],
) -> Result[(String, String?), String] {
  let mut arrow = -1
  for i = 0; i < args.length(); i = i + 1 {
    if args[i] == "=>" {
      arrow = i
      break
    }
  }
  if arrow < 1 || arrow > 2 {
    return Err("invalid replace directive in go manifest")
  }
  let rhs_len = args.length() - arrow - 1
  if rhs_len < 1 || rhs_len > 2 {
    return Err("invalid replace target in go manifest")
  }
  let old_mod = args[0]
  let new_target = args[arrow + 1]
  if rhs_len == 1 {
    // Local filesystem replace (e.g. `=> .`, `=> ./sub`, `=> ../core`)
    Ok((old_mod, Some(new_target)))
  } else {
    // Module version replace (`=> example.com/fork v1.2.3`), not local path
    Ok((old_mod, None))
  }
}

///|
fn parse_go_mod_strict(txt : String) -> Result[GoModData, String] {
  let dirs = match parse_go_directives_strict(txt) {
    Ok(d) => d
    Err(e) => return Err(e)
  }
  let mut mod_path : String? = None
  let requires : Array[String] = []
  let replaces : Array[(String, String?)] = []
  for pair in dirs {
    let kw = pair.0
    let args = pair.1
    if kw == "module" {
      if args.length() != 1 || args[0].is_empty() {
        return Err("invalid 'module' directive in go.mod")
      }
      mod_path = Some(args[0])
    } else if kw == "require" {
      if args.length() < 2 {
        return Err("invalid 'require' directive in go.mod")
      }
      if !requires.contains(args[0]) {
        requires.push(args[0])
      }
    } else if kw == "replace" {
      match parse_go_replace_args(args) {
        Ok(rep) => replaces.push(rep)
        Err(e) => return Err(e)
      }
    } else if kw == "go" ||
      kw == "toolchain" ||
      kw == "exclude" ||
      kw == "retract" ||
      kw == "tool" ||
      kw == "ignore" ||
      kw == "godebug" {
      ()
    } else {
      return Err("unknown directive '\{kw}' in go.mod")
    }
  }
  match mod_path {
    Some(mp) => Ok({ mod_path: mp, requires, replaces })
    None => Err("go.mod missing required 'module' directive")
  }
}

///|
fn parse_go_work_strict(txt : String) -> Result[GoWorkData, String] {
  let dirs = match parse_go_directives_strict(txt) {
    Ok(d) => d
    Err(e) => return Err(e)
  }
  let use_dirs : Array[String] = []
  let replaces : Array[(String, String?)] = []
  for pair in dirs {
    let kw = pair.0
    let args = pair.1
    if kw == "use" {
      if args.length() != 1 || args[0].is_empty() {
        return Err("invalid 'use' directive in go.work")
      }
      use_dirs.push(args[0])
    } else if kw == "replace" {
      match parse_go_replace_args(args) {
        Ok(rep) => replaces.push(rep)
        Err(e) => return Err(e)
      }
    } else if kw == "go" || kw == "toolchain" || kw == "godebug" {
      ()
    } else {
      return Err("unknown directive '\{kw}' in go.work")
    }
  }
  Ok({ use_dirs, replaces })
}

///|
/// Unified pure manifest dispatcher shared by `read_and_parse_manifest` and cold L3 `audit_diff`.
fn parse_manifest_text(
  rel_dir : String,
  mf_rel : String,
  txt : String,
) -> ParsedManifest {
  let base = ascii_lower(basename_posix(mf_rel))
  if base == ".guard-policy.json" || base == ".guard-release.json" {
    match parse_guard_policy_strict(txt) {
      Ok((ac, rp, ign)) => PolicyOk(ac, rp, ign)
      Err(_) => ParseFailed
    }
  } else if base == "moon.mod" || base == "moon.mod.json" {
    match parse_moon_mod_strict(txt, base == "moon.mod.json") {
      Ok(mod_name) => ModOk(mod_name)
      Err(_) => ParseFailed
    }
  } else if base == "moon.pkg" || base == "moon.pkg.json" {
    let pkg_name = if rel_dir.is_empty() { "root" } else { rel_dir }
    match parse_moon_pkg_strict(txt, base == "moon.pkg.json") {
      Ok(raw_imports) => PkgOk(pkg_name, raw_imports)
      Err(_) => ParseFailed
    }
  } else if base == "package.json" {
    match parse_package_json_strict(txt) {
      Ok(js) => JsPkgOk(js)
      Err(_) => ParseFailed
    }
  } else if base == "pnpm-workspace.yaml" {
    match parse_pnpm_workspace_yaml_strict(txt) {
      Ok(pats) => PnpmWorkspaceOk(pats)
      Err(_) => ParseFailed
    }
  } else if base == "cargo.toml" {
    match parse_cargo_toml_strict(txt) {
      Ok(c) => CargoOk(c)
      Err(_) => ParseFailed
    }
  } else if base == "pyproject.toml" {
    match parse_pyproject_toml_strict(txt) {
      Ok(py) => PyProjectOk(py)
      Err(_) => ParseFailed
    }
  } else if base == "go.mod" {
    match parse_go_mod_strict(txt) {
      Ok(gm) => GoModOk(gm)
      Err(_) => ParseFailed
    }
  } else if base == "go.work" {
    match parse_go_work_strict(txt) {
      Ok(gw) => GoWorkOk(gw)
      Err(_) => ParseFailed
    }
  } else {
    ParseFailed
  }
}

///|
fn dir_to_pkg_id(rel_dir : String) -> String {
  if rel_dir.is_empty() {
    "root"
  } else {
    rel_dir
  }
}

///|
/// Register a declared package name -> pkg_id in a multi-valued map (fail-closed:
/// duplicate names accumulate all matching `pkg_id`s and NEVER erase prior entries).
fn record_declared_pkg_name(
  declared_name_to_pkg : Map[String, Array[String]],
  decl_name : String,
  pkg_id : String,
) -> Unit {
  if decl_name.is_empty() {
    return
  }
  match declared_name_to_pkg.get(decl_name) {
    None => declared_name_to_pkg[decl_name] = [pkg_id]
    Some(arr) => if !arr.contains(pkg_id) { arr.push(pkg_id) }
  }
}

///|
/// Check whether `pkg_dir` is included by `patterns` rooted at `ws_root_dir` (supporting `!` negations)
/// under a shared per-snapshot glob operation cap (`MaxSnapshotGlobOps`).
fn matches_workspace_patterns(
  ws_root_dir : String,
  pkg_dir : String,
  patterns : Array[String],
  glob_ops : Ref[Int32],
) -> Bool {
  let rel_under_ws = if ws_root_dir.is_empty() {
    pkg_dir
  } else if pkg_dir == ws_root_dir {
    ""
  } else if pkg_dir.has_prefix("\{ws_root_dir}/") {
    pkg_dir[ws_root_dir.length() + 1:].to_owned()
  } else {
    return false
  }
  let mut matched = false
  for raw_pat in patterns {
    if glob_ops.val >= MaxSnapshotGlobOps {
      // Fail closed: conservatively keep candidate blast-radius edges if glob budget exhausts
      return true
    }
    glob_ops.val += 1
    if raw_pat.has_prefix("!") {
      let neg = raw_pat[1:].to_owned().trim().to_owned()
      if !neg.is_empty() {
        let exhausted : Ref[Bool] = { val: false }
        let neg_hit = glob_match_rel_dir(rel_under_ws, neg, exhausted~)
        if !exhausted.val && neg_hit {
          matched = false
        }
      }
    } else {
      let exhausted : Ref[Bool] = { val: false }
      let pos_hit = glob_match_rel_dir(rel_under_ws, raw_pat, exhausted~)
      if exhausted.val {
        // Fail closed: conservatively keep candidate blast-radius edge on glob step exhaustion
        return true
      }
      if pos_hit {
        matched = true
      }
    }
  }
  matched
}

///|
/// Find nearest ancestor directory (including `rel_dir` itself) present in `table`.
fn[T] find_nearest_ancestor_entry(
  rel_dir : String,
  table : Map[String, T],
) -> (String, T)? {
  let mut cur = rel_dir
  while true {
    match table.get(cur) {
      Some(v) => return Some((cur, v))
      None => ()
    }
    if cur.is_empty() {
      break
    }
    let next = dirname_posix(cur)
    cur = if next == "." { "" } else { next }
  }
  None
}

///|
/// Unified pure resolution of all polyglot (JS/TS, Rust, Python, Go) package ownership,
/// declared package names, and `PkgDep` edges from a set of parsed manifest records.
/// Shared by both `assemble_workspace_snapshot` and cold L3 `audit_diff` HEAD recovery.
fn resolve_polyglot_manifests(
  records : Array[(String, String, ParsedManifest)],
  pkg_by_dir : Map[String, String],
  declared_name_to_pkg : Map[String, Array[String]],
  out_edges_by_manifest : Map[String, Array[(String, String)]],
) -> Unit {
  let glob_ops : Ref[Int32] = { val: 0 }

  // Collect per-ecosystem tables (multi-valued name maps prevent duplicate-name hijacking)
  let js_records : Array[(String, String, JsManifestData)] = []
  let js_pkg_by_dir : Map[String, String] = Map([])
  let js_pkg_by_name : Map[String, Array[String]] = Map([])
  let pnpm_ws_by_dir : Map[String, Array[String]] = Map([])
  let js_ws_patterns_by_dir : Map[String, Array[String]] = Map([])

  let cargo_records : Array[(String, String, CargoManifestData)] = []
  let cargo_pkg_by_dir : Map[String, String] = Map([])
  let cargo_pkg_by_name : Map[String, Array[String]] = Map([])
  let cargo_ws_by_dir : Map[String, CargoManifestData] = Map([])

  let py_records : Array[(String, String, PyManifestData)] = []
  let py_pkg_by_dir : Map[String, String] = Map([])
  let py_pkg_by_norm : Map[String, Array[String]] = Map([])
  let py_uv_ws_by_dir : Map[String, PyManifestData] = Map([])

  let go_mod_records : Array[(String, String, GoModData)] = []
  let go_pkg_by_dir : Map[String, String] = Map([])
  let go_pkg_by_mod : Map[String, Array[String]] = Map([])
  let go_work_by_dir : Map[String, GoWorkData] = Map([])

  for item in records {
    let rel_dir = item.0
    let mf_rel = item.1
    let parsed = item.2
    let pkg_id = dir_to_pkg_id(rel_dir)
    match parsed {
      PnpmWorkspaceOk(pats) => {
        pnpm_ws_by_dir[rel_dir] = pats
        js_ws_patterns_by_dir[rel_dir] = pats
      }
      JsPkgOk(js) => {
        js_records.push((rel_dir, mf_rel, js))
        if js.has_workspaces && !js.workspace_patterns.is_empty() {
          if js_ws_patterns_by_dir.get(rel_dir) is None {
            js_ws_patterns_by_dir[rel_dir] = js.workspace_patterns
          }
        }
      }
      CargoOk(c) => {
        cargo_records.push((rel_dir, mf_rel, c))
        if c.has_workspace {
          cargo_ws_by_dir[rel_dir] = c
        }
        if c.is_package_root {
          cargo_pkg_by_dir[rel_dir] = pkg_id
          pkg_by_dir[rel_dir] = pkg_id
          match c.pkg_name {
            Some(nm) => {
              record_declared_pkg_name(cargo_pkg_by_name, nm, pkg_id)
              record_declared_pkg_name(declared_name_to_pkg, nm, pkg_id)
            }
            None => ()
          }
        }
      }
      PyProjectOk(py) => {
        py_records.push((rel_dir, mf_rel, py))
        if py.has_uv_workspace {
          py_uv_ws_by_dir[rel_dir] = py
        }
        if py.is_package_root {
          py_pkg_by_dir[rel_dir] = pkg_id
          pkg_by_dir[rel_dir] = pkg_id
          match py.norm_name {
            Some(nm) => record_declared_pkg_name(py_pkg_by_norm, nm, pkg_id)
            None => ()
          }
          match py.pkg_name {
            Some(raw_nm) => {
              record_declared_pkg_name(declared_name_to_pkg, raw_nm, pkg_id)
              match py.norm_name {
                Some(nm) =>
                  record_declared_pkg_name(declared_name_to_pkg, nm, pkg_id)
                None => ()
              }
            }
            None => ()
          }
        }
      }
      GoModOk(gm) => {
        go_mod_records.push((rel_dir, mf_rel, gm))
        go_pkg_by_dir[rel_dir] = pkg_id
        record_declared_pkg_name(go_pkg_by_mod, gm.mod_path, pkg_id)
        pkg_by_dir[rel_dir] = pkg_id
        record_declared_pkg_name(declared_name_to_pkg, gm.mod_path, pkg_id)
      }
      GoWorkOk(gw) => go_work_by_dir[rel_dir] = gw
      _ => ()
    }
  }

  // Finalize JS/TS package roots (considering sibling `pnpm-workspace.yaml` as explicit workspace root)
  for entry in js_records {
    let rel_dir = entry.0
    let js = entry.2
    let pkg_id = dir_to_pkg_id(rel_dir)
    let is_root = js.is_package_root || pnpm_ws_by_dir.contains(rel_dir)
    if is_root {
      js_pkg_by_dir[rel_dir] = pkg_id
      pkg_by_dir[rel_dir] = pkg_id
      match js.pkg_name {
        Some(nm) => {
          record_declared_pkg_name(js_pkg_by_name, nm, pkg_id)
          record_declared_pkg_name(declared_name_to_pkg, nm, pkg_id)
        }
        None => ()
      }
    }
  }

  fn push_edge(
    edges : Array[(String, String)],
    src : String,
    dst : String,
  ) -> Unit {
    if src == dst {
      return
    }
    for e in edges {
      if e.0 == src && e.1 == dst {
        return
      }
    }
    edges.push((src, dst))
  }

  // 1. JS/TS edges (memoize `(ws_dir, dst_dir)` workspace glob matches per snapshot)
  let ws_match_cache : Map[String, Bool] = Map([])
  for entry in js_records {
    let rel_dir = entry.0
    let mf_rel = entry.1
    let js = entry.2
    let src_pkg = dir_to_pkg_id(rel_dir)
    let edges : Array[(String, String)] = []
    let is_root = js.is_package_root || pnpm_ws_by_dir.contains(rel_dir)
    if is_root {
      let anc_ws = find_nearest_ancestor_entry(rel_dir, js_ws_patterns_by_dir)
      for dep in js.deps {
        match dep {
          ByRelPath(raw_p) =>
            match resolve_rel_inside_ws(rel_dir, raw_p) {
              Some(target_dir) =>
                match js_pkg_by_dir.get(target_dir) {
                  Some(dst_pkg) => push_edge(edges, src_pkg, dst_pkg)
                  None => ()
                }
              None => ()
            }
          ByName(dep_name) =>
            for dst_pkg in js_pkg_by_name.get(dep_name).unwrap_or([]) {
              // Filter every candidate by enclosing workspace patterns so decoy packages
              // outside workspace globs never hijack or suppress real in-workspace edges.
              let dst_dir = if dst_pkg == "root" { "" } else { dst_pkg }
              let allowed = match anc_ws {
                None => true
                Some((ws_dir, pats)) =>
                  if pats.is_empty() || dst_dir == ws_dir {
                    true
                  } else {
                    let ckey = "\{ws_dir}\u0000\{dst_dir}"
                    match ws_match_cache.get(ckey) {
                      Some(v) => v
                      None => {
                        let v = matches_workspace_patterns(
                          ws_dir, dst_dir, pats, glob_ops,
                        )
                        ws_match_cache[ckey] = v
                        v
                      }
                    }
                  }
              }
              if allowed {
                push_edge(edges, src_pkg, dst_pkg)
              }
            }
        }
      }
    }
    out_edges_by_manifest[mf_rel] = edges
  }

  // 2. Rust Cargo edges
  for entry in cargo_records {
    let rel_dir = entry.0
    let mf_rel = entry.1
    let c = entry.2
    let src_pkg = dir_to_pkg_id(rel_dir)
    let edges : Array[(String, String)] = []
    if c.is_package_root {
      let anc_ws = find_nearest_ancestor_entry(rel_dir, cargo_ws_by_dir)
      for dep in c.deps {
        if dep.workspace {
          match anc_ws {
            Some((ws_dir, ws_cargo)) =>
              match ws_cargo.ws_deps.get(dep.dep_key) {
                Some(ws_dep) =>
                  match ws_dep.rel_path {
                    Some(wp) =>
                      // Explicit path in [workspace.dependencies]: NEVER fall back to name if escaping/missing
                      match resolve_rel_inside_ws(ws_dir, wp) {
                        Some(td) =>
                          match cargo_pkg_by_dir.get(td) {
                            Some(dst_pkg) => push_edge(edges, src_pkg, dst_pkg)
                            None => ()
                          }
                        None => ()
                      }
                    None => {
                      let target_name = match dep.pkg_name {
                        Some(n) => n
                        None => ws_dep.pkg_name.unwrap_or(dep.dep_key)
                      }
                      for dst_pkg in cargo_pkg_by_name
                        .get(target_name)
                        .unwrap_or([]) {
                        push_edge(edges, src_pkg, dst_pkg)
                      }
                    }
                  }
                None => {
                  let target_name = dep.pkg_name.unwrap_or(dep.dep_key)
                  for dst_pkg in cargo_pkg_by_name
                    .get(target_name)
                    .unwrap_or([]) {
                    push_edge(edges, src_pkg, dst_pkg)
                  }
                }
              }
            None => {
              let target_name = dep.pkg_name.unwrap_or(dep.dep_key)
              for dst_pkg in cargo_pkg_by_name.get(target_name).unwrap_or([]) {
                push_edge(edges, src_pkg, dst_pkg)
              }
            }
          }
        } else {
          match dep.rel_path {
            Some(rp) =>
              // Explicit `path = "..."`: NEVER fall back to crate name if escaping/missing
              match resolve_rel_inside_ws(rel_dir, rp) {
                Some(td) =>
                  match cargo_pkg_by_dir.get(td) {
                    Some(dst_pkg) => push_edge(edges, src_pkg, dst_pkg)
                    None => ()
                  }
                None => ()
              }
            None => {
              let target_name = dep.pkg_name.unwrap_or(dep.dep_key)
              for dst_pkg in cargo_pkg_by_name.get(target_name).unwrap_or([]) {
                push_edge(edges, src_pkg, dst_pkg)
              }
            }
          }
        }
      }
    }
    out_edges_by_manifest[mf_rel] = edges
  }

  // 3. Python pyproject.toml edges
  for entry in py_records {
    let rel_dir = entry.0
    let mf_rel = entry.1
    let py = entry.2
    let src_pkg = dir_to_pkg_id(rel_dir)
    let edges : Array[(String, String)] = []
    if py.is_package_root {
      let anc_uv = find_nearest_ancestor_entry(rel_dir, py_uv_ws_by_dir)
      for dep in py.deps {
        match dep.rel_path {
          Some(rp) => {
            // Explicit path (`file://...` or Poetry `path = "..."`): NEVER fall back to name if escaping/missing
            let base = if dep.from_ws_root { "" } else { rel_dir }
            match resolve_rel_inside_ws(base, rp) {
              Some(td) =>
                match py_pkg_by_dir.get(td) {
                  Some(dst_pkg) => push_edge(edges, src_pkg, dst_pkg)
                  None => ()
                }
              None => ()
            }
            continue
          }
          None => ()
        }
        let effective_srcs : (Array[PyUvSource], String)? = match
          py.uv_sources.get(dep.norm_name) {
          Some(srcs) => Some((srcs, rel_dir))
          None =>
            match anc_uv {
              Some((ws_dir, ws_py)) =>
                match ws_py.uv_sources.get(dep.norm_name) {
                  Some(srcs) => Some((srcs, ws_dir))
                  None => None
                }
              None => None
            }
        }
        match effective_srcs {
          Some((srcs, src_base_dir)) => {
            // Explicit `[tool.uv.sources]` entry controls resolution (no silent fallback on escaping path)
            let mut had_explicit_path = false
            let mut matched_any = false
            for src in srcs {
              match src.rel_path {
                Some(rp) => {
                  had_explicit_path = true
                  let base = if src.workspace {
                    match anc_uv {
                      Some((ws_dir, _)) => ws_dir
                      None => src_base_dir
                    }
                  } else {
                    src_base_dir
                  }
                  match resolve_rel_inside_ws(base, rp) {
                    Some(td) =>
                      match py_pkg_by_dir.get(td) {
                        Some(dst_pkg) => {
                          push_edge(edges, src_pkg, dst_pkg)
                          matched_any = true
                        }
                        None => ()
                      }
                    None => ()
                  }
                }
                None =>
                  if src.workspace {
                    for dst_pkg in py_pkg_by_norm
                      .get(dep.norm_name)
                      .unwrap_or([]) {
                      push_edge(edges, src_pkg, dst_pkg)
                      matched_any = true
                    }
                  }
              }
            }
            if !had_explicit_path && !matched_any {
              for dst_pkg in py_pkg_by_norm.get(dep.norm_name).unwrap_or([]) {
                push_edge(edges, src_pkg, dst_pkg)
              }
            }
          }
          None =>
            for dst_pkg in py_pkg_by_norm.get(dep.norm_name).unwrap_or([]) {
              push_edge(edges, src_pkg, dst_pkg)
            }
        }
      }
    }
    out_edges_by_manifest[mf_rel] = edges
  }

  // 4. Go go.mod + go.work edges
  for entry in go_mod_records {
    let rel_dir = entry.0
    let mf_rel = entry.1
    let gm = entry.2
    let src_pkg = dir_to_pkg_id(rel_dir)
    let edges : Array[(String, String)] = []
    let anc_work = find_nearest_ancestor_entry(rel_dir, go_work_by_dir)

    // Build effective replace map: per Go workspace spec, `go.work` replace overrides `go.mod` replace.
    // Every explicit replace (local, remote, or escaping) suppresses fallback to `go_pkg_by_mod`.
    let local_replace_dir : Map[String, String] = Map([])
    let explicit_replace : Map[String, Bool] = Map([])
    for rep in gm.replaces {
      explicit_replace[rep.0] = true
      match rep.1 {
        Some(local_p) =>
          match resolve_rel_inside_ws(rel_dir, local_p) {
            Some(td) => local_replace_dir[rep.0] = td
            None => local_replace_dir.remove(rep.0) // Refuse escaping replace
          }
        None => local_replace_dir.remove(rep.0) // Remote module replace
      }
    }
    match anc_work {
      Some((work_dir, gw)) =>
        for rep in gw.replaces {
          explicit_replace[rep.0] = true
          match rep.1 {
            Some(local_p) =>
              match resolve_rel_inside_ws(work_dir, local_p) {
                Some(td) => local_replace_dir[rep.0] = td
                None => local_replace_dir.remove(rep.0) // Refuse escaping replace
              }
            None => local_replace_dir.remove(rep.0) // Remote module replace
          }
        }
      None => ()
    }

    // Validate go.work `use` directories safely; when `go.work` exists, NEVER fall back to
    // un-used modules even if every `use` entry escaped workspace (`work_used_dirs.is_empty()`).
    let work_used_dirs : Map[String, Bool] = Map([])
    match anc_work {
      Some((work_dir, gw)) =>
        for ud in gw.use_dirs {
          match resolve_rel_inside_ws(work_dir, ud) {
            Some(td) => work_used_dirs[td] = true
            None => () // Refuse workspace-escaping use
          }
        }
      None => ()
    }

    for req_mod in gm.requires {
      if explicit_replace.contains(req_mod) {
        match local_replace_dir.get(req_mod) {
          Some(td) =>
            match go_pkg_by_dir.get(td) {
              Some(dst_pkg) => push_edge(edges, src_pkg, dst_pkg)
              None => ()
            }
          None => () // Escaping or remote replace: never fall back to go_pkg_by_mod
        }
        continue
      }
      for dst_pkg in go_pkg_by_mod.get(req_mod).unwrap_or([]) {
        let dst_dir = if dst_pkg == "root" { "" } else { dst_pkg }
        if anc_work is None || work_used_dirs.contains(dst_dir) {
          push_edge(edges, src_pkg, dst_pkg)
        }
      }
    }
    out_edges_by_manifest[mf_rel] = edges
  }
}

///|
/// Polyglot test file filter used by `lookup_owning_pkg` to prevent false
/// `delete_depended_pkg_file` blocks when pruning unit/integration tests.
fn is_polyglot_test_file(rel_path : String, base : String) -> Bool {
  let low_base = ascii_lower(base)
  // MoonBit
  if low_base.has_suffix("_test.mbt") || low_base.has_suffix("_wbtest.mbt") {
    return true
  }
  // Go
  if low_base.has_suffix("_test.go") {
    return true
  }
  // Python
  if (low_base.has_prefix("test_") && low_base.has_suffix(".py")) ||
    low_base.has_suffix("_test.py") {
    return true
  }
  // JS/TS (`*.test.<js/ts ext>` / `*.spec.<js/ts ext>` ONLY — never match `openapi.spec.yaml` etc.)
  let is_js_ts_ext = low_base.has_suffix(".js") ||
    low_base.has_suffix(".jsx") ||
    low_base.has_suffix(".ts") ||
    low_base.has_suffix(".tsx") ||
    low_base.has_suffix(".mjs") ||
    low_base.has_suffix(".cjs") ||
    low_base.has_suffix(".mts") ||
    low_base.has_suffix(".cts")
  if is_js_ts_ext &&
    (low_base.contains(".test.") || low_base.contains(".spec.")) {
    return true
  }
  // Rust (`tests/*.rs`, `benches/*.rs`, `examples/*.rs`)
  if low_base.has_suffix(".rs") {
    let low_path = ascii_lower(norm_slash(rel_path))
    if low_path.has_prefix("tests/") ||
      low_path.contains("/tests/") ||
      low_path.has_prefix("benches/") ||
      low_path.contains("/benches/") ||
      low_path.has_prefix("examples/") ||
      low_path.contains("/examples/") {
      return true
    }
  }
  false
}

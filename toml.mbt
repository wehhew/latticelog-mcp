///|
/// Security-hardened, zero-dependency TOML 1.1 parser core (package-private).
///
/// Adapted from `yuxuan-fan/moonmark` (`src/config/toml.mbt`, v0.37.0) under
/// the MIT License (see `THIRD_PARTY_NOTICES.md`):
///   Copyright (c) 2026 yuxuan-fan
///
/// Modifications for `wehhew/latticelog_mcp`:
/// - All types and entry points are `priv` (0 public `.mbti` surface).
/// - Removed benchmark and JSON-rendering helpers (0 non-core dependencies).
/// - Added fail-closed DoS bounds:
///   - `MaxManifestBytes` (2 MiB) input cap
///   - `MaxTomlDepth = 64` leak-free recursion guard on `[` arrays and `{` inline tables
///   - `MaxDottedKeyDepth = 64` dotted-key segment cap
///   - `MaxTomlEntries = 16_384` total table-key / subtable / array-element cap

///|
const MaxTomlDepth : Int32 = 64

///|
const MaxDottedKeyDepth : Int32 = 64

///|
const MaxTomlEntries : Int32 = 16384

///|
priv enum TomlValue {
  String(String)
  Boolean(Bool)
  Scalar
  Array(Array[TomlValue])
  Table(Map[String, TomlValue])
}

///|
fn toml_parse_11(input : String) -> Result[Map[String, TomlValue], String] {
  if input.length().to_int64() > MaxManifestBytes {
    return Err("TOML input exceeds size limit")
  }
  let parser = TomlParser::new_v11(input)
  try {
    parser.parse_document()
    Ok(parser.root)
  } catch {
    Failure(msg) => Err(msg)
    err => Err(err.to_string())
  }
}

///|
/// Append every char of `s` to `out`.
fn push_string_chars(out : Array[Char], s : String) -> Unit {
  for c in s.to_array() {
    out.push(c)
  }
}

///|
/// One segment of a table path. `index` is -1 for a plain table
/// and the element index for a segment reached through an array
/// of tables, so metadata for tables inside different `[[a]]`
/// elements never collides.
priv struct TomlPathSeg {
  name : String
  index : Int32
}

///|
/// Encode a path as a string key for the metadata maps: each
/// segment is `len:name#index`, segments joined with `/`. Key
/// names cannot contain control characters, so `/` and `#` are
/// unambiguous once the length prefix is there.
fn toml_path_encode(path : Array[TomlPathSeg]) -> String {
  let out = []
  let mut i = 0
  while i < path.length() {
    if i > 0 {
      out.push('/')
    }
    push_string_chars(out, path[i].name.length().to_string())
    out.push(':')
    push_string_chars(out, path[i].name)
    out.push('#')
    push_string_chars(out, path[i].index.to_string())
    i += 1
  }
  String::from_array(out)
}

///|
/// The TOML parser: a cursor over the document's characters plus
/// the table being filled and the bookkeeping that enforces the
/// "define once" rules.
///
/// Metadata maps (keyed by `toml_path_encode`):
/// - `defined`: paths defined by a `[table]` header.
/// - `dotted`: paths created by a dotted key.
/// - `inline`: paths holding an inline-table value.
/// - `arrays`: paths holding an array of tables, mapped to the
///   element count.
///
/// Rules enforced here (TOML v1.0, as pinned by toml-test):
/// - a `[table]` header may only define a table that is implicit
///   (a header parent); redefining a defined, dotted-created or
///   inline table is an error.
/// - a `[[array]]` header appends to an array of tables, or
///   creates one; anything else at that path is an error.
/// - a dotted key may extend a table created by dotted keys or an
///   implicit table, but not a header-defined, inline or array
///   table, and never a scalar value.
/// - Targets TOML v1.1 (`\e` / `\xHH` escapes, optional seconds,
///   newlines / comments / trailing comma in inline tables) with
///   explicit depth, dotted-key, and total-entry DoS caps.
priv struct TomlParser {
  chars : Array[Char]
  mut pos : Int32
  mut depth : Int32
  mut entries : Int32
  root : Map[String, TomlValue]
  mut current : Map[String, TomlValue]
  mut current_path : Array[TomlPathSeg]
  defined : Map[String, Bool]
  dotted : Map[String, Bool]
  inline : Map[String, Bool]
  arrays : Map[String, Int32]
}

///|
/// Build a parser for the given TOML spec version: strip a
/// leading BOM and normalise CRLF line endings to LF, the way
/// the TOML spec reads newlines.
fn TomlParser::new_v11(input : String) -> TomlParser {
  let raw = input.to_array()
  let chars = []
  let mut i = 0
  // Skip a single leading U+FEFF byte-order mark.
  if raw.length() > 0 && raw[0] == '\u{FEFF}' {
    i = 1
  }
  while i < raw.length() {
    if raw[i] == '\r' && i + 1 < raw.length() && raw[i + 1] == '\n' {
      chars.push('\n')
      i += 2
    } else {
      chars.push(raw[i])
      i += 1
    }
  }
  let root : Map[String, TomlValue] = Map([])
  TomlParser::{
    chars,
    pos: 0,
    depth: 0,
    entries: 0,
    root,
    current: root,
    current_path: [],
    defined: Map([]),
    dotted: Map([]),
    inline: Map([]),
    arrays: Map([]),
  }
}

///|
fn TomlParser::bump_entry(self : TomlParser) -> Unit raise {
  self.entries += 1
  if self.entries > MaxTomlEntries {
    self.fail("TOML entry count exceeds limit (\{MaxTomlEntries})")
  }
}

///|
/// Raise a parse failure at the current position, with a
/// line/column computed from the start of the document.
fn[T] TomlParser::fail(self : TomlParser, msg : String) -> T raise {
  let mut line = 1
  let mut col = 1
  let mut i = 0
  while i < self.pos && i < self.chars.length() {
    if self.chars[i] == '\n' {
      line += 1
      col = 1
    } else {
      col += 1
    }
    i += 1
  }
  raise Failure(
    msg + " (line " + line.to_string() + ", column " + col.to_string() + ")",
  )
}

///|
/// True at the end of the input.
fn TomlParser::eof(self : TomlParser) -> Bool {
  self.pos >= self.chars.length()
}

///|
/// The character at the cursor, or None at end of input.
fn TomlParser::peek(self : TomlParser) -> Char? {
  if self.eof() {
    None
  } else {
    Some(self.chars[self.pos])
  }
}

///|
/// The character `offset` positions ahead of the cursor.
fn TomlParser::peek_at(self : TomlParser, offset : Int32) -> Char? {
  let p = self.pos + offset
  if p >= self.chars.length() {
    None
  } else {
    Some(self.chars[p])
  }
}

///|
/// True when the character at the cursor is `c`.
fn TomlParser::peek_is(self : TomlParser, c : Char) -> Bool {
  match self.peek() {
    Some(x) => x == c
    None => false
  }
}

///|
/// Skip spaces and tabs (not newlines).
fn TomlParser::skip_ws(self : TomlParser) -> Unit {
  while !self.eof() &&
        (self.chars[self.pos] == ' ' || self.chars[self.pos] == '\t') {
    self.pos += 1
  }
}

///|
/// Skip whitespace, newlines and whole-line comments until the
/// next statement starts. Control characters other than tab
/// outside strings and comments are rejected here.
fn TomlParser::skip_blank(self : TomlParser) -> Unit raise {
  let mut again = true
  while again {
    again = false
    self.skip_ws()
    if self.eof() {
      return
    }
    let c = self.chars[self.pos]
    if c == '\n' {
      self.pos += 1
      again = true
    } else if c == '#' {
      self.skip_comment()
      again = true
    } else if is_toml_control(c) {
      self.fail("control character outside a string")
    }
  }
}

///|
/// Skip a `#` comment up to (not including) the newline. Comment
/// text may hold tabs and any non-control character.
fn TomlParser::skip_comment(self : TomlParser) -> Unit raise {
  // Current character is '#'.
  self.pos += 1
  while !self.eof() && self.chars[self.pos] != '\n' {
    let c = self.chars[self.pos]
    if is_toml_control(c) {
      self.fail("control character in comment")
    }
    self.pos += 1
  }
}

///|
/// After a statement, only spaces/tabs, an optional comment and a
/// newline (or end of input) may follow.
fn TomlParser::expect_line_end(self : TomlParser) -> Unit raise {
  self.skip_ws()
  if self.peek_is('#') {
    self.skip_comment()
  }
  if self.eof() {
    return
  }
  if self.chars[self.pos] == '\n' {
    self.pos += 1
    return
  }
  self.fail("expected end of line")
}

///|
/// True for a control character that TOML forbids outside strings:
/// U+0000-U+0008, U+000B, U+000C, U+000E-U+001F and U+007F. Tab
/// (U+0009) and newline are allowed where whitespace is allowed.
fn is_toml_control(c : Char) -> Bool {
  let n = c.to_int()
  (n < 0x20 && n != 0x09 && n != 0x0A) || n == 0x7F
}

///|
/// Parse the whole document into `root`.
fn TomlParser::parse_document(self : TomlParser) -> Unit raise {
  while true {
    self.skip_blank()
    if self.eof() {
      return
    }
    if self.peek_is('[') {
      self.parse_header()
    } else {
      self.parse_key_value(self.current, self.current_path)
    }
    self.expect_line_end()
  }
}

///|
/// Parse a `[table]` or `[[array-of-tables]]` header and switch
/// the current table to it.
fn TomlParser::parse_header(self : TomlParser) -> Unit raise {
  // Current character is '['.
  self.pos += 1
  let is_array = self.peek_is('[')
  if is_array {
    self.pos += 1
  }
  self.skip_ws()
  let parts = self.parse_dotted_key()
  self.skip_ws()
  if self.peek_is(']') {
    self.pos += 1
  } else {
    self.fail("expected ']' after table name")
  }
  if is_array {
    if self.peek_is(']') {
      self.pos += 1
    } else {
      self.fail("expected ']]' after array table name")
    }
    self.enter_array_table(parts)
  } else {
    self.enter_table(parts)
  }
}

///|
/// Switch the current table to the `[a.b.c]` header's table,
/// creating implicit parents as needed.
fn TomlParser::enter_table(
  self : TomlParser,
  parts : Array[String],
) -> Unit raise {
  let (parent, path) = self.resolve_parent(parts)
  let last = parts[parts.length() - 1]
  let full = []
  for seg in path {
    full.push(seg)
  }
  full.push(TomlPathSeg::{ name: last, index: -1, })
  let enc = toml_path_encode(full)
  match parent.get(last) {
    None => {
      self.bump_entry()
      let table : Map[String, TomlValue] = Map([])
      parent[last] = TomlValue::Table(table)
      self.defined[enc] = true
      self.current = table
      self.current_path = full
    }
    Some(TomlValue::Table(table)) => {
      if self.defined.contains(enc) {
        self.fail("table '" + last + "' is already defined")
      }
      if self.dotted.contains(enc) {
        self.fail("table '" + last + "' was defined by a dotted key")
      }
      if self.inline.contains(enc) {
        self.fail("table '" + last + "' is an inline table")
      }
      self.defined[enc] = true
      self.current = table
      self.current_path = full
    }
    Some(_) => self.fail("'" + last + "' is already defined as a value")
  }
}

///|
/// Switch the current table to a fresh element of the
/// `[[a.b.c]]` array of tables.
fn TomlParser::enter_array_table(
  self : TomlParser,
  parts : Array[String],
) -> Unit raise {
  let (parent, path) = self.resolve_parent(parts)
  let last = parts[parts.length() - 1]
  let full = []
  for seg in path {
    full.push(seg)
  }
  let arr_path = full + [TomlPathSeg::{ name: last, index: -1, }]
  let arr_enc = toml_path_encode(arr_path)
  match parent.get(last) {
    None => {
      self.bump_entry()
      let table : Map[String, TomlValue] = Map([])
      let arr = [TomlValue::Table(table)]
      parent[last] = TomlValue::Array(arr)
      self.arrays[arr_enc] = 1
      self.current = table
      self.current_path = full + [TomlPathSeg::{ name: last, index: 0, }]
    }
    Some(TomlValue::Array(arr)) => {
      if !self.arrays.contains(arr_enc) {
        self.fail("'" + last + "' is an array, not an array of tables")
      }
      let count = self.arrays[arr_enc]
      self.bump_entry()
      let table : Map[String, TomlValue] = Map([])
      arr.push(TomlValue::Table(table))
      self.arrays[arr_enc] = count + 1
      self.current = table
      self.current_path = full + [TomlPathSeg::{ name: last, index: count, }]
    }
    Some(_) => self.fail("'" + last + "' is already defined")
  }
}

///|
/// Walk the parent segments of a header path from the root,
/// creating implicit tables as needed. Returns the parent map and
/// the path segments actually walked (array segments carry the
/// last element's index). A segment that holds a scalar, an
/// inline table or a plain array is an error; an array of tables
/// descends into its last element.
fn TomlParser::resolve_parent(
  self : TomlParser,
  parts : Array[String],
) -> (Map[String, TomlValue], Array[TomlPathSeg]) raise {
  let mut parent = self.root
  let path = []
  let mut i = 0
  while i + 1 < parts.length() {
    let seg = parts[i]
    match parent.get(seg) {
      Some(TomlValue::Table(table)) => {
        let seg_path = []
        for s in path {
          seg_path.push(s)
        }
        seg_path.push(TomlPathSeg::{ name: seg, index: -1, })
        if self.inline.contains(toml_path_encode(seg_path)) {
          self.fail("'" + seg + "' is an inline table")
        }
        parent = table
        path.push(TomlPathSeg::{ name: seg, index: -1, })
      }
      Some(TomlValue::Array(arr)) => {
        if arr.length() == 0 {
          self.fail("'" + seg + "' is an empty array")
        }
        match arr[arr.length() - 1] {
          TomlValue::Table(table) => {
            let seg_path = []
            for s in path {
              seg_path.push(s)
            }
            seg_path.push(TomlPathSeg::{ name: seg, index: arr.length() - 1, })
            if self.inline.contains(toml_path_encode(seg_path)) {
              self.fail("'" + seg + "' is an inline table")
            }
            parent = table
            path.push(TomlPathSeg::{ name: seg, index: arr.length() - 1, })
          }
          _ => self.fail("'" + seg + "' is an array of values, not tables")
        }
      }
      Some(_) => self.fail("'" + seg + "' is already defined as a value")
      None => {
        self.bump_entry()
        let table : Map[String, TomlValue] = Map([])
        parent[seg] = TomlValue::Table(table)
        parent = table
        path.push(TomlPathSeg::{ name: seg, index: -1, })
      }
    }
    i += 1
  }
  (parent, path)
}

///|
/// Parse one `key = value` pair into `table`, whose path is
/// `base_path` (used for the duplicate-definition bookkeeping).
fn TomlParser::parse_key_value(
  self : TomlParser,
  table : Map[String, TomlValue],
  base_path : Array[TomlPathSeg],
) -> Unit raise {
  let parts = self.parse_dotted_key()
  self.skip_ws()
  if self.peek_is('=') {
    self.pos += 1
  } else {
    self.fail("expected '=' after key")
  }
  self.skip_ws()
  let value_path = []
  for seg in base_path {
    value_path.push(seg)
  }
  for part in parts {
    value_path.push(TomlPathSeg::{ name: part, index: -1, })
  }
  let value = self.parse_value(value_path)
  self.assign_dotted(table, base_path, parts, value)
}

///|
/// Assign `value` to the dotted key `parts` inside `table`,
/// enforcing the duplicate-definition rules.
fn TomlParser::assign_dotted(
  self : TomlParser,
  table : Map[String, TomlValue],
  base_path : Array[TomlPathSeg],
  parts : Array[String],
  value : TomlValue,
) -> Unit raise {
  let mut target = table
  let path = []
  for seg in base_path {
    path.push(seg)
  }
  let mut i = 0
  while i + 1 < parts.length() {
    let seg = parts[i]
    path.push(TomlPathSeg::{ name: seg, index: -1, })
    let enc = toml_path_encode(path)
    match target.get(seg) {
      Some(TomlValue::Table(next)) => {
        if self.inline.contains(enc) {
          self.fail("'" + seg + "' is an inline table")
        }
        if self.defined.contains(enc) {
          self.fail(
            "cannot extend table '" +
            seg +
            "' defined by a [table] header with a dotted key",
          )
        }
        // Dotted-created and implicit tables may be extended.
        target = next
      }
      Some(TomlValue::Array(_)) =>
        self.fail("'" + seg + "' is an array, not a table")
      Some(_) => self.fail("'" + seg + "' is already defined as a value")
      None => {
        self.bump_entry()
        let next : Map[String, TomlValue] = Map([])
        target[seg] = TomlValue::Table(next)
        self.dotted[enc] = true
        target = next
      }
    }
    i += 1
  }
  let last = parts[parts.length() - 1]
  path.push(TomlPathSeg::{ name: last, index: -1, })
  if target.contains(last) {
    self.fail("duplicate key '" + last + "'")
  }
  self.bump_entry()
  target[last] = value
}

///|
/// Parse a dotted key (`bare`, `"quoted"` or `'literal'` parts
/// joined by `.` with optional whitespace around the dots).
fn TomlParser::parse_dotted_key(self : TomlParser) -> Array[String] raise {
  let parts = []
  while true {
    if parts.length() >= MaxDottedKeyDepth {
      self.fail("TOML dotted key depth exceeds limit (\{MaxDottedKeyDepth})")
    }
    self.skip_ws()
    let part = self.parse_key_part()
    parts.push(part)
    self.skip_ws()
    if self.peek_is('.') {
      self.pos += 1
      continue
    }
    break
  }
  parts
}

///|
/// Parse one key part: a bare key (`A-Za-z0-9_-`), a basic
/// string, or a literal string. Quoted keys may be empty;
/// multi-line strings are not keys.
fn TomlParser::parse_key_part(self : TomlParser) -> String raise {
  match self.peek() {
    Some('"') => self.parse_basic_string(false)
    Some('\'') => self.parse_literal_string(false)
    Some(c) if is_bare_key_char(c) => {
      let out = []
      while !self.eof() && is_bare_key_char(self.chars[self.pos]) {
        out.push(self.chars[self.pos])
        self.pos += 1
      }
      String::from_array(out)
    }
    _ => self.fail("expected a key")
  }
}

///|
/// Bare-key characters: ASCII letters, digits, `_` and `-`.
fn is_bare_key_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_' ||
  c == '-'
}

///|
/// Parse a value. `value_path` is the full path of the value
/// being parsed, used to bookkeep inline tables nested inside it.
fn TomlParser::parse_value(
  self : TomlParser,
  value_path : Array[TomlPathSeg],
) -> TomlValue raise {
  match self.peek() {
    Some('"') => TomlValue::String(self.parse_basic_string(true))
    Some('\'') => TomlValue::String(self.parse_literal_string(true))
    Some('[') => self.parse_array(value_path)
    Some('{') => self.parse_inline_table(value_path)
    Some('t') => {
      self.parse_keyword("true")
      TomlValue::Boolean(true)
    }
    Some('f') => {
      self.parse_keyword("false")
      TomlValue::Boolean(false)
    }
    Some('i') => {
      self.parse_keyword("inf")
      TomlValue::Scalar
    }
    Some('n') => {
      self.parse_keyword("nan")
      TomlValue::Scalar
    }
    Some(c) if c == '+' || c == '-' || is_digit_char(c) =>
      self.parse_number_or_datetime()
    _ => self.fail("expected a value")
  }
}

///|
/// Consume an exact keyword (`true`, `false`, `inf`, `nan`).
/// The character after it must not be a bare-key character, so
/// `truex` is rejected rather than read as `true`.
fn TomlParser::parse_keyword(self : TomlParser, word : String) -> Unit raise {
  let chars = word.to_array()
  let mut i = 0
  while i < chars.length() {
    if self.peek() is Some(c) && c == chars[i] {
      self.pos += 1
      i += 1
    } else {
      self.fail("expected '" + word + "'")
    }
  }
  match self.peek() {
    Some(c) if is_bare_key_char(c) =>
      self.fail("unexpected character after '" + word + "'")
    _ => ()
  }
}

///|
/// ASCII digit.
fn is_digit_char(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
/// Parse a basic string. When `multiline_ok` is true, `"""..."""`
/// parses as a multi-line string; otherwise (keys) it is an
/// error. The cursor is on the opening `"`.
fn TomlParser::parse_basic_string(
  self : TomlParser,
  multiline_ok : Bool,
) -> String raise {
  if self.peek_at(1) is Some('"') && self.peek_at(2) is Some('"') {
    if !multiline_ok {
      self.fail("multi-line strings cannot be keys")
    }
    return self.parse_multiline_basic()
  }
  // Single-line basic string.
  self.pos += 1
  let out = []
  while true {
    match self.peek() {
      None => self.fail("unterminated string")
      Some('"') => {
        self.pos += 1
        return String::from_array(out)
      }
      Some('\n') => self.fail("unterminated string")
      Some('\\') => {
        let c = self.parse_escape()
        out.push(c)
      }
      Some(c) => {
        if is_toml_control(c) {
          self.fail("control character in string")
        }
        out.push(c)
        self.pos += 1
      }
    }
  } nobreak {
    self.fail("unreachable")
  }
}

///|
/// Parse a literal string. When `multiline_ok` is true,
/// `'''...'''` parses as a multi-line string; otherwise (keys)
/// it is an error. The cursor is on the opening `'`.
fn TomlParser::parse_literal_string(
  self : TomlParser,
  multiline_ok : Bool,
) -> String raise {
  if self.peek_at(1) is Some('\'') && self.peek_at(2) is Some('\'') {
    if !multiline_ok {
      self.fail("multi-line strings cannot be keys")
    }
    return self.parse_multiline_literal()
  }
  // Single-line literal string.
  self.pos += 1
  let out = []
  while true {
    match self.peek() {
      None => self.fail("unterminated string")
      Some('\'') => {
        self.pos += 1
        return String::from_array(out)
      }
      Some('\n') => self.fail("unterminated string")
      Some(c) => {
        if is_toml_control(c) {
          self.fail("control character in string")
        }
        out.push(c)
        self.pos += 1
      }
    }
  } nobreak {
    self.fail("unreachable")
  }
}

///|
/// Parse an escape sequence. The cursor is on the `\`; returns
/// the escaped character. The TOML v1.0 escapes are
/// `\b \t \n \f \r \" \\ \uXXXX \UXXXXXXXX`; TOML v1.1 adds
/// `\e` (ESC, U+001B) and `\xHH` (the code point HH, 00-FF).
fn TomlParser::parse_escape(self : TomlParser) -> Char raise {
  // Current character is '\'.
  self.pos += 1
  match self.peek() {
    Some('b') => {
      self.pos += 1
      '\u{8}'
    }
    Some('t') => {
      self.pos += 1
      '\t'
    }
    Some('n') => {
      self.pos += 1
      '\n'
    }
    Some('f') => {
      self.pos += 1
      '\u{C}'
    }
    Some('r') => {
      self.pos += 1
      '\r'
    }
    Some('"') => {
      self.pos += 1
      '"'
    }
    Some('\\') => {
      self.pos += 1
      '\\'
    }
    Some('u') => {
      self.pos += 1
      self.parse_unicode_escape(4)
    }
    Some('U') => {
      self.pos += 1
      self.parse_unicode_escape(8)
    }
    Some('e') => {
      self.pos += 1
      '\u{1B}'
    }
    Some('x') => {
      self.pos += 1
      self.parse_unicode_escape(2)
    }
    _ => self.fail("invalid escape sequence")
  }
}

///|
/// Parse `n` hex digits after `\u` / `\U` and return the Unicode
/// scalar value as a character. Surrogates and values above
/// U+10FFFF are rejected.
fn TomlParser::parse_unicode_escape(self : TomlParser, n : Int32) -> Char raise {
  let mut value = 0
  let mut i = 0
  while i < n {
    match self.peek() {
      Some(c) if is_hex_char(c) => {
        value = value * 16 + hex_value(c)
        self.pos += 1
        i += 1
      }
      _ => self.fail("invalid unicode escape")
    }
  }
  if (value >= 0xD800 && value <= 0xDFFF) || value > 0x10FFFF {
    self.fail("unicode escape is not a scalar value")
  }
  match value.to_char() {
    Some(c) => c
    None => self.fail("unicode escape is not a scalar value")
  }
}

///|
/// True for an ASCII hex digit.
fn is_hex_char(c : Char) -> Bool {
  is_digit_char(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

///|
/// Numeric value of an ASCII hex digit.
fn hex_value(c : Char) -> Int32 {
  if is_digit_char(c) {
    c.to_int() - '0'.to_int()
  } else if c >= 'a' && c <= 'f' {
    c.to_int() - 'a'.to_int() + 10
  } else {
    c.to_int() - 'A'.to_int() + 10
  }
}

///|
/// Parse a multi-line basic string. The cursor is on the first
/// `"` of the opening `"""`. A newline right after the opening
/// delimiter is trimmed; a `\` at the end of a line (possibly
/// followed by spaces/tabs) trims the newline and all leading
/// whitespace of the following lines.
fn TomlParser::parse_multiline_basic(self : TomlParser) -> String raise {
  self.pos += 3
  // Trim one newline immediately after the opening delimiter.
  if self.peek_is('\n') {
    self.pos += 1
  }
  let out = []
  while true {
    if self.eof() {
      self.fail("unterminated multi-line string")
    }
    let c = self.chars[self.pos]
    if c == '"' {
      let run = self.count_quote_run('"')
      if run < 3 {
        let mut i = 0
        while i < run {
          out.push('"')
          i += 1
        }
        self.pos += run
      } else if run == 3 {
        self.pos += 3
        return String::from_array(out)
      } else if run == 4 {
        out.push('"')
        self.pos += 4
        return String::from_array(out)
      } else if run == 5 {
        out.push('"')
        out.push('"')
        self.pos += 5
        return String::from_array(out)
      } else {
        // Six or more quotes: the first three close the string;
        // the rest is trailing garbage for the caller to reject.
        self.pos += 3
        return String::from_array(out)
      }
    } else if c == '\\' {
      match self.peek_at(1) {
        Some(' ') | Some('\t') => {
          // Maybe a line-ending backslash: only whitespace may
          // follow it on the line.
          let mut j = self.pos + 1
          while j < self.chars.length() &&
                (self.chars[j] == ' ' || self.chars[j] == '\t') {
            j += 1
          }
          if j < self.chars.length() && self.chars[j] == '\n' {
            self.pos = j + 1
            // Skip all leading whitespace (including blank
            // lines) of the following lines.
            while !self.eof() &&
                  (
                    self.chars[self.pos] == ' ' ||
                    self.chars[self.pos] == '\t' ||
                    self.chars[self.pos] == '\n'
                  ) {
              self.pos += 1
            }
          } else {
            self.fail("invalid escape sequence")
          }
        }
        Some('\n') => {
          self.pos += 2
          while !self.eof() &&
                (
                  self.chars[self.pos] == ' ' ||
                  self.chars[self.pos] == '\t' ||
                  self.chars[self.pos] == '\n'
                ) {
            self.pos += 1
          }
        }
        _ => {
          let e = self.parse_escape()
          out.push(e)
        }
      }
    } else if c == '\n' {
      out.push('\n')
      self.pos += 1
    } else {
      if is_toml_control(c) {
        self.fail("control character in string")
      }
      out.push(c)
      self.pos += 1
    }
  } nobreak {
    self.fail("unreachable")
  }
}

///|
/// Parse a multi-line literal string. The cursor is on the first
/// `'` of the opening `'''`. A newline right after the opening
/// delimiter is trimmed. No escapes are processed.
fn TomlParser::parse_multiline_literal(self : TomlParser) -> String raise {
  self.pos += 3
  if self.peek_is('\n') {
    self.pos += 1
  }
  let out = []
  while true {
    if self.eof() {
      self.fail("unterminated multi-line string")
    }
    let c = self.chars[self.pos]
    if c == '\'' {
      let run = self.count_quote_run('\'')
      if run < 3 {
        let mut i = 0
        while i < run {
          out.push('\'')
          i += 1
        }
        self.pos += run
      } else if run == 3 {
        self.pos += 3
        return String::from_array(out)
      } else if run == 4 {
        out.push('\'')
        self.pos += 4
        return String::from_array(out)
      } else if run == 5 {
        out.push('\'')
        out.push('\'')
        self.pos += 5
        return String::from_array(out)
      } else {
        self.pos += 3
        return String::from_array(out)
      }
    } else if c == '\n' {
      out.push('\n')
      self.pos += 1
    } else {
      if is_toml_control(c) {
        self.fail("control character in string")
      }
      out.push(c)
      self.pos += 1
    }
  } nobreak {
    self.fail("unreachable")
  }
}

///|
/// Count the run of `quote` characters starting at the cursor
/// (the cursor is on the first one).
fn TomlParser::count_quote_run(self : TomlParser, quote : Char) -> Int32 {
  let mut n = 0
  while self.pos + n < self.chars.length() && self.chars[self.pos + n] == quote {
    n += 1
  }
  n
}

///|
/// Parse an array. The cursor is on `[`. Newlines and comments
/// are allowed inside; a trailing comma is allowed. Array
/// elements may be any value, including nested arrays and inline
/// tables.
fn TomlParser::parse_array(
  self : TomlParser,
  value_path : Array[TomlPathSeg],
) -> TomlValue raise {
  if self.depth >= MaxTomlDepth {
    self.fail("TOML nesting depth exceeds limit (\{MaxTomlDepth})")
  }
  self.depth += 1
  defer {
    self.depth -= 1
  }
  self.parse_array_inner(value_path)
}

///|
fn TomlParser::parse_array_inner(
  self : TomlParser,
  value_path : Array[TomlPathSeg],
) -> TomlValue raise {
  // Current character is '['.
  self.pos += 1
  let items = []
  let mut first = true
  while true {
    self.skip_array_ws()
    if self.eof() {
      self.fail("unterminated array")
    }
    if self.peek_is(']') {
      self.pos += 1
      return TomlValue::Array(items)
    }
    if !first {
      self.fail("expected ',' in array")
    }
    // One element. Its inline tables live under this array's
    // path with the element index in the last segment, so dotted
    // bookkeeping never leaks between elements.
    let elem_path = []
    for seg in value_path {
      elem_path.push(seg)
    }
    let last_idx = elem_path.length() - 1
    if last_idx >= 0 {
      elem_path[last_idx] = TomlPathSeg::{
        name: elem_path[last_idx].name,
        index: items.length(),
      }
    } else {
      elem_path.push(TomlPathSeg::{ name: "", index: items.length(), })
    }
    let value = self.parse_value(elem_path)
    self.bump_entry()
    items.push(value)
    first = false
    self.skip_array_ws()
    if self.peek_is(',') {
      self.pos += 1
      // A trailing comma is fine: the loop top accepts `]` next.
      first = true
      continue
    }
    if self.peek_is(']') {
      self.pos += 1
      return TomlValue::Array(items)
    }
    if self.eof() {
      self.fail("unterminated array")
    }
    self.fail("expected ',' or ']' in array")
  } nobreak {
    self.fail("unreachable")
  }
}

///|
/// Skip whitespace, newlines and comments inside an array.
fn TomlParser::skip_array_ws(self : TomlParser) -> Unit raise {
  while !self.eof() {
    let c = self.chars[self.pos]
    if c == ' ' || c == '\t' || c == '\n' {
      self.pos += 1
    } else if c == '#' {
      self.skip_comment()
    } else if is_toml_control(c) {
      self.fail("control character in array")
    } else {
      return
    }
  }
}

///|
/// Skip whitespace inside an inline table. In TOML v1.0 that
/// is spaces and tabs only; in TOML v1.1 newlines and comments
/// are allowed too, the same way they are inside arrays.
/// Any other control character is rejected in both versions.
fn TomlParser::skip_inline_ws(self : TomlParser) -> Unit raise {
  while !self.eof() {
    let c = self.chars[self.pos]
    if c == ' ' || c == '\t' || c == '\n' {
      self.pos += 1
    } else if c == '#' {
      self.skip_comment()
    } else if is_toml_control(c) {
      self.fail("control character in inline table")
    } else {
      return
    }
  }
}

///|
/// Parse an inline table. The cursor is on `{`. `value_path` is
/// the full path of this inline table itself. Inline tables are
/// single-line in TOML v1.0: no newlines, no trailing comma.
/// TOML v1.1 allows newlines and comments inside and a trailing
/// comma after the last pair. The table is closed once parsed:
/// its own path is recorded in `inline`, so nothing may be added
/// under it later.
fn TomlParser::parse_inline_table(
  self : TomlParser,
  value_path : Array[TomlPathSeg],
) -> TomlValue raise {
  if self.depth >= MaxTomlDepth {
    self.fail("TOML nesting depth exceeds limit (\{MaxTomlDepth})")
  }
  self.depth += 1
  defer {
    self.depth -= 1
  }
  self.parse_inline_table_inner(value_path)
}

///|
fn TomlParser::parse_inline_table_inner(
  self : TomlParser,
  value_path : Array[TomlPathSeg],
) -> TomlValue raise {
  // Current character is '{'.
  self.pos += 1
  let table : Map[String, TomlValue] = Map([])
  self.skip_inline_ws()
  if self.peek_is('}') {
    self.pos += 1
    // An inline table is closed once parsed: record its path so
    // nothing may be added under it later.
    self.inline[toml_path_encode(value_path)] = true
    return TomlValue::Table(table)
  }
  while true {
    // Dotted keys inside the inline table extend `table`; the
    // bookkeeping path is the inline table's own path.
    let parts = self.parse_dotted_key()
    self.skip_inline_ws()
    if self.peek_is('=') {
      self.pos += 1
    } else {
      self.fail("expected '=' in inline table")
    }
    self.skip_inline_ws()
    let nested_path = []
    for seg in value_path {
      nested_path.push(seg)
    }
    for part in parts {
      nested_path.push(TomlPathSeg::{ name: part, index: -1, })
    }
    let value = self.parse_value(nested_path)
    self.assign_dotted(table, value_path, parts, value)
    self.skip_inline_ws()
    if self.peek_is(',') {
      self.pos += 1
      self.skip_inline_ws()
      // A trailing comma is allowed in TOML 1.1 only; in v1.0
      // another key must follow.
      if self.peek_is('}') {
        self.pos += 1
        self.inline[toml_path_encode(value_path)] = true
        return TomlValue::Table(table)
      }
      continue
    }
    if self.peek_is('}') {
      self.pos += 1
      // An inline table is closed once parsed: record its path so
      // nothing may be added under it later.
      self.inline[toml_path_encode(value_path)] = true
      return TomlValue::Table(table)
    }
    if self.eof() {
      self.fail("unterminated inline table")
    }
    self.fail("expected ',' or '}' in inline table")
  } nobreak {
    self.fail("unreachable")
  }
}

///|
/// Parse a number (integer or float, with an optional sign), an
/// `inf` / `nan` with an optional sign, or a date / time /
/// date-time. The cursor is on `+`, `-` or a digit.
fn TomlParser::parse_number_or_datetime(self : TomlParser) -> TomlValue raise {
  let mut neg = false
  let mut signed = false
  if self.peek_is('+') {
    self.pos += 1
    signed = true
  } else if self.peek_is('-') {
    self.pos += 1
    neg = true
    signed = true
  }
  match self.peek() {
    Some('i') => {
      self.parse_keyword("inf")
      return TomlValue::Scalar
    }
    Some('n') => {
      self.parse_keyword("nan")
      return TomlValue::Scalar
    }
    _ => ()
  }
  if signed {
    // A sign is only valid before a plain number. Datetimes and
    // 0x/0o/0b literals never take a sign.
    if self.looks_like_date() || self.looks_like_time() {
      self.fail("a date or time cannot have a sign")
    }
    if self.peek_is('0') {
      match self.peek_at(1) {
        Some('x') | Some('o') | Some('b') =>
          self.fail("hexadecimal, octal and binary integers cannot have a sign")
        _ => ()
      }
    }
  } else {
    if self.looks_like_date() {
      return self.parse_datetime()
    }
    if self.looks_like_time() {
      return self.parse_local_time()
    }
  }
  self.parse_number(neg)
}

///|
/// True when the cursor is on four digits followed by `-`
/// (the start of a `YYYY-MM-DD` date).
fn TomlParser::looks_like_date(self : TomlParser) -> Bool {
  if self.pos + 4 >= self.chars.length() {
    return false
  }
  let mut i = 0
  while i < 4 {
    if !is_digit_char(self.chars[self.pos + i]) {
      return false
    }
    i += 1
  }
  self.chars[self.pos + 4] == '-'
}

///|
/// True when the cursor is on two digits followed by `:`
/// (the start of an `HH:MM` time).
fn TomlParser::looks_like_time(self : TomlParser) -> Bool {
  if self.pos + 2 >= self.chars.length() {
    return false
  }
  is_digit_char(self.chars[self.pos]) &&
  is_digit_char(self.chars[self.pos + 1]) &&
  self.chars[self.pos + 2] == ':'
}

///|
/// True when the character `offset` positions ahead of the
/// cursor is an ASCII digit.
fn TomlParser::peek_digit_at(self : TomlParser, offset : Int32) -> Bool {
  match self.peek_at(offset) {
    Some(c) => is_digit_char(c)
    None => false
  }
}

///|
/// Consume the expected character or fail.
fn TomlParser::expect_char(self : TomlParser, c : Char) -> Unit raise {
  if self.peek_is(c) {
    self.pos += 1
  } else {
    self.fail("expected '" + String::from_array([c]) + "'")
  }
}

///|
/// Parse an offset date-time, local date-time or local date.
/// The cursor is on the first year digit.
fn TomlParser::parse_datetime(self : TomlParser) -> TomlValue raise {
  let year = self.scan_fixed_digits(4)
  self.expect_char('-')
  let month = self.scan_fixed_digits(2)
  self.expect_char('-')
  let day = self.scan_fixed_digits(2)
  validate_date(year, month, day)
  let text = pad_int(year, 4) +
    "-" +
    pad_int(month, 2) +
    "-" +
    pad_int(day, 2)
  // An optional time follows after T, t, or a space (only when a
  // digit follows the space, so `1979-05-27 # comment` stays a
  // bare date).
  let mut has_time = false
  if self.peek_is('T') || self.peek_is('t') {
    self.pos += 1
    has_time = true
  } else if self.peek_is(' ') && self.peek_digit_at(1) {
    self.pos += 1
    has_time = true
  }
  if !has_time {
    let _ = text
    return TomlValue::Scalar
  }
  let _ = self.parse_time_part()
  let _ = self.parse_offset()
  TomlValue::Scalar
}

///|
/// Parse a local time (`HH:MM[:SS[.frac]]`). The cursor is on
/// the first hour digit.
fn TomlParser::parse_local_time(self : TomlParser) -> TomlValue raise {
  let _ = self.parse_time_part()
  TomlValue::Scalar
}

///|
/// Parse `HH:MM` with optional `:SS` and fractional seconds.
/// Returns the normalised form. In TOML v1.0 seconds are
/// required; a time without seconds is an error. In TOML v1.1
/// seconds are optional: a time without seconds gains `:00` in
/// the stored form, so the JSON output matches toml-test
/// (`13:37` -> `13:37:00`). A fractional second still needs
/// seconds (`13:37.5` is invalid in both versions: the `.` is
/// left for the caller, which rejects it).
fn TomlParser::parse_time_part(self : TomlParser) -> String raise {
  let hour = self.scan_fixed_digits(2)
  self.expect_char(':')
  let minute = self.scan_fixed_digits(2)
  if hour > 23 {
    self.fail("hour out of range (00-23)")
  }
  if minute > 59 {
    self.fail("minute out of range (00-59)")
  }
  let mut text = pad_int(hour, 2) + ":" + pad_int(minute, 2)
  if self.peek_is(':') {
    self.pos += 1
    let second = self.scan_fixed_digits(2)
    if second > 59 {
      self.fail("second out of range (00-59)")
    }
    text += ":" + pad_int(second, 2)
    if self.peek_is('.') {
      self.pos += 1
      text += "." + self.scan_digits_decimal()
    }
  } else {
    text += ":00"
  }
  text
}

///|
/// Parse an offset after a time: `Z`, `z`, `+HH:MM` or `-HH:MM`.
/// Returns the normalised offset (`Z` or `+HH:MM`), or `""` when
/// there is none.
fn TomlParser::parse_offset(self : TomlParser) -> String raise {
  if self.peek_is('Z') || self.peek_is('z') {
    self.pos += 1
    return "Z"
  }
  if self.peek_is('+') || self.peek_is('-') {
    let sign = self.chars[self.pos]
    self.pos += 1
    let hour = self.scan_fixed_digits(2)
    self.expect_char(':')
    let minute = self.scan_fixed_digits(2)
    if hour > 23 {
      self.fail("offset hour out of range (00-23)")
    }
    if minute > 59 {
      self.fail("offset minute out of range (00-59)")
    }
    return String::from_array([sign]) +
      pad_int(hour, 2) +
      ":" +
      pad_int(minute, 2)
  }
  ""
}

///|
/// Validate a calendar date: month 01-12, day valid for the
/// month and year (including leap years).
fn validate_date(year : Int32, month : Int32, day : Int32) -> Unit raise {
  if month < 1 || month > 12 {
    raise Failure("month out of range (01-12)")
  }
  if day < 1 || day > days_in_month(year, month) {
    raise Failure("day out of range for month")
  }
}

///|
/// Days in a month, with the leap-year rule for February.
fn days_in_month(year : Int32, month : Int32) -> Int32 {
  match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31
    4 | 6 | 9 | 11 => 30
    2 =>
      if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
        29
      } else {
        28
      }
    _ => 0
  }
}

///|
/// Parse an integer or float. The cursor is on the first digit
/// (a sign was already consumed by the caller).
fn TomlParser::parse_number(self : TomlParser, neg : Bool) -> TomlValue raise {
  // Hex / octal / binary (a sign was already rejected).
  if self.peek_is('0') {
    match self.peek_at(1) {
      Some('x') => return self.parse_radix_int(16)
      Some('o') => return self.parse_radix_int(8)
      Some('b') => return self.parse_radix_int(2)
      _ => ()
    }
  }
  let int_part = self.scan_digits_decimal()
  if int_part.length() > 1 && int_part[0] == '0' {
    self.fail("leading zeros are not allowed in integers")
  }
  let mut has_frac = false
  let mut frac = ""
  if self.peek_is('.') {
    // A '.' must be followed by a digit; `3.` is invalid.
    if !self.peek_digit_at(1) {
      self.fail("expected a digit after '.'")
    }
    self.pos += 1
    has_frac = true
    frac = self.scan_digits_decimal()
  }
  let mut has_exp = false
  let mut exp = ""
  let mut exp_neg = false
  if self.peek_is('e') || self.peek_is('E') {
    self.pos += 1
    has_exp = true
    if self.peek_is('+') {
      self.pos += 1
    } else if self.peek_is('-') {
      self.pos += 1
      exp_neg = true
    }
    exp = self.scan_digits_decimal()
  }
  if !has_frac && !has_exp {
    let text = (if neg { "-" } else { "" }) + int_part
    match parse_int64_checked(text, 10) {
      Ok(_) => return TomlValue::Scalar
      Err(msg) => self.fail(msg)
    }
  }
  let _ = neg
  let _ = int_part
  let _ = frac
  let _ = exp_neg
  let _ = exp
  TomlValue::Scalar
}

///|
/// Parse a `0x` / `0o` / `0b` integer. The cursor is on the `0`.
fn TomlParser::parse_radix_int(
  self : TomlParser,
  base : Int32,
) -> TomlValue raise {
  self.pos += 2
  let digits = match base {
    16 => self.scan_digits_with(fn(c : Char) -> Bool { is_hex_char(c) })
    8 => self.scan_digits_with(fn(c : Char) -> Bool { c >= '0' && c <= '7' })
    _ => self.scan_digits_with(fn(c : Char) -> Bool { c == '0' || c == '1' })
  }
  match parse_int64_checked(digits, base) {
    Ok(_) => TomlValue::Scalar
    Err(msg) => self.fail(msg)
  }
}

///|
/// Scan a run of decimal digits with `_` separators. Underscores
/// must sit between two digits; the cleaned digits are returned.
fn TomlParser::scan_digits_decimal(self : TomlParser) -> String raise {
  self.scan_digits_with(fn(c : Char) -> Bool { is_digit_char(c) })
}

///|
/// Scan a run of digits (by `is_digit`) with `_` separators.
/// Underscores must sit between two digits; the cleaned digits
/// are returned. At least one digit is required.
fn TomlParser::scan_digits_with(
  self : TomlParser,
  is_digit : (Char) -> Bool,
) -> String raise {
  let out = []
  let mut any = false
  while !self.eof() {
    let c = self.chars[self.pos]
    if is_digit(c) {
      out.push(c)
      self.pos += 1
      any = true
    } else if c == '_' && any {
      let next_ok = match self.peek_at(1) {
        Some(n) => is_digit(n)
        None => false
      }
      if next_ok {
        self.pos += 1
      } else {
        self.fail("underscore must be between digits")
      }
    } else {
      break
    }
  }
  if !any {
    self.fail("expected a digit")
  }
  String::from_array(out)
}

///|
/// Scan exactly `n` decimal digits and return their value.
fn TomlParser::scan_fixed_digits(self : TomlParser, n : Int32) -> Int32 raise {
  let mut value = 0
  let mut i = 0
  while i < n {
    if self.eof() || !is_digit_char(self.chars[self.pos]) {
      self.fail("expected a digit")
    }
    value = value * 10 + (self.chars[self.pos].to_int() - '0'.to_int())
    self.pos += 1
    i += 1
  }
  value
}

///|
/// Parse an integer in radix 2, 8, 10, or 16, reporting overflow as an error
/// string instead of raising. Uses negative accumulation so `Int64::min_value()`
/// (`-9223372036854775808`) parses accurately without signed overflow.
fn parse_int64_checked(s : String, radix : Int32) -> Result[Int64, String] {
  let chars = s.to_array()
  let n = chars.length()
  if n == 0 {
    return Err("empty integer")
  }
  let mut i = 0
  let mut neg = false
  if chars[0] == '-' {
    neg = true
    i = 1
  } else if chars[0] == '+' {
    i = 1
  }
  if i >= n {
    return Err("empty integer")
  }
  let r = radix.to_int64()
  let limit : Int64 = if neg {
    -9223372036854775807L - 1L
  } else {
    -9223372036854775807L
  }
  let mult_min = limit / r
  let mut acc : Int64 = 0L
  while i < n {
    let c = chars[i]
    let d : Int64 = if c >= '0' && c <= '9' {
      (c.to_int() - '0'.to_int()).to_int64()
    } else if c >= 'a' && c <= 'f' {
      (c.to_int() - 'a'.to_int() + 10).to_int64()
    } else if c >= 'A' && c <= 'F' {
      (c.to_int() - 'A'.to_int() + 10).to_int64()
    } else {
      return Err("invalid integer digit")
    }
    if d >= r {
      return Err("digit out of radix")
    }
    if acc < mult_min {
      return Err("integer out of range")
    }
    acc = acc * r
    if acc < limit + d {
      return Err("integer out of range")
    }
    acc = acc - d
    i += 1
  }
  Ok(if neg { acc } else { -acc })
}

///|
/// Format `n` as a decimal string padded with leading zeros to
/// at least `width` digits.
fn pad_int(n : Int32, width : Int32) -> String {
  let s = n.to_string()
  if s.length() >= width {
    return s
  }
  let out = []
  let mut i = s.length()
  while i < width {
    out.push('0')
    i += 1
  }
  push_string_chars(out, s)
  String::from_array(out)
}

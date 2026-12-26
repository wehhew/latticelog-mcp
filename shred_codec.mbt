///|
/// Safe iterative JSON -> `@latticelog.ShredSpec` decoder with hard depth, rule,
/// expression, and fan-out limits.
///
/// Primary wire schema: Canonical `ShredSpec` v1 (aligned with `@latticelog/core`):
/// - Top-level: `{ "rules": [...], "maxDepth"?: Int32 >= 1 (default 256) }`
/// - `ShredStep`: `{ "op": "field", "name" }`, `{ "op": "index", "index" }`,
///   `{ "op": "eachElem" }`, `{ "op": "eachElemIndexed", "bind" }`,
///   `{ "op": "eachEntry", "bind" }`
/// - `ShredExpr`: `{ "op": "self" }`, `{ "op": "field", "name" }`,
///   `{ "op": "path", "segments" }`, `{ "op": "ctx", "name" }`,
///   `{ "op": "const", "value" }`, `{ "op": "coalesce", "exprs" }`
/// - `bind`: `[[name, expr], ...]`
///
/// Backward-compatible legacy MCP aliases (`kind`/`type`/`step`/`expr`,
/// `snake_case`/`PascalCase`, compact tagged objects, `"selfVal"`/`"$self"`,
/// `max_depth`, object `bind`, and top-level rule array) remain accepted.

///|
const MaxShredDepth : Int32 = 32

///|
const MaxShredRules : Int32 = 128

///|
const MaxShredPathLen : Int32 = 32

///|
const MaxCoalesceLen : Int32 = 32

///|
const MaxShredExprs : Int32 = 4096

///|
const DefaultShredDocMaxDepth : Int32 = 256

///|
priv struct ShredParseBudget {
  mut rules_left : Int32
  mut exprs_left : Int32
  val_nodes_left : Ref[Int32]
}

///|
fn ShredParseBudget::take_rule(self : ShredParseBudget) -> Unit raise McpToolError {
  if self.rules_left <= 0 {
    raise ToolError("ShredSpec exceeds max rule count \{MaxShredRules}")
  }
  self.rules_left -= 1
}

///|
fn ShredParseBudget::take_expr(self : ShredParseBudget) -> Unit raise McpToolError {
  if self.exprs_left <= 0 {
    raise ToolError("ShredSpec exceeds max expression count \{MaxShredExprs}")
  }
  self.exprs_left -= 1
}

///|
fn extract_single_discriminator(
  m : Map[String, Json],
  keys : Array[String],
  subject : String,
) -> (String, String)? raise McpToolError {
  let mut found : (String, String)? = None
  for k in keys {
    match m.get(k) {
      Some(String(v)) =>
        match found {
          Some((prev_k, _)) =>
            raise ToolError(
              "\{subject} specifies conflicting discriminator keys '\{prev_k}' and '\{k}'",
            )
          None => found = Some((k, v))
        }
      Some(_) =>
        raise ToolError("\{subject} discriminator '\{k}' must be a string")
      None => ()
    }
  }
  found
}

///|
fn decode_shred_step(j : Json) -> @latticelog.ShredStep raise McpToolError {
  match j {
    String(s) =>
      match s {
        "eachElem" | "each_elem" | "EachElem" | "*" => EachElem
        "eachKey" | "each_key" | "EachKey" =>
          raise ToolError(
            "Invalid ShredStep 'each_key'. Use {\"op\": \"eachEntry\", \"bind\": \"<name>\"} (each_entry / EachEntry) instead.",
          )
        _ =>
          raise ToolError(
            "Invalid string ShredStep '\{s}'. Use {\"op\": \"eachElem\"} or {\"op\": \"field\", \"name\": \"...\"}.",
          )
      }
    Object(m) => {
      let disc = extract_single_discriminator(
        m,
        ["op", "kind", "type", "step"],
        "ShredStep",
      )
      match disc {
        Some(("op", op)) =>
          match op {
            "field" => {
              check_strict_keys_mcp(m, ["op", "name"], "ShredStep(field)")
              match m.get("name") {
                Some(String(name)) => Field(name)
                _ => raise ToolError("ShredStep 'field' requires string 'name'")
              }
            }
            "index" => {
              check_strict_keys_mcp(m, ["op", "index"], "ShredStep(index)")
              match m.get("index") {
                Some(idx_j) => Index(decode_strict_nonneg_int32_json(idx_j, "index"))
                None =>
                  raise ToolError("ShredStep 'index' requires non-negative Int32 'index'")
              }
            }
            "eachElem" => {
              check_strict_keys_mcp(m, ["op"], "ShredStep(eachElem)")
              EachElem
            }
            "eachElemIndexed" => {
              check_strict_keys_mcp(
                m,
                ["op", "bind"],
                "ShredStep(eachElemIndexed)",
              )
              match m.get("bind") {
                Some(String(b)) => EachElemIndexed(b)
                _ =>
                  raise ToolError(
                    "ShredStep 'eachElemIndexed' requires string 'bind'",
                  )
              }
            }
            "eachEntry" => {
              check_strict_keys_mcp(m, ["op", "bind"], "ShredStep(eachEntry)")
              match m.get("bind") {
                Some(String(b)) => EachEntry(b)
                _ =>
                  raise ToolError("ShredStep 'eachEntry' requires string 'bind'")
              }
            }
            "eachKey" | "each_key" | "EachKey" =>
              raise ToolError(
                "Invalid ShredStep '\{op}'. Use {\"op\": \"eachEntry\", \"bind\": \"<name>\"} (each_entry / EachEntry) instead.",
              )
            other => raise ToolError("Unknown ShredStep op '\{other}'")
          }
        Some((tag_key, tag)) =>
          match tag {
            "field" | "Field" => {
              check_strict_keys_mcp(
                m,
                [tag_key, "name", "field"],
                "ShredStep(field)",
              )
              let name = match (m.get("name"), m.get("field")) {
                (Some(String(n)), None) => n
                (None, Some(String(n))) => n
                (Some(String(a)), Some(String(b))) if a == b => a
                _ => raise ToolError("ShredStep 'field' requires string 'name'")
              }
              Field(name)
            }
            "index" | "Index" => {
              check_strict_keys_mcp(m, [tag_key, "index"], "ShredStep(index)")
              match m.get("index") {
                Some(idx_j) => Index(decode_strict_nonneg_int32_json(idx_j, "index"))
                None =>
                  raise ToolError("ShredStep 'index' requires non-negative Int32 'index'")
              }
            }
            "eachElem" | "each_elem" | "EachElem" => {
              check_strict_keys_mcp(m, [tag_key], "ShredStep(eachElem)")
              EachElem
            }
            "eachElemIndexed" | "each_elem_indexed" | "EachElemIndexed" => {
              check_strict_keys_mcp(
                m,
                [tag_key, "bind", "name"],
                "ShredStep(eachElemIndexed)",
              )
              let bind = match (m.get("bind"), m.get("name")) {
                (Some(String(b)), None) => b
                (None, Some(String(b))) => b
                (Some(String(a)), Some(String(b))) if a == b => a
                _ =>
                  raise ToolError(
                    "ShredStep 'each_elem_indexed' requires string 'bind'",
                  )
              }
              EachElemIndexed(bind)
            }
            "eachEntry" | "each_entry" | "EachEntry" => {
              check_strict_keys_mcp(
                m,
                [tag_key, "bind", "name"],
                "ShredStep(eachEntry)",
              )
              let bind = match (m.get("bind"), m.get("name")) {
                (Some(String(b)), None) => b
                (None, Some(String(b))) => b
                (Some(String(a)), Some(String(b))) if a == b => a
                _ =>
                  raise ToolError("ShredStep 'each_entry' requires string 'bind'")
              }
              EachEntry(bind)
            }
            "eachKey" | "each_key" | "EachKey" =>
              raise ToolError(
                "Invalid ShredStep 'each_key'. Use 'eachEntry' / 'each_entry' (EachEntry) instead.",
              )
            other => raise ToolError("Unknown ShredStep kind '\{other}'")
          }
        None =>
          // Compact legacy single-key tagged object form
          if m.length() == 1 {
            if m.get("field") is Some(String(name)) {
              Field(name)
            } else if m.get("index") is Some(idx_j) {
              Index(decode_strict_nonneg_int32_json(idx_j, "index"))
            } else if m.get("each_elem") is Some(True) ||
              m.get("eachElem") is Some(True) {
              EachElem
            } else if m.get("each_elem_indexed") is Some(String(bind)) {
              EachElemIndexed(bind)
            } else if m.get("eachElemIndexed") is Some(String(bind)) {
              EachElemIndexed(bind)
            } else if m.get("each_entry") is Some(String(bind)) {
              EachEntry(bind)
            } else if m.get("eachEntry") is Some(String(bind)) {
              EachEntry(bind)
            } else if m.contains("each_key") || m.contains("eachKey") {
              raise ToolError(
                "Invalid ShredStep 'each_key'. Use {\"op\": \"eachEntry\", \"bind\": \"<name>\"} (each_entry) instead.",
              )
            } else {
              raise ToolError(
                "Unrecognized ShredStep object; expected op field/index/eachElem/eachElemIndexed/eachEntry",
              )
            }
          } else if m.contains("each_key") || m.contains("eachKey") {
            raise ToolError(
              "Invalid ShredStep 'each_key'. Use {\"op\": \"eachEntry\", \"bind\": \"<name>\"} (each_entry) instead.",
            )
          } else {
            raise ToolError(
              "Unrecognized ShredStep object; expected op field/index/eachElem/eachElemIndexed/eachEntry",
            )
          }
      }
    }
    _ => raise ToolError("ShredStep must be a string or object")
  }
}

///|
fn decode_string_segments(raw : Array[Json]) -> Array[String] raise McpToolError {
  if raw.length() > MaxShredPathLen {
    raise ToolError("ShredExpr 'path' exceeds max length \{MaxShredPathLen}")
  }
  let segs : Array[String] = Array(capacity=raw.length())
  for it in raw {
    match it {
      String(s) => segs.push(s)
      _ => raise ToolError("ShredExpr 'path' entries must be strings")
    }
  }
  segs
}

///|
fn validate_coalesce_items(raw : Array[Json]) -> Array[Json] raise McpToolError {
  if raw.length() > MaxCoalesceLen {
    raise ToolError(
      "ShredExpr 'coalesce' length exceeds max \{MaxCoalesceLen}",
    )
  }
  raw
}

///|
priv struct CoalesceFrame {
  items : Array[Json]
  mut idx : Int32
  out : Array[@latticelog.ShredExpr]
}

///|
fn decode_shred_expr_leaf(
  j : Json,
  budget : ShredParseBudget,
) -> (@latticelog.ShredExpr?, Array[Json]?) raise McpToolError {
  budget.take_expr()
  match j {
    String(s) =>
      match s {
        "self" | "selfVal" | "SelfVal" | "$self" => (Some(SelfVal), None)
        _ =>
          raise ToolError(
            "Invalid string ShredExpr '\{s}'. Use {\"op\": \"self\"} or {\"op\": \"field\", \"name\": \"...\"}.",
          )
      }
    Object(m) => {
      let disc = extract_single_discriminator(
        m,
        ["op", "kind", "type", "expr"],
        "ShredExpr",
      )
      match disc {
        Some(("op", op)) =>
          match op {
            "self" => {
              check_strict_keys_mcp(m, ["op"], "ShredExpr(self)")
              (Some(SelfVal), None)
            }
            "field" => {
              check_strict_keys_mcp(m, ["op", "name"], "ShredExpr(field)")
              match m.get("name") {
                Some(String(name)) => (Some(Field(name)), None)
                _ => raise ToolError("ShredExpr 'field' requires string 'name'")
              }
            }
            "path" => {
              check_strict_keys_mcp(m, ["op", "segments"], "ShredExpr(path)")
              match m.get("segments") {
                Some(Array(raw)) => (Some(Path(decode_string_segments(raw))), None)
                _ =>
                  raise ToolError(
                    "ShredExpr 'path' requires string array 'segments'",
                  )
              }
            }
            "ctx" => {
              check_strict_keys_mcp(m, ["op", "name"], "ShredExpr(ctx)")
              match m.get("name") {
                Some(String(name)) => (Some(Ctx(name)), None)
                _ => raise ToolError("ShredExpr 'ctx' requires string 'name'")
              }
            }
            "const" => {
              check_strict_keys_mcp(m, ["op", "value"], "ShredExpr(const)")
              match m.get("value") {
                Some(v) =>
                  (
                    Some(Const(json_to_value_bounded(v, budget.val_nodes_left))),
                    None,
                  )
                None => raise ToolError("ShredExpr 'const' requires 'value'")
              }
            }
            "coalesce" => {
              check_strict_keys_mcp(m, ["op", "exprs"], "ShredExpr(coalesce)")
              match m.get("exprs") {
                Some(Array(raw)) => (None, Some(validate_coalesce_items(raw)))
                _ =>
                  raise ToolError("ShredExpr 'coalesce' requires array 'exprs'")
              }
            }
            other => raise ToolError("Unknown ShredExpr op '\{other}'")
          }
        Some((tag_key, tag)) =>
          match tag {
            "self" | "selfVal" | "SelfVal" | "$self" => {
              check_strict_keys_mcp(m, [tag_key], "ShredExpr(self)")
              (Some(SelfVal), None)
            }
            "field" | "Field" => {
              check_strict_keys_mcp(
                m,
                [tag_key, "name", "field"],
                "ShredExpr(field)",
              )
              let name = match (m.get("name"), m.get("field")) {
                (Some(String(n)), None) => n
                (None, Some(String(n))) => n
                (Some(String(a)), Some(String(b))) if a == b => a
                _ => raise ToolError("ShredExpr 'field' requires string 'name'")
              }
              (Some(Field(name)), None)
            }
            "path" | "Path" => {
              check_strict_keys_mcp(
                m,
                [tag_key, "segments", "path"],
                "ShredExpr(path)",
              )
              let raw = match (m.get("segments"), m.get("path")) {
                (Some(Array(a)), None) => a
                (None, Some(Array(a))) => a
                _ =>
                  raise ToolError(
                    "ShredExpr 'path' requires string array 'segments'",
                  )
              }
              (Some(Path(decode_string_segments(raw))), None)
            }
            "ctx" | "Ctx" => {
              check_strict_keys_mcp(m, [tag_key, "name", "ctx"], "ShredExpr(ctx)")
              let name = match (m.get("name"), m.get("ctx")) {
                (Some(String(n)), None) => n
                (None, Some(String(n))) => n
                (Some(String(a)), Some(String(b))) if a == b => a
                _ => raise ToolError("ShredExpr 'ctx' requires string 'name'")
              }
              (Some(Ctx(name)), None)
            }
            "const" | "Const" => {
              check_strict_keys_mcp(m, [tag_key, "value"], "ShredExpr(const)")
              match m.get("value") {
                Some(v) =>
                  (
                    Some(Const(json_to_value_bounded(v, budget.val_nodes_left))),
                    None,
                  )
                None => raise ToolError("ShredExpr 'const' requires 'value'")
              }
            }
            "coalesce" | "Coalesce" => {
              check_strict_keys_mcp(
                m,
                [tag_key, "exprs", "coalesce"],
                "ShredExpr(coalesce)",
              )
              let raw = match (m.get("exprs"), m.get("coalesce")) {
                (Some(Array(a)), None) => a
                (None, Some(Array(a))) => a
                _ =>
                  raise ToolError("ShredExpr 'coalesce' requires array 'exprs'")
              }
              (None, Some(validate_coalesce_items(raw)))
            }
            other => raise ToolError("Unknown ShredExpr kind '\{other}'")
          }
        None =>
          // Compact legacy single-key tagged object form
          if m.length() == 1 {
            if m.get("self") is Some(True) || m.get("selfVal") is Some(True) {
              (Some(SelfVal), None)
            } else if m.get("field") is Some(String(name)) {
              (Some(Field(name)), None)
            } else if m.get("path") is Some(Array(raw)) {
              (Some(Path(decode_string_segments(raw))), None)
            } else if m.get("ctx") is Some(String(name)) {
              (Some(Ctx(name)), None)
            } else if m.get("const") is Some(v) {
              (
                Some(Const(json_to_value_bounded(v, budget.val_nodes_left))),
                None,
              )
            } else if m.get("coalesce") is Some(Array(raw)) {
              (None, Some(validate_coalesce_items(raw)))
            } else {
              raise ToolError(
                "Unrecognized ShredExpr object; expected op self/field/path/ctx/const/coalesce",
              )
            }
          } else {
            raise ToolError(
              "Unrecognized ShredExpr object; expected op self/field/path/ctx/const/coalesce",
            )
          }
      }
    }
    _ => raise ToolError("ShredExpr must be a string or object")
  }
}

///|
/// Iterative `ShredExpr` decoder (zero recursion; bounded by `MaxShredDepth` and `MaxShredExprs`).
fn decode_shred_expr_iter(
  root : Json,
  budget : ShredParseBudget,
) -> @latticelog.ShredExpr raise McpToolError {
  match decode_shred_expr_leaf(root, budget) {
    (Some(expr), _) => expr
    (_, Some(root_items)) => {
      let stack : Array[CoalesceFrame] = [
        {
          items: root_items,
          idx: 0,
          out: Array(capacity=root_items.length()),
        },
      ]
      while stack.length() > 0 {
        let frame = stack[stack.length() - 1]
        if frame.idx < frame.items.length() {
          let item = frame.items[frame.idx]
          frame.idx += 1
          match decode_shred_expr_leaf(item, budget) {
            (Some(expr), _) => frame.out.push(expr)
            (_, Some(sub_items)) => {
              if stack.length() >= MaxShredDepth {
                raise ToolError(
                  "ShredExpr coalesce nesting exceeds max depth \{MaxShredDepth}",
                )
              }
              stack.push({
                items: sub_items,
                idx: 0,
                out: Array(capacity=sub_items.length()),
              })
            }
            _ => ()
          }
        } else {
          let finished = stack.unsafe_pop()
          let expr : @latticelog.ShredExpr = Coalesce(finished.out)
          if stack.length() == 0 {
            return expr
          }
          stack[stack.length() - 1].out.push(expr)
        }
      }
      Coalesce([])
    }
    _ => raise ToolError("Unreachable ShredExpr decoder state")
  }
}

///|
priv struct RuleDecodeFrame {
  path : Array[@latticelog.ShredStep]
  rel : String?
  cols : Array[@latticelog.ShredExpr]
  bind : Array[(String, @latticelog.ShredExpr)]
  optional : Bool
  raw_children : Array[Json]
  mut child_idx : Int32
  children : Array[@latticelog.ShredRule]
}

///|
fn parse_shred_rule_header(
  j : Json,
  budget : ShredParseBudget,
) -> RuleDecodeFrame raise McpToolError {
  budget.take_rule()
  guard j is Object(m) else { raise ToolError("ShredRule must be an object") }
  check_strict_keys_mcp(
    m,
    ["path", "rel", "cols", "bind", "children", "optional"],
    "ShredRule",
  )
  let path : Array[@latticelog.ShredStep] = []
  match m.get("path") {
    None | Some(Null) => ()
    Some(Array(arr)) => {
      if arr.length() > MaxShredPathLen {
        raise ToolError("ShredRule 'path' exceeds max length \{MaxShredPathLen}")
      }
      for it in arr {
        path.push(decode_shred_step(it))
      }
    }
    Some(_) => raise ToolError("ShredRule 'path' must be an array")
  }
  let rel : String? = match m.get("rel") {
    None | Some(Null) => None
    Some(String(s)) => Some(s)
    Some(_) => raise ToolError("ShredRule 'rel' must be a string")
  }
  let cols : Array[@latticelog.ShredExpr] = []
  match m.get("cols") {
    None | Some(Null) => ()
    Some(Array(arr)) =>
      for it in arr {
        cols.push(decode_shred_expr_iter(it, budget))
      }
    Some(_) => raise ToolError("ShredRule 'cols' must be an array")
  }
  let bind : Array[(String, @latticelog.ShredExpr)] = []
  match m.get("bind") {
    None | Some(Null) => ()
    Some(Object(bm)) =>
      for k, v in bm {
        bind.push((k, decode_shred_expr_iter(v, budget)))
      }
    Some(Array(ba)) =>
      for item in ba {
        match item {
          Array([String(k), expr_j]) =>
            bind.push((k, decode_shred_expr_iter(expr_j, budget)))
          Object(bm) => {
            check_strict_keys_mcp(bm, ["name", "expr"], "ShredRule.bind entry")
            match (bm.get("name"), bm.get("expr")) {
              (Some(String(k)), Some(expr_j)) =>
                bind.push((k, decode_shred_expr_iter(expr_j, budget)))
              _ =>
                raise ToolError(
                  "ShredRule 'bind' entry must be [name, expr] or {name, expr}",
                )
            }
          }
          _ =>
            raise ToolError(
              "ShredRule 'bind' array entry must be [name, expr] or {name, expr}",
            )
        }
      }
    Some(_) => raise ToolError("ShredRule 'bind' must be an array or object")
  }
  let optional : Bool = match m.get("optional") {
    None | Some(Null) => false
    Some(True) => true
    Some(False) => false
    Some(_) => raise ToolError("ShredRule 'optional' must be a boolean")
  }
  let raw_children : Array[Json] = match m.get("children") {
    None | Some(Null) => []
    Some(Array(arr)) => arr
    Some(_) => raise ToolError("ShredRule 'children' must be an array")
  }
  {
    path,
    rel,
    cols,
    bind,
    optional,
    raw_children,
    child_idx: 0,
    children: Array(
      capacity=bounded_cap(raw_children.length(), budget.rules_left),
    ),
  }
}

///|
/// Iterative `ShredRule` decoder (zero recursion; bounded by `MaxShredDepth`,
/// `MaxShredRules`, and `MaxShredExprs`).
fn decode_shred_rule_iter(
  root : Json,
  budget : ShredParseBudget,
) -> @latticelog.ShredRule raise McpToolError {
  let stack : Array[RuleDecodeFrame] = [parse_shred_rule_header(root, budget)]
  while stack.length() > 0 {
    let frame = stack[stack.length() - 1]
    if frame.child_idx < frame.raw_children.length() {
      let child_j = frame.raw_children[frame.child_idx]
      frame.child_idx += 1
      if stack.length() >= MaxShredDepth {
        raise ToolError("ShredRule nesting exceeds max depth \{MaxShredDepth}")
      }
      stack.push(parse_shred_rule_header(child_j, budget))
    } else {
      let f = stack.unsafe_pop()
      let rule = match f.rel {
        Some(rel_name) =>
          @latticelog.ShredRule::new(
            path=f.path[:],
            rel=rel_name,
            cols=f.cols[:],
            bind=f.bind[:],
            children=f.children[:],
            optional=f.optional,
          )
        None =>
          @latticelog.ShredRule::new(
            path=f.path[:],
            cols=f.cols[:],
            bind=f.bind[:],
            children=f.children[:],
            optional=f.optional,
          )
      }
      if stack.length() == 0 {
        return rule
      }
      stack[stack.length() - 1].children.push(rule)
    }
  }
  @latticelog.ShredRule::new()
}

///|
fn parse_shred_spec_max_depth(
  j : Json,
  field : String,
) -> Int32 raise McpToolError {
  let md = decode_strict_nonneg_int32_json(j, field)
  if md < 1 {
    raise ToolError("ShredSpec '\{field}' must be >= 1")
  }
  md
}

///|
fn decode_shred_spec(j : Json) -> @latticelog.ShredSpec raise McpToolError {
  let budget : ShredParseBudget = {
    rules_left: MaxShredRules,
    exprs_left: MaxShredExprs,
    val_nodes_left: Ref(MaxValueJsonNodes),
  }
  let (rules_json, max_depth) = match j {
    Array(arr) => (arr, DefaultShredDocMaxDepth)
    Object(m) => {
      check_strict_keys_mcp(m, ["rules", "maxDepth", "max_depth"], "ShredSpec")
      let rules_arr = match m.get("rules") {
        Some(Array(a)) => a
        _ => raise ToolError("ShredSpec object must contain array 'rules'")
      }
      let md_camel : Int32? = match m.get("maxDepth") {
        None | Some(Null) => None
        Some(v) => Some(parse_shred_spec_max_depth(v, "maxDepth"))
      }
      let md_snake : Int32? = match m.get("max_depth") {
        None | Some(Null) => None
        Some(v) => Some(parse_shred_spec_max_depth(v, "max_depth"))
      }
      let md = match (md_camel, md_snake) {
        (Some(a), Some(b)) =>
          if a == b {
            a
          } else {
            raise ToolError(
              "ShredSpec specifies conflicting 'maxDepth' (\{a}) and 'max_depth' (\{b})",
            )
          }
        (Some(a), None) => a
        (None, Some(b)) => b
        (None, None) => DefaultShredDocMaxDepth
      }
      (rules_arr, md)
    }
    _ =>
      raise ToolError(
        "shred_rules must be a ShredSpec object {rules, maxDepth?} or array of rules",
      )
  }
  let rules : Array[@latticelog.ShredRule] = Array(
    capacity=bounded_cap(rules_json.length(), budget.rules_left),
  )
  for r in rules_json {
    rules.push(decode_shred_rule_iter(r, budget))
  }
  @latticelog.ShredSpec::new(rules[:], max_depth~)
}


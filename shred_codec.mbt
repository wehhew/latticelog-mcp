///|
/// Safe JSON -> `@latticelog.ShredSpec` decoder with hard depth, rule, and fan-out limits.
/// Covers all `ShredStep` and `ShredExpr` variants in `wehhew/latticelog@0.2.2`:
/// - `ShredStep`: `Field`, `Index`, `EachElem`, `EachElemIndexed`, `EachEntry`
/// - `ShredExpr`: `SelfVal`, `Field`, `Path`, `Ctx`, `Const`, `Coalesce`

///|
const MaxShredDepth : Int32 = 32

///|
const MaxShredRules : Int32 = 128

///|
const MaxShredPathLen : Int32 = 32

///|
const MaxCoalesceLen : Int32 = 32

///|
fn decode_shred_step(j : Json) -> @latticelog.ShredStep raise McpToolError {
  match j {
    String(s) =>
      match s {
        "each_elem" | "EachElem" | "*" => EachElem
        "each_key" | "EachKey" =>
          raise ToolError(
            "Invalid ShredStep 'each_key'. Use {\"each_entry\": \"<bind>\"} (EachEntry) instead.",
          )
        _ =>
          raise ToolError(
            "Invalid string ShredStep '\{s}'. Use 'each_elem' or an object like {\"field\": \"...\"}.",
          )
      }
    Object(m) => {
      let tag = match j_get_str(m, "kind") {
        Some(k) => Some(k)
        None =>
          match j_get_str(m, "type") {
            Some(t) => Some(t)
            None => j_get_str(m, "step")
          }
      }
      match tag {
        Some("field") | Some("Field") => {
          let name = match j_get_str(m, "name") {
            Some(n) => n
            None =>
              match j_get_str(m, "field") {
                Some(n) => n
                None => raise ToolError("ShredStep 'field' requires string 'name'")
              }
          }
          Field(name)
        }
        Some("index") | Some("Index") => {
          let idx = match j_get_int32(m, "index") {
            Some(i) => i
            None => raise ToolError("ShredStep 'index' requires integer 'index'")
          }
          if idx < 0 {
            raise ToolError("ShredStep 'index' must be non-negative")
          }
          Index(idx)
        }
        Some("each_elem") | Some("EachElem") => EachElem
        Some("each_elem_indexed") | Some("EachElemIndexed") => {
          let bind = match j_get_str(m, "bind") {
            Some(b) => b
            None =>
              match j_get_str(m, "name") {
                Some(b) => b
                None =>
                  raise ToolError(
                    "ShredStep 'each_elem_indexed' requires string 'bind'",
                  )
              }
          }
          EachElemIndexed(bind)
        }
        Some("each_entry") | Some("EachEntry") => {
          let bind = match j_get_str(m, "bind") {
            Some(b) => b
            None =>
              match j_get_str(m, "name") {
                Some(b) => b
                None =>
                  raise ToolError("ShredStep 'each_entry' requires string 'bind'")
              }
          }
          EachEntry(bind)
        }
        Some("each_key") | Some("EachKey") =>
          raise ToolError(
            "Invalid ShredStep 'each_key'. Use 'each_entry' (EachEntry) instead.",
          )
        Some(other) => raise ToolError("Unknown ShredStep kind '\{other}'")
        None =>
          // Compact tagged object form
          if j_get_str(m, "field") is Some(name) {
            Field(name)
          } else if j_get_int32(m, "index") is Some(idx) {
            if idx < 0 {
              raise ToolError("ShredStep 'index' must be non-negative")
            }
            Index(idx)
          } else if m.get("each_elem") is Some(True) {
            EachElem
          } else if j_get_str(m, "each_elem_indexed") is Some(bind) {
            EachElemIndexed(bind)
          } else if j_get_str(m, "each_entry") is Some(bind) {
            EachEntry(bind)
          } else if m.get("each_key") is Some(_) {
            raise ToolError(
              "Invalid ShredStep 'each_key'. Use {\"each_entry\": \"<bind>\"} instead.",
            )
          } else {
            raise ToolError(
              "Unrecognized ShredStep object; expected field/index/each_elem/each_elem_indexed/each_entry",
            )
          }
      }
    }
    _ => raise ToolError("ShredStep must be a string or object")
  }
}

///|
fn decode_shred_expr(
  j : Json,
  depth : Int32,
) -> @latticelog.ShredExpr raise McpToolError {
  if depth > MaxShredDepth {
    raise ToolError("ShredExpr nesting exceeds max depth \{MaxShredDepth}")
  }
  match j {
    String(s) =>
      match s {
        "self" | "SelfVal" | "$self" => SelfVal
        _ =>
          raise ToolError(
            "Invalid string ShredExpr '\{s}'. Use 'self' or an object like {\"field\": \"...\"}.",
          )
      }
    Object(m) => {
      let tag = match j_get_str(m, "kind") {
        Some(k) => Some(k)
        None =>
          match j_get_str(m, "type") {
            Some(t) => Some(t)
            None => j_get_str(m, "expr")
          }
      }
      match tag {
        Some("self") | Some("SelfVal") => SelfVal
        Some("field") | Some("Field") => {
          let name = match j_get_str(m, "name") {
            Some(n) => n
            None =>
              match j_get_str(m, "field") {
                Some(n) => n
                None => raise ToolError("ShredExpr 'field' requires string 'name'")
              }
          }
          Field(name)
        }
        Some("path") | Some("Path") => {
          let raw = match j_get_arr(m, "segments") {
            Some(a) => a
            None =>
              match j_get_arr(m, "path") {
                Some(a) => a
                None =>
                  raise ToolError("ShredExpr 'path' requires string array 'segments'")
              }
          }
          if raw.length() > MaxShredPathLen {
            raise ToolError(
              "ShredExpr 'path' exceeds max length \{MaxShredPathLen}",
            )
          }
          let segs : Array[String] = []
          for it in raw {
            match it {
              String(s) => segs.push(s)
              _ => raise ToolError("ShredExpr 'path' entries must be strings")
            }
          }
          Path(segs)
        }
        Some("ctx") | Some("Ctx") => {
          let name = match j_get_str(m, "name") {
            Some(n) => n
            None =>
              match j_get_str(m, "ctx") {
                Some(n) => n
                None => raise ToolError("ShredExpr 'ctx' requires string 'name'")
              }
          }
          Ctx(name)
        }
        Some("const") | Some("Const") =>
          match m.get("value") {
            Some(v) => Const(json_to_value(v))
            None => raise ToolError("ShredExpr 'const' requires 'value'")
          }
        Some("coalesce") | Some("Coalesce") => {
          let raw = match j_get_arr(m, "exprs") {
            Some(a) => a
            None =>
              match j_get_arr(m, "coalesce") {
                Some(a) => a
                None =>
                  raise ToolError("ShredExpr 'coalesce' requires array 'exprs'")
              }
          }
          if raw.is_empty() || raw.length() > MaxCoalesceLen {
            raise ToolError(
              "ShredExpr 'coalesce' length must be between 1 and \{MaxCoalesceLen}",
            )
          }
          let exprs : Array[@latticelog.ShredExpr] = []
          for it in raw {
            exprs.push(decode_shred_expr(it, depth + 1))
          }
          Coalesce(exprs)
        }
        Some(other) => raise ToolError("Unknown ShredExpr kind '\{other}'")
        None =>
          // Compact tagged object form
          if m.get("self") is Some(True) {
            SelfVal
          } else if j_get_str(m, "field") is Some(name) {
            Field(name)
          } else if j_get_arr(m, "path") is Some(raw) {
            if raw.length() > MaxShredPathLen {
              raise ToolError(
                "ShredExpr 'path' exceeds max length \{MaxShredPathLen}",
              )
            }
            let segs : Array[String] = []
            for it in raw {
              match it {
                String(s) => segs.push(s)
                _ => raise ToolError("ShredExpr 'path' entries must be strings")
              }
            }
            Path(segs)
          } else if j_get_str(m, "ctx") is Some(name) {
            Ctx(name)
          } else if m.get("const") is Some(v) {
            Const(json_to_value(v))
          } else if j_get_arr(m, "coalesce") is Some(raw) {
            if raw.is_empty() || raw.length() > MaxCoalesceLen {
              raise ToolError(
                "ShredExpr 'coalesce' length must be between 1 and \{MaxCoalesceLen}",
              )
            }
            let exprs : Array[@latticelog.ShredExpr] = []
            for it in raw {
              exprs.push(decode_shred_expr(it, depth + 1))
            }
            Coalesce(exprs)
          } else {
            raise ToolError(
              "Unrecognized ShredExpr object; expected self/field/path/ctx/const/coalesce",
            )
          }
      }
    }
    _ => raise ToolError("ShredExpr must be a string or object")
  }
}

///|
fn decode_shred_rule(
  j : Json,
  depth : Int32,
  rule_count : Ref[Int32],
) -> @latticelog.ShredRule raise McpToolError {
  if depth > MaxShredDepth {
    raise ToolError("ShredRule nesting exceeds max depth \{MaxShredDepth}")
  }
  rule_count.val += 1
  if rule_count.val > MaxShredRules {
    raise ToolError("ShredSpec exceeds max rule count \{MaxShredRules}")
  }
  guard j is Object(m) else { raise ToolError("ShredRule must be an object") }
  let path : Array[@latticelog.ShredStep] = []
  match j_get_arr(m, "path") {
    Some(arr) => {
      if arr.length() > MaxShredPathLen {
        raise ToolError("ShredRule 'path' exceeds max length \{MaxShredPathLen}")
      }
      for it in arr {
        path.push(decode_shred_step(it))
      }
    }
    None =>
      if m.get("path") is Some(_) {
        raise ToolError("ShredRule 'path' must be an array")
      }
  }
  let rel = j_get_str(m, "rel")
  let cols : Array[@latticelog.ShredExpr] = []
  match j_get_arr(m, "cols") {
    Some(arr) =>
      for it in arr {
        cols.push(decode_shred_expr(it, depth + 1))
      }
    None =>
      if m.get("cols") is Some(_) {
        raise ToolError("ShredRule 'cols' must be an array")
      }
  }
  let bind : Array[(String, @latticelog.ShredExpr)] = []
  match m.get("bind") {
    Some(Object(bm)) =>
      for k, v in bm {
        bind.push((k, decode_shred_expr(v, depth + 1)))
      }
    Some(Array(ba)) =>
      for item in ba {
        match item {
          Array([String(k), expr_j]) =>
            bind.push((k, decode_shred_expr(expr_j, depth + 1)))
          Object(bm) =>
            match (j_get_str(bm, "name"), bm.get("expr")) {
              (Some(k), Some(expr_j)) =>
                bind.push((k, decode_shred_expr(expr_j, depth + 1)))
              _ =>
                raise ToolError(
                  "ShredRule 'bind' entry must be [name, expr] or {name, expr}",
                )
            }
          _ =>
            raise ToolError(
              "ShredRule 'bind' array entry must be [name, expr] or {name, expr}",
            )
        }
      }
    Some(_) => raise ToolError("ShredRule 'bind' must be an object or array")
    None => ()
  }
  let children : Array[@latticelog.ShredRule] = []
  match j_get_arr(m, "children") {
    Some(arr) =>
      for child in arr {
        children.push(decode_shred_rule(child, depth + 1, rule_count))
      }
    None =>
      if m.get("children") is Some(_) {
        raise ToolError("ShredRule 'children' must be an array")
      }
  }
  let optional = j_get_bool(m, "optional").unwrap_or(false)
  match rel {
    Some(rel_name) =>
      @latticelog.ShredRule::new(
        path=path[:],
        rel=rel_name,
        cols=cols[:],
        bind=bind[:],
        children=children[:],
        optional~,
      )
    None =>
      @latticelog.ShredRule::new(
        path=path[:],
        cols=cols[:],
        bind=bind[:],
        children=children[:],
        optional~,
      )
  }
}

///|
fn decode_shred_spec(j : Json) -> @latticelog.ShredSpec raise McpToolError {
  let rule_count : Ref[Int32] = Ref(0)
  let (rules_json, max_depth_raw) = match j {
    Array(arr) => (arr, MaxShredDepth)
    Object(m) => {
      let rules_arr = match j_get_arr(m, "rules") {
        Some(a) => a
        None => raise ToolError("ShredSpec object must contain array 'rules'")
      }
      let md = j_get_int32(m, "max_depth").unwrap_or(MaxShredDepth)
      (rules_arr, md)
    }
    _ => raise ToolError("shred_rules must be an array of rules or {rules, max_depth}")
  }
  let max_depth = clamp_int32(max_depth_raw, 1, MaxShredDepth)
  let rules : Array[@latticelog.ShredRule] = []
  for r in rules_json {
    rules.push(decode_shred_rule(r, 1, rule_count))
  }
  @latticelog.ShredSpec::new(rules[:], max_depth~)
}

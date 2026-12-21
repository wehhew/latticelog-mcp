///|
/// Pure JSON helpers for `wehhew/latticelog_mcp`. Zero external dependencies.

///|
fn j_obj(pairs : Array[(String, Json)]) -> Json {
  let m : Map[String, Json] = Map([])
  for p in pairs {
    m[p.0] = p.1
  }
  Json::object(m)
}

///|
fn j_str(s : String) -> Json {
  Json::string(s)
}

///|
fn j_bool(b : Bool) -> Json {
  Json::boolean(b)
}

///|
fn j_int(n : Int32) -> Json {
  Json::number(n.to_double())
}

///|
fn j_int64(n : Int64) -> Json {
  Json::number(n.to_double())
}

///|
fn j_arr(items : Array[Json]) -> Json {
  Json::array(items)
}

///|
fn round2(v : Double) -> Double {
  (v * 100.0).round() / 100.0
}

///|
fn j_get_str(m : Map[String, Json], key : String) -> String? {
  match m.get(key) {
    Some(String(s)) => Some(s)
    _ => None
  }
}

///|
fn j_get_bool(m : Map[String, Json], key : String) -> Bool? {
  match m.get(key) {
    Some(True) => Some(true)
    Some(False) => Some(false)
    _ => None
  }
}

///|
fn j_get_obj(m : Map[String, Json], key : String) -> Map[String, Json]? {
  match m.get(key) {
    Some(Object(o)) => Some(o)
    _ => None
  }
}

///|
fn j_get_arr(m : Map[String, Json], key : String) -> Array[Json]? {
  match m.get(key) {
    Some(Array(a)) => Some(a)
    _ => None
  }
}

///|
fn j_get_int32(m : Map[String, Json], key : String) -> Int32? {
  match m.get(key) {
    Some(Number(n, ..)) =>
      if n.is_nan() || n.is_inf() {
        None
      } else {
        Some(n.to_int())
      }
    _ => None
  }
}

///|
fn clamp_int32(v : Int32, lo : Int32, hi : Int32) -> Int32 {
  if v < lo {
    lo
  } else if v > hi {
    hi
  } else {
    v
  }
}

///|
fn value_to_json(v : @latticelog.Value) -> Json {
  match v {
    Int(i) => Json::number(i.to_double())
    Float(f) =>
      if f.is_nan() || f.is_inf() {
        Json::string(f.to_string())
      } else {
        Json::number(f)
      }
    Bool(b) => Json::boolean(b)
    Str(s) => Json::string(s)
    Set(items) => Json::array(items.map(value_to_json))
    IntervalEmpty => j_obj([("interval", j_str("empty"))])
    Interval(lo~, hi~) =>
      j_obj([
        (
          "lo",
          match lo {
            Some(x) => j_int64(x)
            None => Json::null()
          },
        ),
        (
          "hi",
          match hi {
            Some(x) => j_int64(x)
            None => Json::null()
          },
        ),
      ])
    Top => j_str("<top>")
    Custom(tag~, ..) => j_obj([("custom_tag", j_int(tag))])
  }
}

///|
fn json_to_value(j : Json) -> @latticelog.Value raise McpToolError {
  match j {
    True => Bool(true)
    False => Bool(false)
    String(s) => Str(s)
    Number(n, repr~) => {
      if n.is_nan() || n.is_inf() {
        raise ToolError("Non-finite number is not a valid Datalog Value")
      }
      match repr {
        Some(r) =>
          if r.contains(".") || r.contains("e") || r.contains("E") {
            Float(n)
          } else {
            Int(n.to_int64())
          }
        None =>
          if n.floor() == n && n >= -9007199254740991.0 && n <= 9007199254740991.0 {
            Int(n.to_int64())
          } else {
            Float(n)
          }
      }
    }
    Array(items) => {
      let vals : Array[@latticelog.Value] = []
      for it in items {
        vals.push(json_to_value(it))
      }
      Set(vals)
    }
    Object(m) =>
      if m.get("int") is Some(Number(n, ..)) {
        Int(n.to_int64())
      } else if m.get("int") is Some(String(s)) {
        let v = parse_i64_strict(s) catch {
          _ => raise ToolError("Invalid int string: \{s}")
        }
        Int(v)
      } else if m.get("float") is Some(Number(n, ..)) {
        Float(n)
      } else if m.get("bool") is Some(True) {
        Bool(true)
      } else if m.get("bool") is Some(False) {
        Bool(false)
      } else if m.get("str") is Some(String(s)) {
        Str(s)
      } else {
        raise ToolError(
          "Unsupported object Value in JSON (expected primitive or {int|float|bool|str})",
        )
      }
    Null => raise ToolError("JSON null is not a valid Datalog Value")
  }
}

///|
suberror ParseI64Err {
  InvalidI64
}

///|
fn parse_i64_strict(s : String) -> Int64 raise ParseI64Err {
  let trimmed = s.trim().to_owned()
  if trimmed.is_empty() {
    raise InvalidI64
  }
  let chars = trimmed.to_array()
  let mut idx = 0
  let mut neg = false
  if chars[0] == '-' {
    neg = true
    idx = 1
  } else if chars[0] == '+' {
    idx = 1
  }
  if idx >= chars.length() {
    raise InvalidI64
  }
  let mut acc : Int64 = 0L
  for i = idx; i < chars.length(); i = i + 1 {
    let c = chars[i]
    if c < '0' || c > '9' {
      raise InvalidI64
    }
    let digit = (c.to_int() - '0'.to_int()).to_int64()
    acc = acc * 10L + digit
  }
  if neg { -acc } else { acc }
}

///|
fn col_type_name(t : @latticelog.ColType) -> String {
  match t {
    Int => "Int"
    Float => "Float"
    Bool => "Bool"
    Str => "Str"
    Set => "Set"
    Interval => "Interval"
    Any => "Any"
    @latticelog.ColType::.. => "Unknown"
  }
}

///|
fn lattice_kind_name(k : @latticelog.LatticeKind) -> String {
  match k {
    MinInt => "Min<Int>"
    MaxInt => "Max<Int>"
    MinFloat => "Min<Float>"
    MaxFloat => "Max<Float>"
    BoolOr => "BoolOr"
    BoolAnd => "BoolAnd"
    SetUnion => "SetUnion"
    Flat(t) => "Flat<\{col_type_name(t)}>"
    Interval => "Interval"
    Custom(n) => "Custom<\{n}>"
    @latticelog.LatticeKind::.. => "Custom"
  }
}

///|
fn tuple_to_json_array(tuple : ArrayView[@latticelog.Value]) -> Json {
  let out : Array[Json] = []
  for v in tuple {
    out.push(value_to_json(v))
  }
  j_arr(out)
}

///|
fn tuple_to_key_string(tuple : ArrayView[@latticelog.Value]) -> String {
  tuple_to_json_array(tuple).stringify()
}

///|
fn row_obj_for_schema(
  schema : @latticelog.RelSchema,
  arr : Array[Json],
  keys_only~ : Bool = false,
) -> Json raise McpToolError {
  let expected = if keys_only {
    schema.key_cols.length()
  } else {
    schema.key_cols.length() + (if schema.lattice is Some(_) { 1 } else { 0 })
  }
  if arr.length() != expected {
    let kind = if keys_only { "key" } else { "row" }
    raise ToolError(
      "Relation '\{schema.name}' expects \{expected} positional \{kind} column(s), got \{arr.length()}",
    )
  }
  let m : Map[String, Json] = Map([])
  for i = 0; i < schema.key_cols.length(); i = i + 1 {
    m[schema.key_cols[i].0] = arr[i]
  }
  if !keys_only {
    match schema.lattice {
      Some((lat_name, _)) => m[lat_name] = arr[schema.key_cols.length()]
      None => ()
    }
  }
  Json::object(m)
}

///|
fn find_schema(
  plan : @latticelog.PlanSummary,
  rel_name : String,
) -> @latticelog.RelSchema? {
  for s in plan.relations {
    if s.name == rel_name {
      return Some(s)
    }
  }
  None
}

///|
fn plan_relations_json(plan : @latticelog.PlanSummary) -> Json {
  let out : Array[Json] = []
  for rel in plan.relations {
    let keys : Array[Json] = []
    for col in rel.key_cols {
      keys.push(j_obj([("name", j_str(col.0)), ("type", j_str(col_type_name(col.1)))]))
    }
    let lat_json = match rel.lattice {
      Some((lname, lkind)) =>
        j_obj([("name", j_str(lname)), ("kind", j_str(lattice_kind_name(lkind)))])
      None => Json::null()
    }
    out.push(
      j_obj([
        ("name", j_str(rel.name)),
        ("key_cols", j_arr(keys)),
        ("lattice", lat_json),
      ]),
    )
  }
  j_arr(out)
}

///|
suberror McpToolError {
  ToolError(String)
}

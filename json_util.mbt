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
const MaxSafeJsonInt : Int64 = 9_007_199_254_740_991L

///|
const MinSafeJsonInt : Int64 = -9_007_199_254_740_991L

///|
const MaxSafeJsonF64 : Double = 9007199254740991.0

///|
const MinSafeJsonF64 : Double = -9007199254740991.0

///|
const MaxValueJsonDepth : Int32 = 64

///|
const MaxValueJsonNodes : Int32 = 65_536

///|
fn j_int64(n : Int64) -> Json {
  if n >= MinSafeJsonInt && n <= MaxSafeJsonInt {
    Json::number(n.to_double())
  } else {
    Json::string(n.to_string())
  }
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
fn truncate_err_excerpt(s : String, max_units : Int32) -> String {
  if s.length() <= max_units {
    return s
  }
  let mut end = max_units
  if end > 0 && end < s.length() {
    let prev = s.unsafe_get(end - 1)
    if prev >= 0xD800 && prev <= 0xDBFF {
      end -= 1
    }
  }
  s.clamped_view(start=0, end~).to_owned() + "..."
}

///|
fn raw_has_frac_or_exp(raw : String) -> Bool {
  for i = 0; i < raw.length(); i = i + 1 {
    let c = raw.unsafe_get(i)
    if c == '.' || c == 'e' || c == 'E' {
      return true
    }
  }
  false
}

///|
fn canon_finite_float(d : Double, ctx : String) -> Double raise McpToolError {
  if d.is_nan() || d.is_inf() {
    raise ToolError("Non-finite Float value rejected for \{ctx}")
  }
  if d == 0.0 {
    0.0
  } else {
    d
  }
}

///|
fn hex_nibble(n : Int32) -> Char {
  if n < 10 {
    (48 + n).unsafe_to_char()
  } else {
    (87 + n).unsafe_to_char()
  }
}

///|
fn bytes_to_lower_hex(bs : Bytes) -> String {
  let buf = StringBuilder(capacity=bs.length() * 2)
  for i = 0; i < bs.length(); i = i + 1 {
    let b = bs[i].to_int()
    buf.write_char(hex_nibble((b >> 4) & 0xF))
    buf.write_char(hex_nibble(b & 0xF))
  }
  buf.to_string()
}

///|
fn hex_char_val(u : UInt16) -> Int32? {
  if u >= '0' && u <= '9' {
    Some(u.to_int() - 48)
  } else if u >= 'a' && u <= 'f' {
    Some(u.to_int() - 87)
  } else if u >= 'A' && u <= 'F' {
    Some(u.to_int() - 55)
  } else {
    None
  }
}

///|
fn parse_hex_bytes(s : String) -> Bytes raise McpToolError {
  let n = s.length()
  if (n & 1) != 0 {
    raise ToolError("$custom payload hex string must have even length")
  }
  let half = n / 2
  let arr : FixedArray[Byte] = FixedArray::make(half, b'\x00')
  for i = 0; i < half; i = i + 1 {
    match
      (hex_char_val(s.unsafe_get(i * 2)), hex_char_val(s.unsafe_get(i * 2 + 1))) {
      (Some(hi), Some(lo)) => arr.unsafe_set(i, ((hi << 4) | lo).to_byte())
      _ => raise ToolError("Invalid hex character in $custom payload")
    }
  }
  Bytes::from_array(arr[:])
}

///|
fn check_strict_keys_mcp(
  m : Map[String, Json],
  allowed : Array[String],
  subject : String,
) -> Unit raise McpToolError {
  let mut min_bad : String? = None
  m.each((k, _) => {
    if !allowed.contains(k) {
      match min_bad {
        None => min_bad = Some(k)
        Some(cur) =>
          if k.lexical_compare(cur) < 0 {
            min_bad = Some(k)
          }
      }
    }
  })
  if min_bad is Some(bk) {
    raise ToolError("Unknown JSON key '\{bk}' in \{subject}")
  }
}

///|
/// Exact RFC 8259 decimal-with-exponent integer parser into `Int64`.
fn parse_rfc8259_exact_i64(raw : String) -> Int64 raise McpToolError {
  let n = raw.length()
  if n == 0 {
    raise ToolError("Empty JSON number representation")
  }
  let mut i = 0
  let mut neg = false
  if raw.unsafe_get(i) == '-' {
    neg = true
    i += 1
  }
  if i >= n {
    raise ToolError("Malformed JSON number '\{truncate_err_excerpt(raw, 64)}'")
  }
  let int_start = i
  let first_d = raw.unsafe_get(i)
  if first_d == '0' {
    i += 1
  } else if first_d >= '1' && first_d <= '9' {
    i += 1
    while i < n && raw.unsafe_get(i) >= '0' && raw.unsafe_get(i) <= '9' {
      i += 1
    }
  } else {
    raise ToolError("Malformed JSON number '\{truncate_err_excerpt(raw, 64)}'")
  }
  let int_end = i
  let mut frac_start = i
  let mut frac_end = i
  if i < n && raw.unsafe_get(i) == '.' {
    i += 1
    frac_start = i
    while i < n && raw.unsafe_get(i) >= '0' && raw.unsafe_get(i) <= '9' {
      i += 1
    }
    frac_end = i
    if frac_end == frac_start {
      raise ToolError("Malformed JSON number '\{truncate_err_excerpt(raw, 64)}'")
    }
  }
  let mut exp_val = 0L
  let mut exp_clamped_pos = false
  let mut exp_clamped_neg = false
  if i < n && (raw.unsafe_get(i) == 'e' || raw.unsafe_get(i) == 'E') {
    i += 1
    let mut exp_neg = false
    if i < n && (raw.unsafe_get(i) == '+' || raw.unsafe_get(i) == '-') {
      exp_neg = raw.unsafe_get(i) == '-'
      i += 1
    }
    let exp_start = i
    let mut mag = 0L
    while i < n && raw.unsafe_get(i) >= '0' && raw.unsafe_get(i) <= '9' {
      let d = (raw.unsafe_get(i).to_int() - 48).to_int64()
      if mag <= 1_000_000L {
        mag = mag * 10L + d
      }
      i += 1
    }
    if i == exp_start {
      raise ToolError("Malformed JSON number '\{truncate_err_excerpt(raw, 64)}'")
    }
    if mag > 1_000_000L {
      if exp_neg {
        exp_clamped_neg = true
      } else {
        exp_clamped_pos = true
      }
    } else {
      exp_val = if exp_neg { -mag } else { mag }
    }
  }
  if i != n {
    raise ToolError("Malformed JSON number '\{truncate_err_excerpt(raw, 64)}'")
  }
  let digits : Array[Int64] = []
  let mut started = false
  let mut trailing_zeros = 0L
  let push_range = fn(lo : Int32, hi : Int32) -> Unit raise McpToolError {
    for p = lo; p < hi; p = p + 1 {
      let d = (raw.unsafe_get(p).to_int() - 48).to_int64()
      if !started {
        if d != 0L {
          started = true
          digits.push(d)
        }
      } else if d == 0L {
        trailing_zeros += 1L
      } else {
        if digits.length().to_int64() + trailing_zeros + 1L > 19L {
          raise ToolError(
            "JSON number '\{truncate_err_excerpt(raw, 64)}' overflows Int64 range",
          )
        }
        for _z = 0L; _z < trailing_zeros; _z = _z + 1L {
          digits.push(0L)
        }
        trailing_zeros = 0L
        digits.push(d)
      }
    }
  }
  push_range(int_start, int_end)
  let frac_len = (frac_end - frac_start).to_int64()
  push_range(frac_start, frac_end)
  if digits.length() == 0 {
    return 0L
  }
  if exp_clamped_neg || exp_clamped_pos {
    raise ToolError(
      "JSON number '\{truncate_err_excerpt(raw, 64)}' is not an exact Int64",
    )
  }
  let eff_exp = exp_val - frac_len + trailing_zeros
  if eff_exp < 0L {
    raise ToolError(
      "JSON number '\{truncate_err_excerpt(raw, 64)}' has fractional digits and cannot decode losslessly to Int64",
    )
  }
  let total_digits = digits.length().to_int64() + eff_exp
  if total_digits > 19L {
    raise ToolError(
      "JSON number '\{truncate_err_excerpt(raw, 64)}' overflows Int64 range",
    )
  }
  let min_div_10 = -922_337_203_685_477_580L
  let mut acc = 0L
  for d in digits {
    if acc < min_div_10 || (acc == min_div_10 && d > 8L) {
      raise ToolError(
        "JSON number '\{truncate_err_excerpt(raw, 64)}' overflows Int64 range",
      )
    }
    acc = acc * 10L - d
  }
  for _z = 0L; _z < eff_exp; _z = _z + 1L {
    if acc < min_div_10 {
      raise ToolError(
        "JSON number '\{truncate_err_excerpt(raw, 64)}' overflows Int64 range",
      )
    }
    acc = acc * 10L
  }
  if neg {
    acc
  } else if acc == -9_223_372_036_854_775_808L {
    raise ToolError(
      "JSON number '\{truncate_err_excerpt(raw, 64)}' overflows Int64::MAX_VALUE",
    )
  } else {
    -acc
  }
}

///|
suberror ParseI64Err {
  InvalidI64
}

///|
/// Strict base-10 signed integer string parser (`^-?[0-9]+$`) with exact
/// `INT64_MIN`..`INT64_MAX` overflow detection.
fn parse_i64_strict(s : String) -> Int64 raise ParseI64Err {
  let n = s.length()
  if n == 0 {
    raise InvalidI64
  }
  let mut i = 0
  let mut neg = false
  if s.unsafe_get(0) == '-' {
    neg = true
    i = 1
  }
  if i >= n {
    raise InvalidI64
  }
  let min_div_10 = -922_337_203_685_477_580L
  let mut acc : Int64 = 0L
  for p = i; p < n; p = p + 1 {
    let c = s.unsafe_get(p)
    if c < '0' || c > '9' {
      raise InvalidI64
    }
    let d = (c.to_int() - 48).to_int64()
    if acc < min_div_10 || (acc == min_div_10 && d > 8L) {
      raise InvalidI64
    }
    acc = acc * 10L - d
  }
  if neg {
    acc
  } else if acc == -9_223_372_036_854_775_808L {
    raise InvalidI64
  } else {
    -acc
  }
}

///|
fn bounded_cap(requested : Int32, budget : Int32) -> Int32 {
  if requested <= 0 || budget <= 0 {
    0
  } else if requested > budget {
    budget
  } else {
    requested
  }
}

///|
/// Replaces unpaired UTF-16 surrogates with `U+FFFD` so JSON output is strictly valid UTF-8.
/// Zero-allocation fast path when no lone surrogates exist.
fn sanitize_json_str(s : String) -> String {
  let n = s.length()
  let mut i = 0
  let mut first_bad = -1
  while i < n {
    let u = s.unsafe_get(i)
    if u >= 0xD800 && u <= 0xDBFF {
      if i + 1 < n {
        let low = s.unsafe_get(i + 1)
        if low >= 0xDC00 && low <= 0xDFFF {
          i += 2
          continue
        }
      }
      first_bad = i
      break
    } else if u >= 0xDC00 && u <= 0xDFFF {
      first_bad = i
      break
    }
    i += 1
  }
  if first_bad < 0 {
    return s
  }
  let buf = StringBuilder(capacity=n)
  let mut run_start = 0
  i = first_bad
  while i < n {
    let u = s.unsafe_get(i)
    if u >= 0xD800 && u <= 0xDBFF {
      if i + 1 < n {
        let low = s.unsafe_get(i + 1)
        if low >= 0xDC00 && low <= 0xDFFF {
          i += 2
          continue
        }
      }
      if i > run_start {
        buf.write_view(s.unsafe_view(start=run_start, end=i))
      }
      buf.write_char('\u{FFFD}')
      i += 1
      run_start = i
    } else if u >= 0xDC00 && u <= 0xDFFF {
      if i > run_start {
        buf.write_view(s.unsafe_view(start=run_start, end=i))
      }
      buf.write_char('\u{FFFD}')
      i += 1
      run_start = i
    } else {
      i += 1
    }
  }
  if run_start < n {
    buf.write_view(s.unsafe_view(start=run_start, end=n))
  }
  buf.to_string()
}

///|
fn decode_exact_int64_json(
  j : Json,
  allow_str~ : Bool,
  ctx : String,
) -> Int64 raise McpToolError {
  match j {
    Number(_, repr=Some(raw)) => parse_rfc8259_exact_i64(raw)
    Number(d, repr=None) => {
      let cf = canon_finite_float(d, ctx)
      if cf < MinSafeJsonF64 || cf > MaxSafeJsonF64 {
        raise ToolError(
          "JSON number \{cf} for \{ctx} is outside safe integer range ±(2^53 - 1) without raw representation",
        )
      }
      if cf != cf.trunc() {
        raise ToolError("Non-integer JSON number \{cf} for \{ctx}")
      }
      cf.to_int64()
    }
    String(s) if allow_str =>
      parse_i64_strict(s) catch {
        _ =>
          raise ToolError(
            "Invalid or out-of-range Int64 string '\{truncate_err_excerpt(s, 64)}' for \{ctx}",
          )
      }
    _ => raise ToolError("Expected exact Int64 value for \{ctx}")
  }
}

///|
fn decode_strict_nonneg_int32_json(
  j : Json,
  field : String,
) -> Int32 raise McpToolError {
  match j {
    Number(d, repr~) => {
      match repr {
        Some(raw) => {
          if raw_has_frac_or_exp(raw) {
            raise ToolError("Field '\{field}' must be an exact Int32 integer")
          }
          let v = parse_rfc8259_exact_i64(raw)
          if v < 0L || v > 2_147_483_647L {
            raise ToolError("Field '\{field}' out of non-negative Int32 range")
          }
          v.to_int()
        }
        None => {
          let cf = canon_finite_float(d, field)
          if cf < 0.0 || cf != cf.trunc() || cf > 2147483647.0 {
            raise ToolError("Field '\{field}' out of non-negative Int32 range")
          }
          cf.to_int()
        }
      }
    }
    _ => raise ToolError("Field '\{field}' must be an Int32 integer")
  }
}

///|
priv struct ValueEncodeFrame {
  items : Array[@latticelog.Value]
  mut idx : Int32
  out : Array[Json]
}

///|
fn encode_float_json_mcp(f : Double) -> Json {
  if f.is_nan() || f.is_inf() {
    Json::string(f.to_string())
  } else {
    let c = if f == 0.0 { 0.0 } else { f }
    if c == 0.0 {
      Json::number(0.0, repr="0.0")
    } else if c == c.trunc() {
      let s = c.to_string()
      let r = if raw_has_frac_or_exp(s) { s } else { s + ".0" }
      Json::number(c, repr=r)
    } else {
      Json::number(c)
    }
  }
}

///|
fn encode_scalar_value_json(v : @latticelog.Value) -> Json? {
  match v {
    Int(i) => Some(j_int64(i))
    Float(f) => Some(encode_float_json_mcp(f))
    Bool(b) => Some(Json::boolean(b))
    Str(s) => Some(Json::string(sanitize_json_str(s)))
    Set(_) => None
    IntervalEmpty => Some(j_obj([("$interval", j_str("empty"))]))
    Interval(lo~, hi~) =>
      Some(
        j_obj([
          (
            "$interval",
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
            ]),
          ),
        ]),
      )
    Top => Some(j_obj([("$top", j_bool(true))]))
    Custom(tag~, payload~) =>
      Some(
        j_obj([
          ("$custom", j_int(tag)),
          ("payload", j_str(bytes_to_lower_hex(payload))),
        ]),
      )
  }
}

///|
fn value_to_json(v : @latticelog.Value) -> Json {
  match encode_scalar_value_json(v) {
    Some(j) => j
    None =>
      match v {
        Set(root_items) => {
          let stack : Array[ValueEncodeFrame] = [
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
              match encode_scalar_value_json(item) {
                Some(j) => frame.out.push(j)
                None =>
                  match item {
                    Set(sub) =>
                      stack.push({
                        items: sub,
                        idx: 0,
                        out: Array(capacity=sub.length()),
                      })
                    _ => ()
                  }
              }
            } else {
              let finished = stack.unsafe_pop()
              let encoded = Json::array(finished.out)
              if stack.length() == 0 {
                return encoded
              }
              stack[stack.length() - 1].out.push(encoded)
            }
          }
          Json::array([])
        }
        _ => Json::null()
      }
  }
}

///|
priv struct SetDecodeFrame {
  items : Array[Json]
  mut idx : Int32
  out : Array[@latticelog.Value]
}

///|
fn decode_scalar_json_to_value(
  j : Json,
) -> (@latticelog.Value?, Array[Json]?) raise McpToolError {
  match j {
    True => (Some(Bool(true)), None)
    False => (Some(Bool(false)), None)
    String(s) => (Some(Str(s)), None)
    Number(n, repr~) =>
      match repr {
        Some(raw) =>
          if raw_has_frac_or_exp(raw) {
            (Some(Float(canon_finite_float(n, "Datalog Value"))), None)
          } else {
            (Some(Int(parse_rfc8259_exact_i64(raw))), None)
          }
        None => {
          let cf = canon_finite_float(n, "Datalog Value")
          if cf == cf.trunc() {
            if cf < MinSafeJsonF64 || cf > MaxSafeJsonF64 {
              raise ToolError(
                "JSON number \{cf} outside safe integer range ±(2^53 - 1) without raw representation",
              )
            }
            (Some(Int(cf.to_int64())), None)
          } else {
            (Some(Float(cf)), None)
          }
        }
      }
    Array(items) => (None, Some(items))
    Object(m) =>
      if m.contains("$top") {
        if m.length() == 1 && m.get("$top") is Some(True) {
          (Some(Top), None)
        } else {
          raise ToolError("Invalid $top sentinel: expected {\"$top\": true}")
        }
      } else if m.contains("$interval") {
        if m.length() != 1 {
          raise ToolError(
            "Invalid $interval sentinel: unexpected extra keys alongside '$interval'",
          )
        }
        match m.get("$interval") {
          Some(String(s)) if s == "empty" => (Some(IntervalEmpty), None)
          Some(Object(inner)) if inner.length() == 2 =>
            match (inner.get("lo"), inner.get("hi")) {
              (Some(lo_j), Some(hi_j)) => {
                let lo : Int64? = match lo_j {
                  Null => None
                  other =>
                    Some(
                      decode_exact_int64_json(
                        other,
                        allow_str=true,
                        "$interval.lo",
                      ),
                    )
                }
                let hi : Int64? = match hi_j {
                  Null => None
                  other =>
                    Some(
                      decode_exact_int64_json(
                        other,
                        allow_str=true,
                        "$interval.hi",
                      ),
                    )
                }
                match (lo, hi) {
                  (Some(a), Some(b)) if a > b => (Some(IntervalEmpty), None)
                  _ => (Some(Interval(lo~, hi~)), None)
                }
              }
              _ =>
                raise ToolError(
                  "Invalid $interval object: expected exact 'lo' and 'hi' keys",
                )
            }
          _ =>
            raise ToolError(
              "Invalid $interval sentinel: expected {\"$interval\": \"empty\"} or {\"$interval\": {\"lo\": int|null, \"hi\": int|null}}",
            )
        }
      } else if m.contains("$custom") {
        if m.length() != 2 {
          raise ToolError(
            "Invalid $custom sentinel: expected exact keys '$custom' and 'payload'",
          )
        }
        match (m.get("$custom"), m.get("payload")) {
          (Some(tag_j), Some(String(hex))) => {
            let tag64 = decode_exact_int64_json(
              tag_j,
              allow_str=true,
              "$custom",
            )
            if tag64 < -2_147_483_648L || tag64 > 2_147_483_647L {
              raise ToolError("$custom tag \{tag64} out of Int32 range")
            }
            let payload = parse_hex_bytes(hex)
            (Some(Custom(tag=tag64.to_int(), payload~)), None)
          }
          _ =>
            raise ToolError(
              "Invalid $custom sentinel: expected {\"$custom\": Int32, \"payload\": \"<hex>\"}",
            )
        }
      } else if m.contains("int") {
        if m.length() != 1 {
          raise ToolError("Tagged {int} value must not contain extra keys")
        }
        match m.get("int") {
          Some(v) =>
            (Some(Int(decode_exact_int64_json(v, allow_str=true, "int"))), None)
          None => raise ToolError("Tagged {int} value requires integer or string")
        }
      } else if m.contains("float") {
        if m.length() != 1 {
          raise ToolError("Tagged {float} value must not contain extra keys")
        }
        match m.get("float") {
          Some(Number(n, ..)) => (Some(Float(canon_finite_float(n, "float"))), None)
          _ => raise ToolError("Tagged {float} value requires a finite JSON number")
        }
      } else if m.contains("bool") {
        if m.length() != 1 {
          raise ToolError("Tagged {bool} value must not contain extra keys")
        }
        match m.get("bool") {
          Some(True) => (Some(Bool(true)), None)
          Some(False) => (Some(Bool(false)), None)
          _ => raise ToolError("Tagged {bool} value requires a boolean")
        }
      } else if m.contains("str") {
        if m.length() != 1 {
          raise ToolError("Tagged {str} value must not contain extra keys")
        }
        match m.get("str") {
          Some(String(s)) => (Some(Str(s)), None)
          _ => raise ToolError("Tagged {str} value requires a string")
        }
      } else {
        raise ToolError(
          "Unsupported object Value in JSON (expected primitive, canonical $interval/$top/$custom sentinel, or {int|float|bool|str})",
        )
      }
    Null => raise ToolError("JSON null is not a valid Datalog Value")
  }
}

///|
fn json_to_value_bounded(
  j : Json,
  nodes_left : Ref[Int32],
) -> @latticelog.Value raise McpToolError {
  if nodes_left.val <= 0 {
    raise ToolError(
      "JSON Value exceeds max node budget \{MaxValueJsonNodes}",
    )
  }
  nodes_left.val -= 1
  match decode_scalar_json_to_value(j) {
    (Some(v), _) => v
    (_, Some(root_items)) => {
      let stack : Array[SetDecodeFrame] = [
        {
          items: root_items,
          idx: 0,
          out: Array(capacity=bounded_cap(root_items.length(), nodes_left.val)),
        },
      ]
      while stack.length() > 0 {
        let frame = stack[stack.length() - 1]
        if frame.idx < frame.items.length() {
          if nodes_left.val <= 0 {
            raise ToolError(
              "JSON Value Set exceeds max node budget \{MaxValueJsonNodes}",
            )
          }
          nodes_left.val -= 1
          let it = frame.items[frame.idx]
          frame.idx += 1
          match decode_scalar_json_to_value(it) {
            (Some(v), _) => frame.out.push(v)
            (_, Some(sub_items)) => {
              if stack.length() >= MaxValueJsonDepth {
                raise ToolError(
                  "JSON Value Set nesting exceeds max depth \{MaxValueJsonDepth}",
                )
              }
              stack.push({
                items: sub_items,
                idx: 0,
                out: Array(
                  capacity=bounded_cap(sub_items.length(), nodes_left.val),
                ),
              })
            }
            _ => ()
          }
        } else {
          let finished = stack.unsafe_pop()
          let v : @latticelog.Value = Set(finished.out)
          if stack.length() == 0 {
            return v
          }
          stack[stack.length() - 1].out.push(v)
        }
      }
      Set([])
    }
    _ => raise ToolError("Unreachable JSON Value state")
  }
}

///|
fn json_to_value(j : Json) -> @latticelog.Value raise McpToolError {
  let nodes_left : Ref[Int32] = Ref(MaxValueJsonNodes)
  json_to_value_bounded(j, nodes_left)
}

///|
fn schema_col_type_at(
  schema : @latticelog.RelSchema,
  idx : Int32,
) -> @latticelog.ColType? {
  if idx < 0 {
    return None
  }
  if idx < schema.key_cols.length() {
    return Some(schema.key_cols[idx].1)
  }
  if idx == schema.key_cols.length() {
    match schema.lattice {
      Some((_, MinInt)) | Some((_, MaxInt)) | Some((_, Flat(Int))) =>
        return Some(Int)
      Some((_, MinFloat)) | Some((_, MaxFloat)) | Some((_, Flat(Float))) =>
        return Some(Float)
      Some((_, BoolOr)) | Some((_, BoolAnd)) | Some((_, Flat(Bool))) =>
        return Some(Bool)
      Some((_, Flat(Str))) => return Some(Str)
      Some((_, SetUnion)) | Some((_, Flat(Set))) => return Some(Set)
      Some((_, Interval)) | Some((_, Flat(Interval))) => return Some(Interval)
      Some((_, Flat(Any))) | Some((_, Custom(_))) => return Some(Any)
      _ => return None
    }
  }
  None
}

///|
fn decode_strict_float_col(j : Json) -> Double raise McpToolError {
  match j {
    Number(d, repr=Some(raw)) => {
      let cf = canon_finite_float(d, "Float column")
      if !raw_has_frac_or_exp(raw) {
        let i = parse_rfc8259_exact_i64(raw)
        if i < MinSafeJsonInt || i > MaxSafeJsonInt {
          raise ToolError(
            "Exact integer '\{truncate_err_excerpt(raw, 64)}' exceeds IEEE-754 safe precision ±(2^53 - 1) for Float column",
          )
        }
      }
      cf
    }
    Number(d, repr=None) => canon_finite_float(d, "Float column")
    _ => raise ToolError("Expected finite Float JSON number")
  }
}

///|
fn json_to_value_for_col(
  j : Json,
  col_type : @latticelog.ColType?,
) -> @latticelog.Value raise McpToolError {
  match (col_type, j) {
    (Some(Int), Number(_, ..)) =>
      Int(decode_exact_int64_json(j, allow_str=false, "Int column"))
    (Some(Int), String(s)) => {
      let v = parse_i64_strict(s) catch {
        _ =>
          raise ToolError(
            "Invalid or out-of-range Int64 string '\{truncate_err_excerpt(s, 64)}' for Int column",
          )
      }
      Int(v)
    }
    (Some(Float), Number(_, ..)) => Float(decode_strict_float_col(j))
    _ => json_to_value(j)
  }
}

///|
/// Canonicalizes an `explain_verdict` input `tuple` against the relation's
/// `RelSchema` primary-key columns (preserving Array vs Object shape, stripping
/// ignored extra keys, and emitting JS `JSON.parse`-safe lossless values).
fn canonicalize_explain_tuple(
  eng : @latticelog.Engine,
  rel_name : String,
  tuple_json : Json,
) -> Json raise McpToolError {
  let plan = eng.explain_plan()
  guard find_schema(plan, rel_name) is Some(schema) else {
    raise ToolError("Unknown relation '\{rel_name}'")
  }
  match tuple_json {
    Array(cells) => {
      if cells.length() != schema.key_cols.length() {
        raise ToolError(
          "Relation '\{rel_name}' expects \{schema.key_cols.length()} key column(s), got \{cells.length()}",
        )
      }
      let out : Array[Json] = Array(capacity=schema.key_cols.length())
      for i = 0; i < schema.key_cols.length(); i = i + 1 {
        let v = json_to_value_for_col(cells[i], Some(schema.key_cols[i].1))
        out.push(value_to_json(v))
      }
      Json::array(out)
    }
    Object(m) => {
      let out : Map[String, Json] = Map([])
      for col in schema.key_cols {
        match m.get(col.0) {
          Some(cell_j) => {
            let v = json_to_value_for_col(cell_j, Some(col.1))
            out[col.0] = value_to_json(v)
          }
          None =>
            raise ToolError(
              "Missing key column '\{col.0}' for relation '\{rel_name}'",
            )
        }
      }
      Json::object(out)
    }
    _ =>
      raise ToolError(
        "tuple for '\{rel_name}' must be a key object or positional key array",
      )
  }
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

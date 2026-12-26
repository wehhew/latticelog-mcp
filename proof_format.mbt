///|
/// Proof DAG pruner & human/LLM-readable causal chain renderer.
/// Handles all 6 node kinds emitted by `wehhew/latticelog@0.2.2`:
/// `EdbFact`, `RuleDerivation`, `LatticeJoin`, `Widened`, `Narrowed`, `NegatedAbsence`.

///|
const DefaultProofMaxNodes : Int32 = 64

///|
const HardProofMaxNodes : Int32 = 256

///|
const DefaultProofMaxDepth : Int32 = 32

///|
const HardProofMaxDepth : Int32 = 64

///|
fn extract_child_ids(node : Map[String, Json]) -> Array[Int32] {
  let out : Array[Int32] = []
  fn push_num(j : Json) -> Unit {
    match j {
      Number(n, ..) => out.push(n.to_int())
      _ => ()
    }
  }
  fn push_arr(key : String) -> Unit {
    match j_get_arr(node, key) {
      Some(xs) =>
        for x in xs {
          push_num(x)
        }
      None => ()
    }
  }
  match j_get_str(node, "type") {
    Some("RuleDerivation") => {
      push_arr("premises")
      push_arr("negations")
    }
    Some("LatticeJoin") => push_arr("inputs")
    Some("Widened") => {
      if node.get("prev_node") is Some(j) {
        push_num(j)
      }
      if node.get("trigger_node") is Some(j) {
        push_num(j)
      }
    }
    Some("Narrowed") => {
      if node.get("prior_node") is Some(j) {
        push_num(j)
      }
      if node.get("rhs_node") is Some(j) {
        push_num(j)
      }
    }
    _ => ()
  }
  out
}

///|
fn collapse_ws_single_line(s : String) -> String {
  let n = s.length()
  let buf = StringBuilder(capacity=n)
  let mut in_ws = false
  let mut emitted = false
  let mut run_start = -1
  for i = 0; i < n; i = i + 1 {
    let u = s.unsafe_get(i)
    let is_ws = u == ' ' ||
      u == '\t' ||
      u == '\n' ||
      u == '\r' ||
      u == 0x000B ||
      u == 0x000C ||
      u == 0x0085 ||
      u == 0x2028 ||
      u == 0x2029
    if is_ws {
      if run_start >= 0 {
        if in_ws {
          buf.write_char(' ')
          in_ws = false
        }
        buf.write_view(s.unsafe_view(start=run_start, end=i))
        emitted = true
        run_start = -1
      }
      if emitted {
        in_ws = true
      }
    } else if run_start < 0 {
      run_start = i
    }
  }
  if run_start >= 0 {
    if in_ws {
      buf.write_char(' ')
    }
    buf.write_view(s.unsafe_view(start=run_start, end=n))
  }
  buf.to_string()
}

///|
fn non_null_json(opt : Json?) -> Json? {
  match opt {
    Some(Null) | None => None
    Some(v) => Some(v)
  }
}

///|
fn format_atom_with_val(
  rel : String,
  key_opt : Json?,
  val_opt : Json?,
) -> String {
  let clean_rel = collapse_ws_single_line(rel)
  let key_str = match key_opt {
    Some(Array(items)) => items.map(it => it.stringify()).join(", ")
    Some(other) => other.stringify()
    None => ""
  }
  match non_null_json(val_opt) {
    Some(v) =>
      if key_str.is_empty() {
        "\{clean_rel}(; \{v.stringify()})"
      } else {
        "\{clean_rel}(\{key_str}; \{v.stringify()})"
      }
    None => "\{clean_rel}(\{key_str})"
  }
}

///|
fn format_atom_compact(rel : String, key_opt : Json?) -> String {
  format_atom_with_val(rel, key_opt, None)
}

///|
fn format_aggregates_compact(aggs_opt : Array[Json]?) -> String {
  guard aggs_opt is Some(aggs) && !aggs.is_empty() else { return "" }
  let parts : Array[String] = []
  for a in aggs {
    match a {
      Object(am) => {
        let op = collapse_ws_single_line(j_get_str(am, "op").unwrap_or("agg"))
        let rel = j_get_str(am, "rel").unwrap_or("?")
        let atom = format_atom_compact(rel, am.get("group_key"))
        let mc = am.get("matched_count").map(j => j.stringify()).unwrap_or("?")
        let res = am.get("result").map(j => j.stringify()).unwrap_or("?")
        parts.push("\{op}(\{atom}[n=\{mc}]=\{res})")
      }
      other => parts.push(other.stringify())
    }
  }
  let joined = parts.join(", ")
  " [agg: \{joined}]"
}

///|
fn describe_node_line(node : Map[String, Json]) -> String {
  match j_get_str(node, "type") {
    Some("EdbFact") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let atom = format_atom_with_val(rel, node.get("key"), node.get("value"))
      "fact \{atom}"
    }
    Some("RuleDerivation") => {
      let clean_rn : String? = match j_get_str(node, "rule_name") {
        Some(rn) => {
          let c = collapse_ws_single_line(rn)
          if c.is_empty() {
            None
          } else {
            Some(c)
          }
        }
        None => None
      }
      let agg_suffix = format_aggregates_compact(j_get_arr(node, "aggregates"))
      match j_get_obj(node, "head") {
        Some(h) => {
          let rel = j_get_str(h, "rel").unwrap_or("?")
          let head_desc = format_atom_with_val(rel, h.get("key"), h.get("value"))
          match clean_rn {
            Some(rn) => "\{head_desc}\{agg_suffix} <= \{rn}"
            None => "\{head_desc}\{agg_suffix}"
          }
        }
        None => {
          let fallback = clean_rn.unwrap_or("rule")
          "\{fallback}\{agg_suffix}"
        }
      }
    }
    Some("NegatedAbsence") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let reason = collapse_ws_single_line(
        j_get_str(node, "reason").unwrap_or("absent"),
      )
      let atom = format_atom_with_val(
        rel,
        node.get("key_pattern"),
        node.get("val_pattern"),
      )
      match (non_null_json(node.get("expected")), non_null_json(node.get("actual"))) {
        (Some(exp), Some(act)) =>
          "not \{atom} [\{reason}: expected=\{exp.stringify()}, actual=\{act.stringify()}]"
        (Some(exp), None) =>
          "not \{atom} [\{reason}: expected=\{exp.stringify()}]"
        (None, Some(act)) =>
          "not \{atom} [\{reason}: actual=\{act.stringify()}]"
        (None, None) => "not \{atom} [\{reason}]"
      }
    }
    Some("LatticeJoin") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let atom = format_atom_compact(rel, node.get("key"))
      match non_null_json(node.get("value")) {
        Some(v) => "join \{atom} = \{v.stringify()}"
        None => "join \{atom}"
      }
    }
    Some("Widened") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let atom = format_atom_compact(rel, node.get("key"))
      let wv = node.get("widened_value").map(j => j.stringify()).unwrap_or("?")
      "widened \{atom} -> \{wv}"
    }
    Some("Narrowed") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let atom = format_atom_compact(rel, node.get("key"))
      let nv = node.get("narrowed_value").map(j => j.stringify()).unwrap_or("?")
      "narrowed \{atom} -> \{nv}"
    }
    Some(other) => collapse_ws_single_line(other)
    None => "unknown"
  }
}

///|
fn render_causal_lines(
  nodes : Map[String, Json],
  kept : Map[Int32, Bool],
  cur_id : Int32,
  depth : Int32,
  max_depth : Int32,
  max_lines : Int32,
  out : Array[String],
  visited : Map[Int32, Bool],
) -> Unit {
  if out.length() >= max_lines {
    return
  }
  let indent = String::make(depth * 2, ' ')
  let key = cur_id.to_string()
  guard kept.get(cur_id) is Some(true) else {
    out.push("\{indent}- ... (node #\{key} pruned)")
    return
  }
  if visited.get(cur_id) is Some(true) {
    out.push("\{indent}- (see node #\{key})")
    return
  }
  visited[cur_id] = true
  guard j_get_obj(nodes, key) is Some(nobj) else { return }
  out.push("\{indent}- [\{key}] \{describe_node_line(nobj)}")
  if depth >= max_depth {
    return
  }
  for cid in extract_child_ids(nobj) {
    if out.length() >= max_lines {
      break
    }
    render_causal_lines(nodes, kept, cid, depth + 1, max_depth, max_lines, out, visited)
  }
}

///|
/// Prune a raw `Engine::explain()` JSON DAG using BFS from `root` bounded by
/// `max_nodes` and `max_depth`, returning `(pruned_dag_json, causal_text_summary)`.
fn prune_and_render_proof(
  dag : Json,
  max_nodes~ : Int32 = DefaultProofMaxNodes,
  max_depth~ : Int32 = DefaultProofMaxDepth,
) -> (Json, String) {
  let limit_nodes = clamp_int32(max_nodes, 1, HardProofMaxNodes)
  let limit_depth = clamp_int32(max_depth, 1, HardProofMaxDepth)
  guard dag is Object(root_obj) else {
    return (dag, dag.stringify())
  }
  guard j_get_int32(root_obj, "root") is Some(root_id) else {
    return (dag, dag.stringify())
  }
  guard j_get_obj(root_obj, "nodes") is Some(nodes_map) else {
    return (dag, dag.stringify())
  }
  let total_nodes = nodes_map.length()
  let kept : Map[Int32, Bool] = Map([])
  let kept_order : Array[Int32] = []
  let queue : Array[(Int32, Int32)] = [(root_id, 0)]
  let mut head = 0
  let mut truncated = false
  while head < queue.length() {
    let (nid, d) = queue[head]
    head += 1
    if kept.get(nid) is Some(true) {
      continue
    }
    if kept_order.length() >= limit_nodes {
      truncated = true
      continue
    }
    let k = nid.to_string()
    guard j_get_obj(nodes_map, k) is Some(nobj) else { continue }
    kept[nid] = true
    kept_order.push(nid)
    if d < limit_depth {
      for cid in extract_child_ids(nobj) {
        if kept.get(cid) is None {
          queue.push((cid, d + 1))
        }
      }
    } else if !extract_child_ids(nobj).is_empty() {
      truncated = true
    }
  }
  kept_order.sort()
  let pruned_nodes : Map[String, Json] = Map([])
  for nid in kept_order {
    let k = nid.to_string()
    if nodes_map.get(k) is Some(nv) {
      pruned_nodes[k] = nv
    }
  }
  let pruned_json = j_obj([
    (
      "version",
      root_obj.get("version").unwrap_or(j_int(1)),
    ),
    ("root", j_int(root_id)),
    ("total_nodes", j_int(total_nodes)),
    ("kept_nodes", j_int(kept_order.length())),
    ("truncated", j_bool(truncated || kept_order.length() < total_nodes)),
    ("nodes", Json::object(pruned_nodes)),
  ])
  let lines : Array[String] = []
  let visited : Map[Int32, Bool] = Map([])
  render_causal_lines(
    nodes_map,
    kept,
    root_id,
    0,
    clamp_int32(limit_depth, 1, 12),
    32,
    lines,
    visited,
  )
  if truncated || kept_order.length() < total_nodes {
    lines.push(
      "(truncated: kept \{kept_order.length()} of \{total_nodes} proof nodes)",
    )
  }
  (pruned_json, lines.join("\n"))
}

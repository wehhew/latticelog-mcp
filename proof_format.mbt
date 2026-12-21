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
fn format_atom_compact(rel : String, key_opt : Json?) -> String {
  match key_opt {
    Some(Array(items)) => {
      let args = items.map(it => it.stringify()).join(", ")
      "\{rel}(\{args})"
    }
    Some(other) => "\{rel}(\{other.stringify()})"
    None => "\{rel}()"
  }
}

///|
fn describe_node_line(node : Map[String, Json]) -> String {
  match j_get_str(node, "type") {
    Some("EdbFact") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let atom = format_atom_compact(rel, node.get("key"))
      "fact \{atom}"
    }
    Some("RuleDerivation") => {
      let head_desc = match j_get_obj(node, "head") {
        Some(h) => {
          let rel = j_get_str(h, "rel").unwrap_or("?")
          format_atom_compact(rel, h.get("key"))
        }
        None => j_get_str(node, "rule_name").unwrap_or("rule")
      }
      match j_get_str(node, "rule_name") {
        Some(rn) => "\{head_desc} <= \{rn}"
        None => head_desc
      }
    }
    Some("NegatedAbsence") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let reason = j_get_str(node, "reason").unwrap_or("absent")
      let atom = format_atom_compact(rel, node.get("key_pattern"))
      "not \{atom} [\{reason}]"
    }
    Some("LatticeJoin") => {
      let rel = j_get_str(node, "rel").unwrap_or("?")
      let atom = format_atom_compact(rel, node.get("key"))
      match node.get("value") {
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
    Some(other) => other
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

///|
/// Multi-session pool (default `"default"`, max 16 sessions with LRU eviction).
/// All mutations and read-only checks run on `Engine::fork()` copies so a failing
/// rule, division by zero, or resource limit abort NEVER contaminates the session.

///|
const MaxSessions : Int32 = 16

///|
const DefaultMaxFacts : Int32 = 200000

///|
const HardMaxFacts : Int32 = 500000

///|
const DefaultMaxIterations : Int32 = 1000

///|
const HardMaxIterations : Int32 = 5000

///|
const DefaultMaxProofNodes : Int32 = 120000

///|
const HardMaxProofNodes : Int32 = 500000

///|
struct PolicySession {
  name : String
  preset_name : String?
  mut deny_only : Bool
  base_engine : @latticelog.Engine
  mut live_engine : @latticelog.Engine
  mut last_checked_engine : @latticelog.Engine?
  mut last_verdict : Json?
  default_shred_spec : @latticelog.ShredSpec?
  mut last_used_seq : Int64
}

///|
struct SessionPool {
  sessions : Map[String, PolicySession]
  snapshot_cache : WorkspaceSnapshotCache
  mut seq : Int64
  mut negotiated_protocol_version : String?
}

///|
fn SessionPool::new() -> SessionPool {
  {
    sessions: Map([]),
    snapshot_cache: WorkspaceSnapshotCache::new(),
    seq: 0L,
    negotiated_protocol_version: None,
  }
}

///|
fn SessionPool::supports_compact_tool_text(
  self : SessionPool,
  is_modern : Bool,
) -> Bool {
  if is_modern {
    return true
  }
  match self.negotiated_protocol_version {
    Some("2025-11-25") | Some("2025-06-18") | Some("2026-07-28") => true
    _ => false
  }
}

///|
fn SessionPool::touch(self : SessionPool, s : PolicySession) -> Unit {
  self.seq += 1L
  s.last_used_seq = self.seq
}

///|
fn SessionPool::get(self : SessionPool, name : String) -> PolicySession? {
  match self.sessions.get(name) {
    Some(s) => {
      self.touch(s)
      Some(s)
    }
    None => None
  }
}

///|
fn SessionPool::peek(self : SessionPool, name : String) -> PolicySession? {
  self.sessions.get(name)
}

///|
fn SessionPool::most_recent_name(self : SessionPool) -> String? {
  let mut best_name : String? = None
  let mut best_seq : Int64 = -1L
  for k, v in self.sessions {
    if v.last_used_seq > best_seq {
      best_seq = v.last_used_seq
      best_name = Some(k)
    }
  }
  best_name
}

///|
fn SessionPool::sorted_names(self : SessionPool) -> Array[String] {
  let names : Array[String] = []
  for k, _ in self.sessions {
    names.push(k)
  }
  names.sort()
  names
}

///|
fn SessionPool::put(self : SessionPool, s : PolicySession) -> Unit {
  if !self.sessions.contains(s.name) && self.sessions.length() >= MaxSessions {
    // Evict least recently used session
    let mut victim_key : String? = None
    let mut victim_seq : Int64 = 9223372036854775807L
    for k, v in self.sessions {
      if v.last_used_seq < victim_seq {
        victim_seq = v.last_used_seq
        victim_key = Some(k)
      }
    }
    match victim_key {
      Some(vk) => self.sessions.remove(vk)
      None => ()
    }
  }
  self.touch(s)
  self.sessions[s.name] = s
}

///|
fn normalize_session_name(args : Map[String, Json]) -> String {
  match j_get_str(args, "session") {
    Some(s) => {
      let t = s.trim().to_owned()
      if t.is_empty() { "default" } else { t }
    }
    None => "default"
  }
}

///|
fn make_engine_config(
  max_facts_opt : Int32?,
  max_iterations_opt : Int32?,
  max_proof_nodes_opt : Int32?,
) -> (Int32, Int32, Int32, @latticelog.EngineConfig) {
  let max_facts = clamp_int32(
    max_facts_opt.unwrap_or(DefaultMaxFacts),
    100,
    HardMaxFacts,
  )
  let max_iterations = clamp_int32(
    max_iterations_opt.unwrap_or(DefaultMaxIterations),
    1,
    HardMaxIterations,
  )
  let max_proof_nodes = clamp_int32(
    max_proof_nodes_opt.unwrap_or(DefaultMaxProofNodes),
    128,
    HardMaxProofNodes,
  )
  let cfg = @latticelog.EngineConfig::new(
    max_iterations~,
    max_facts~,
    max_proof_nodes~,
    enable_provenance=true,
  )
  (max_facts, max_iterations, max_proof_nodes, cfg)
}

///|
fn format_datalog_error(err : @latticelog.DatalogError) -> String {
  let sb = StringBuilder()
  sb.write_string(err.format_diagnostic())
  match err.hint() {
    Some(h) => {
      if !sb.to_string().contains(h) {
        sb.write_string("\nhint: ")
        sb.write_string(h)
      }
    }
    None => ()
  }
  sb.to_string()
}

///|
fn ingest_rows_into_engine(
  eng : @latticelog.Engine,
  rows_map : Map[String, Json],
) -> Int32 raise McpToolError {
  let plan = eng.explain_plan()
  let mut total : Int32 = 0
  for rel_name, rows_json in rows_map {
    guard rows_json is Array(raw_rows) else {
      raise ToolError("rows['\{rel_name}'] must be an array")
    }
    let schema_opt = find_schema(plan, rel_name)
    let normalized : Array[Json] = []
    for row in raw_rows {
      match row {
        Object(_) => normalized.push(row)
        Array(cells) =>
          match schema_opt {
            Some(schema) => normalized.push(row_obj_for_schema(schema, cells))
            None =>
              raise ToolError(
                "Unknown relation '\{rel_name}' (cannot map positional array to column names)",
              )
          }
        _ =>
          raise ToolError(
            "Row in '\{rel_name}' must be an object or positional array",
          )
      }
    }
    let n = eng.load_json_rows(rel_name, j_arr(normalized)) catch {
      err => raise ToolError(format_datalog_error(err))
    }
    total += n
  }
  total
}

///|
fn retract_rows_from_engine(
  eng : @latticelog.Engine,
  rows_map : Map[String, Json],
) -> Int32 raise McpToolError {
  let plan = eng.explain_plan()
  let mut removed : Int32 = 0
  for rel_name, rows_json in rows_map {
    guard rows_json is Array(raw_rows) else {
      raise ToolError("retract_rows['\{rel_name}'] must be an array")
    }
    let schema_opt = find_schema(plan, rel_name)
    for row in raw_rows {
      guard row is Array(cells) else {
        raise ToolError(
          "retract_rows['\{rel_name}'] entries must be positional arrays (use retract_keys for named objects)",
        )
      }
      let vals : Array[@latticelog.Value] = Array(capacity=cells.length())
      for i = 0; i < cells.length(); i = i + 1 {
        let col_type = match schema_opt {
          Some(schema) => schema_col_type_at(schema, i)
          None => None
        }
        vals.push(json_to_value_for_col(cells[i], col_type))
      }
      let ok = eng.retract(rel_name, vals[:]) catch {
        err => raise ToolError(format_datalog_error(err))
      }
      if ok {
        removed += 1
      }
    }
  }
  removed
}

///|
fn retract_keys_from_engine(
  eng : @latticelog.Engine,
  keys_map : Map[String, Json],
) -> Int32 raise McpToolError {
  let plan = eng.explain_plan()
  let mut removed : Int32 = 0
  for rel_name, keys_json in keys_map {
    guard keys_json is Array(raw_keys) else {
      raise ToolError("retract_keys['\{rel_name}'] must be an array")
    }
    let schema_opt = find_schema(plan, rel_name)
    for k in raw_keys {
      let key_obj = match k {
        Object(_) => k
        Array(cells) =>
          match schema_opt {
            Some(schema) =>
              row_obj_for_schema(schema, cells, keys_only=true)
            None =>
              raise ToolError(
                "Unknown relation '\{rel_name}' (cannot map positional key array)",
              )
          }
        _ =>
          raise ToolError(
            "Key in retract_keys['\{rel_name}'] must be an object or positional array",
          )
      }
      let ok = eng.retract_key_json(rel_name, key_obj) catch {
        err => raise ToolError(format_datalog_error(err))
      }
      if ok {
        removed += 1
      }
    }
  }
  removed
}

///|
fn ingest_shredded_into_engine(
  eng : @latticelog.Engine,
  data : Json,
  shred_rules_opt : Json?,
  default_spec : @latticelog.ShredSpec?,
) -> Int32 raise McpToolError {
  let spec = match shred_rules_opt {
    Some(r) => decode_shred_spec(r)
    None =>
      match default_spec {
        Some(ds) => ds
        None =>
          raise ToolError(
            "shred_rules is required when session has no built-in preset ShredSpec",
          )
      }
  }
  eng.load_json_shred(data, spec) catch {
    err => raise ToolError(format_datalog_error(err))
  }
}

///|
fn has_relation(plan : @latticelog.PlanSummary, name : String) -> Bool {
  find_schema(plan, name) is Some(_)
}

///|
fn query_decision_str(eng : @latticelog.Engine) -> String {
  let plan = eng.explain_plan()
  if !has_relation(plan, "Decision") {
    return "unknown"
  }
  let rows = eng.query("Decision") catch { _ => return "unknown" }
  match rows {
    [[Str(d)], ..] => d
    _ => "none"
  }
}

///|
fn query_relation_json_safe(
  eng : @latticelog.Engine,
  rel : String,
) -> Json raise McpToolError {
  eng.query_json(rel) catch {
    err => raise ToolError(format_datalog_error(err))
  }
}

///|
fn query_violation_keys(
  eng : @latticelog.Engine,
  rel : String,
) -> Array[(String, Array[@latticelog.Value])] {
  let out : Array[(String, Array[@latticelog.Value])] = []
  let plan = eng.explain_plan()
  if !has_relation(plan, rel) {
    return out
  }
  let rows = eng.query(rel) catch { _ => return out }
  for r in rows {
    out.push((tuple_to_key_string(r[:]), r))
  }
  out
}

///|
fn auto_explain_engine(
  eng : @latticelog.Engine,
  max_nodes : Int32,
  max_depth : Int32,
) -> (Array[Json], String) {
  let plan = eng.explain_plan()
  let entries : Array[Json] = []
  let lines : Array[String] = []
  let targets : Array[String] = []
  if has_relation(plan, "DenyReason") {
    targets.push("DenyReason")
  }
  if entries.is_empty() && has_relation(plan, "EscalateReason") {
    targets.push("EscalateReason")
  }
  let mut explained_any = false
  for rel in targets {
    let rows = eng.query(rel) catch { _ => continue }
    for row in rows {
      let dag_opt = eng.explain(rel, row[:]) catch { _ => None }
      match dag_opt {
        Some(dag) => {
          explained_any = true
          let (pruned, summary) = prune_and_render_proof(
            dag,
            max_nodes~,
            max_depth~,
          )
          entries.push(
            j_obj([
              ("relation", j_str(rel)),
              ("tuple", tuple_to_json_array(row[:])),
              ("summary", j_str(summary)),
              ("proof", pruned),
            ]),
          )
          lines.push(summary)
        }
        None => ()
      }
      if entries.length() >= 8 {
        break
      }
    }
    if !entries.is_empty() {
      break
    }
  }
  if !explained_any && has_relation(plan, "Decision") {
    let rows = eng.query("Decision") catch { _ => [] }
    for row in rows {
      let dag_opt = eng.explain("Decision", row[:]) catch { _ => None }
      match dag_opt {
        Some(dag) => {
          let (pruned, summary) = prune_and_render_proof(
            dag,
            max_nodes~,
            max_depth~,
          )
          entries.push(
            j_obj([
              ("relation", j_str("Decision")),
              ("tuple", tuple_to_json_array(row[:])),
              ("summary", j_str(summary)),
              ("proof", pruned),
            ]),
          )
          lines.push(summary)
        }
        None => ()
      }
    }
  }
  (entries, lines.join("\n"))
}

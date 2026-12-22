import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps/app-with-deps";

interface ProofDag {
  version?: number;
  root?: number;
  total_nodes?: number;
  kept_nodes?: number;
  truncated?: boolean;
  nodes?: Record<string, Record<string, unknown>>;
}

interface ProofEntry {
  relation?: string;
  tuple?: unknown[];
  summary?: string;
  proof?: ProofDag | null;
}

interface SessionSummary {
  name: string;
  preset: string;
  relation_count?: number;
  relations?: string[];
  has_verdict?: boolean;
  decision?: string;
  deny_reasons?: string[];
  escalate_reasons?: string[];
  eval_us?: number;
}

interface VerdictPayload {
  session?: string;
  decision?: string;
  reason?: string;
  deny_reasons?: string[];
  escalate_reasons?: string[];
  risk_tags?: string[];
  max_risk_score?: number;
  queried?: Record<string, unknown[]>;
  proof_summary?: string;
  proofs?: ProofEntry[];
  stats?: {
    total_facts?: number;
    iterations?: number;
    proof_nodes?: number;
    strata_evaluated?: number;
  };
  eval_us?: number;
  collect_us?: number;
}

interface WhatIfPayload {
  session?: string;
  before_decision?: string;
  after_decision?: string;
  added_violations?: Array<{ violation?: string; explain?: { summary?: string; proof?: ProofDag } | null }>;
  resolved_violations?: string[];
  relation_diffs?: Record<string, { added?: string[]; removed?: string[] }>;
  parent_isolated?: boolean;
  eval_us?: number;
}

const SBOM_DEMO_CDX = {
  metadata: {
    component: {
      "bom-ref": "pkg:app@1.0.0",
      licenses: [{ license: { id: "Apache-2.0" } }],
    },
  },
  components: [
    {
      "bom-ref": "pkg:router@2.0.0",
      name: "router",
      version: "2.0.0",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      "bom-ref": "pkg:legacy-codec@0.9.1",
      name: "legacy-codec",
      version: "0.9.1",
      licenses: [{ license: { id: "GPL-3.0-only" } }],
    },
  ],
  dependencies: [
    { ref: "pkg:app@1.0.0", dependsOn: ["pkg:router@2.0.0"] },
    { ref: "pkg:router@2.0.0", dependsOn: ["pkg:legacy-codec@0.9.1"] },
  ],
  vulnerabilities: [
    {
      id: "CVE-2026-4242",
      ratings: [{ severity: "critical" }],
      affects: [{ ref: "pkg:legacy-codec@0.9.1" }],
    },
  ],
};

const RBAC_DEMO_DATA = {
  users: [{ id: "alice", roles: ["oncall"] }],
  role_inherits: [
    { child: "oncall", parent: "sre" },
    { child: "sre", parent: "eng" },
  ],
  role_perms: [{ role: "eng", resource: "prod-db", action: "write" }],
  explicit_denies: [{ subject: "oncall", resource: "prod-db", action: "write" }],
  requests: [{ user: "alice", resource: "prod-db", action: "write" }],
  sensitive_resources: ["prod-db"],
};

const WS_DEMO_DATA = {
  request: {
    tool_name: "remove",
    detail: "remove core/auth.mbt",
    op_kind: "delete",
  },
  facts: {
    policy_mode: "deny_only",
    targets: [{ path: "core/auth.mbt", state: "clean_tracked" }],
    path_props: [
      {
        path: "core/auth.mbt",
        outside_workspace: false,
        path_traversal: false,
        secret: false,
        protected: false,
        in_auto_clean_dir: false,
      },
    ],
    pkg_deps: [
      { pkg: "router", dep: "core" },
      { pkg: "release-app", dep: "router" },
    ],
    file_pkgs: [{ path: "core/auth.mbt", pkg: "core" }],
    public_release_pkgs: ["release-app"],
    target_risk_signals: [
      { path: "core/auth.mbt", sig: "auth_sensitive_name", weight: 25 },
    ],
  },
};

const DEFAULT_CUSTOM_DL = `rel Dep(pkg: Str, dep: Str).
rel BlockedPkg(pkg: Str).
rel Reach(a: Str, b: Str).
Reach(a, b) :- Dep(a, b).
Reach(a, c) :- Reach(a, b), Dep(b, c).

rel DenyReason(code: Str, target: Str).
DenyReason("banned_dep", p) :- Reach(p, d), BlockedPkg(d).

rel Decision(v: Str).
Decision("deny") :- DenyReason(_, _).
Decision("allow") :- not DenyReason(_, _).`;

const state = {
  connected: false,
  busy: false,
  activeSession: "default",
  sessions: [] as SessionSummary[],
  verdict: null as VerdictPayload | null,
  activeProof: null as ProofEntry | null,
  activeViolationKey: "" as string,
  whatIf: null as WhatIfPayload | null,
  policyDiag: "" as string,
  statusMsg: "Connecting to MCP host...",
  statusErr: false,
  canSendMessage: false,
  canUpdateContext: false,
};

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  children?: Array<Node | string>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  if (children) {
    for (const c of children) {
      node.append(typeof c === "string" ? document.createTextNode(c) : c);
    }
  }
  return node;
}

function decisionClass(dec?: string): string {
  switch ((dec || "").toLowerCase()) {
    case "allow":
      return "badge badge-allow";
    case "deny":
      return "badge badge-deny";
    case "escalate":
      return "badge badge-escalate";
    default:
      return "badge badge-ready";
  }
}

function parseTupleString(raw: string): unknown[] | null {
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

function formatViolationLabel(raw: string): string {
  const tup = parseTupleString(raw);
  if (tup && tup.length >= 2) {
    return `${String(tup[0])}(${tup.slice(1).map((x) => String(x)).join(", ")})`;
  }
  return raw;
}

function extractStructured(res: {
  structuredContent?: unknown;
  content?: Array<{ type?: string; text?: string }>;
}): Record<string, unknown> | null {
  if (res.structuredContent && typeof res.structuredContent === "object") {
    return res.structuredContent as Record<string, unknown>;
  }
  if (Array.isArray(res.content)) {
    for (const block of res.content) {
      if (block.type === "text" && typeof block.text === "string") {
        const lines = block.text.trim().split("\n");
        for (let i = lines.length - 1; i >= 0; i--) {
          const line = lines[i].trim();
          if (line.startsWith("{") && line.endsWith("}")) {
            try {
              const parsed = JSON.parse(line);
              if (parsed && typeof parsed === "object") {
                return parsed as Record<string, unknown>;
              }
            } catch {
              // ignore non-json line
            }
          }
        }
      }
    }
  }
  return null;
}

function extractText(res: { content?: Array<{ type?: string; text?: string }> }): string {
  if (!Array.isArray(res.content)) return "";
  return res.content
    .filter((b) => b.type === "text" && typeof b.text === "string")
    .map((b) => b.text as string)
    .join("\n");
}

function nodeKindBadge(t: string): [string, string] {
  switch (t) {
    case "RuleDerivation":
      return ["RULE", "nk nk-rule"];
    case "EdbFact":
      return ["FACT", "nk nk-fact"];
    case "NegatedAbsence":
      return ["NOT", "nk nk-not"];
    case "LatticeJoin":
      return ["JOIN", "nk nk-join"];
    case "Widened":
      return ["WIDEN", "nk nk-other"];
    case "Narrowed":
      return ["NARROW", "nk nk-other"];
    default:
      return [t || "NODE", "nk nk-join"];
  }
}

function describeNode(n: Record<string, unknown>): string {
  const t = String(n.type || "");
  if (t === "EdbFact") {
    const key = Array.isArray(n.key) ? n.key.map((x) => JSON.stringify(x)).join(", ") : "";
    return `${String(n.rel || "?")}(${key})`;
  }
  if (t === "RuleDerivation") {
    const h = (n.head || {}) as Record<string, unknown>;
    const key = Array.isArray(h.key) ? h.key.map((x) => JSON.stringify(x)).join(", ") : "";
    const val = h.value !== undefined ? `; ${JSON.stringify(h.value)}` : "";
    const rn = typeof n.rule_name === "string" ? ` <= ${n.rule_name.replace(/\s+/g, " ")}` : "";
    return `${String(h.rel || "?")}(${key}${val})${rn}`;
  }
  if (t === "NegatedAbsence") {
    const kp = Array.isArray(n.key_pattern)
      ? n.key_pattern.map((x) => JSON.stringify(x)).join(", ")
      : "";
    return `not ${String(n.rel || "?")}(${kp}) [${String(n.reason || "absent")}]`;
  }
  if (t === "LatticeJoin") {
    const key = Array.isArray(n.key) ? n.key.map((x) => JSON.stringify(x)).join(", ") : "";
    return `${String(n.rel || "?")}(${key}) = ${JSON.stringify(n.value)}`;
  }
  return `${String(n.rel || t)}`;
}

function childIdsOf(n: Record<string, unknown>): number[] {
  const out: number[] = [];
  const pushArr = (v: unknown) => {
    if (Array.isArray(v)) {
      for (const x of v) if (typeof x === "number") out.push(x);
    }
  };
  const t = String(n.type || "");
  if (t === "RuleDerivation") {
    pushArr(n.premises);
    pushArr(n.negations);
  } else if (t === "LatticeJoin") {
    pushArr(n.inputs);
  } else if (t === "Widened") {
    if (typeof n.prev_node === "number") out.push(n.prev_node);
    if (typeof n.trigger_node === "number") out.push(n.trigger_node);
  } else if (t === "Narrowed") {
    if (typeof n.prior_node === "number") out.push(n.prior_node);
    if (typeof n.rhs_node === "number") out.push(n.rhs_node);
  }
  return out;
}

function renderProofNode(
  nodes: Record<string, Record<string, unknown>>,
  id: number,
  depth: number,
  seen: Set<number>
): HTMLElement {
  const n = nodes[String(id)];
  if (!n) {
    return el("div", { class: "proof-node proof-leaf" }, [
      el("span", { class: "nid" }, [`#${id}`]),
      "(pruned)",
    ]);
  }
  const [label, cls] = nodeKindBadge(String(n.type || ""));
  const headerChildren: Array<Node | string> = [
    el("span", { class: "nid" }, [`#${id}`]),
    el("span", { class: cls }, [label]),
    describeNode(n),
  ];
  if (seen.has(id) || depth > 14) {
    return el("div", { class: depth === 0 ? "proof-node root proof-leaf" : "proof-node proof-leaf" }, [
      ...headerChildren,
      seen.has(id) ? " (ref)" : " (...)",
    ]);
  }
  const nextSeen = new Set(seen);
  nextSeen.add(id);
  const children = childIdsOf(n);
  if (children.length === 0) {
    return el("div", { class: depth === 0 ? "proof-node root proof-leaf" : "proof-node proof-leaf" }, headerChildren);
  }
  const details = el("details", { class: depth === 0 ? "proof-node root" : "proof-node" });
  if (depth < 4) details.open = true;
  details.append(el("summary", undefined, headerChildren));
  for (const cid of children) {
    details.append(renderProofNode(nodes, cid, depth + 1, nextSeen));
  }
  return details;
}

const app = new App(
  { name: "latticelog-guard-ui", version: "0.2.0" },
  {},
  { autoResize: true }
);

function setStatus(msg: string, isErr = false): void {
  state.statusMsg = msg;
  state.statusErr = isErr;
  const bar = document.getElementById("status-bar");
  if (bar) {
    bar.textContent = msg;
    bar.className = isErr ? "status-bar err" : "status-bar";
  }
}

function ingestToolPayload(payload: Record<string, unknown>): void {
  if (typeof payload.active_session === "string" && payload.active_session) {
    state.activeSession = payload.active_session;
  } else if (typeof payload.session === "string" && payload.session) {
    state.activeSession = payload.session;
  }

  if (Array.isArray(payload.sessions)) {
    state.sessions = payload.sessions as SessionSummary[];
  }

  if (payload.verdict && typeof payload.verdict === "object") {
    applyVerdict(payload.verdict as VerdictPayload);
  } else if (
    typeof payload.before_decision === "string" &&
    typeof payload.after_decision === "string"
  ) {
    state.whatIf = payload as unknown as WhatIfPayload;
  } else if (typeof payload.decision === "string") {
    applyVerdict(payload as unknown as VerdictPayload);
  } else if (payload.proof !== undefined) {
    state.activeProof = {
      relation: typeof payload.relation === "string" ? payload.relation : undefined,
      tuple: Array.isArray(payload.tuple) ? payload.tuple : undefined,
      summary: typeof payload.summary === "string" ? payload.summary : undefined,
      proof: (payload.proof as ProofDag | null) ?? null,
    };
  } else if (Array.isArray(payload.proofs)) {
    const entries = payload.proofs as ProofEntry[];
    if (entries.length > 0) {
      state.activeProof = entries[0];
    }
    if (state.verdict) {
      state.verdict.proofs = entries;
      if (typeof payload.summary === "string") {
        state.verdict.proof_summary = payload.summary;
      }
    }
  }
  render();
}

function applyVerdict(v: VerdictPayload): void {
  state.verdict = v;
  if (v.session) state.activeSession = v.session;
  state.activeViolationKey = "";
  if (Array.isArray(v.proofs) && v.proofs.length > 0) {
    state.activeProof = v.proofs[0];
  } else if (v.proof_summary) {
    state.activeProof = { summary: v.proof_summary, proof: null };
  } else {
    state.activeProof = null;
  }
}

function applyHostContext(ctx: {
  theme?: "light" | "dark";
  styles?: { variables?: Record<string, string | undefined>; css?: { fonts?: string } };
} | undefined): void {
  if (!ctx) return;
  if (ctx.theme) {
    applyDocumentTheme(ctx.theme);
    document.documentElement.setAttribute("data-theme", ctx.theme);
  }
  if (ctx.styles?.variables) {
    applyHostStyleVariables(ctx.styles.variables);
  }
  if (ctx.styles?.css?.fonts) {
    applyHostFonts(ctx.styles.css.fonts);
  }
}

// Register ALL callbacks BEFORE calling app.connect() per SEP-1865 lifecycle rules.
app.ontoolinput = (params) => {
  const args = (params.arguments || {}) as Record<string, unknown>;
  if (typeof args.session === "string" && args.session) {
    state.activeSession = args.session;
  }
  setStatus("Evaluating policy...");
};

app.ontoolresult = (result) => {
  if (result.isError) {
    const txt = extractText(result);
    state.policyDiag = txt;
    setStatus("Tool returned error (see diagnostic).", true);
    render();
    return;
  }
  state.policyDiag = "";
  const sc = extractStructured(result);
  if (sc) {
    ingestToolPayload(sc);
    setStatus("Updated from tool result.");
  }
};

app.ontoolcancelled = (params) => {
  setStatus(`Tool cancelled${params.reason ? `: ${params.reason}` : "."}`, true);
};

app.onhostcontextchanged = (ctx) => {
  applyHostContext(ctx);
};

async function callServer(
  name: string,
  args: Record<string, unknown>
): Promise<Record<string, unknown> | null> {
  if (!state.connected) {
    setStatus("Not connected to MCP host.", true);
    return null;
  }
  state.busy = true;
  renderButtonsDisabled();
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (res.isError) {
      const errText = extractText(res) || `${name} failed`;
      state.policyDiag = errText;
      setStatus(`${name} error: see diagnostics below.`, true);
      render();
      return null;
    }
    state.policyDiag = "";
    const sc = extractStructured(res);
    if (sc) ingestToolPayload(sc);
    return sc;
  } catch (err) {
    setStatus(`RPC failed (${name}): ${String(err)}`, true);
    return null;
  } finally {
    state.busy = false;
    renderButtonsDisabled();
  }
}

async function refreshState(session?: string): Promise<void> {
  const args: Record<string, unknown> = session ? { session } : {};
  const sc = await callServer("app_state", args);
  if (sc) {
    setStatus("Synced live session state.");
  }
}

async function runPresetDemo(kind: "sbom" | "rbac" | "ws"): Promise<void> {
  state.whatIf = null;
  state.policyDiag = "";
  if (kind === "sbom") {
    setStatus("Loading SBOM CycloneDX demo...");
    const ok = await callServer("load_policy", { session: "sbom-demo", preset: "sbom_audit" });
    if (!ok) return;
    const ing = await callServer("ingest_json", { session: "sbom-demo", json_data: SBOM_DEMO_CDX });
    if (!ing) return;
    await callServer("check_action", {
      session: "sbom-demo",
      query_relations: ["VulnImpact", "LicenseConflict", "ProdDepth"],
    });
    await refreshState("sbom-demo");
    prefillWhatIf(
      JSON.stringify({ VexExempt: [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]] }),
      ""
    );
    setStatus("SBOM Demo ready: critical CVE + GPL-3.0 conflict detected.");
  } else if (kind === "rbac") {
    setStatus("Loading RBAC inheritance demo...");
    const ok = await callServer("load_policy", { session: "rbac-demo", preset: "rbac_audit" });
    if (!ok) return;
    const ing = await callServer("ingest_json", { session: "rbac-demo", json_data: RBAC_DEMO_DATA });
    if (!ing) return;
    await callServer("check_action", {
      session: "rbac-demo",
      query_relations: ["EffectiveRole", "DeniedByPolicy"],
    });
    await refreshState("rbac-demo");
    prefillWhatIf(
      "",
      JSON.stringify({ ExplicitDeny: [["oncall", "prod-db", "write"]] })
    );
    setStatus("RBAC Demo ready: inherited eng grant blocked by ExplicitDeny.");
  } else {
    setStatus("Loading Workspace Guard demo...");
    const ok = await callServer("load_policy", {
      session: "ws-demo",
      preset: "workspace_guard",
      deny_only: true,
    });
    if (!ok) return;
    const ing = await callServer("ingest_json", { session: "ws-demo", json_data: WS_DEMO_DATA });
    if (!ing) return;
    await callServer("check_action", {
      session: "ws-demo",
      query_relations: ["ReleaseImpact", "TotalRiskScore"],
    });
    await refreshState("ws-demo");
    prefillWhatIf(
      JSON.stringify({ UserMentionedPath: [["release-app"], ["router"]] }),
      ""
    );
    setStatus("Workspace Guard ready: transitive release blast radius detected.");
  }
}

function prefillWhatIf(addText: string, retractText: string): void {
  const addEl = document.getElementById("wif-add") as HTMLTextAreaElement | null;
  const retEl = document.getElementById("wif-retract") as HTMLTextAreaElement | null;
  if (addEl) addEl.value = addText;
  if (retEl) retEl.value = retractText;
}

async function runWhatIfFromForm(overrideAdd?: Record<string, unknown>, overrideRetract?: Record<string, unknown>): Promise<void> {
  const addEl = document.getElementById("wif-add") as HTMLTextAreaElement | null;
  const retEl = document.getElementById("wif-retract") as HTMLTextAreaElement | null;
  const args: Record<string, unknown> = { session: state.activeSession };
  try {
    if (overrideAdd) {
      args.add_rows = overrideAdd;
    } else if (addEl && addEl.value.trim()) {
      args.add_rows = JSON.parse(addEl.value.trim());
    }
    if (overrideRetract) {
      args.retract_keys = overrideRetract;
    } else if (retEl && retEl.value.trim()) {
      args.retract_keys = JSON.parse(retEl.value.trim());
    }
  } catch (err) {
    setStatus(`Invalid JSON in What-If input: ${String(err)}`, true);
    return;
  }
  setStatus(`Running fork-isolated simulate_what_if on '${state.activeSession}'...`);
  const sc = await callServer("simulate_what_if", args);
  if (sc) {
    setStatus(
      `What-If: ${String(sc.before_decision)} -> ${String(sc.after_decision)} (parent isolated, ${String(sc.eval_us ?? "?")} us)`
    );
  }
}

async function explainViolation(rel: string, rawTuple: string): Promise<void> {
  const tup = parseTupleString(rawTuple);
  if (!tup) return;
  state.activeViolationKey = `${rel}:${rawTuple}`;
  setStatus(`Explaining ${rel}(${tup.join(", ")})...`);
  await callServer("explain_verdict", {
    session: state.activeSession,
    relation: rel,
    tuple: tup,
    max_nodes: 64,
    max_depth: 32,
  });
  setStatus(`Loaded Proof DAG for ${rel}(${tup.join(", ")}).`);
}

async function loadCustomPolicy(): Promise<void> {
  const progEl = document.getElementById("dl-editor") as HTMLTextAreaElement | null;
  const sessEl = document.getElementById("dl-session") as HTMLInputElement | null;
  const program = progEl ? progEl.value : "";
  const session = sessEl && sessEl.value.trim() ? sessEl.value.trim() : "custom";
  setStatus(`Compiling custom policy into session '${session}'...`);
  const sc = await callServer("load_policy", { session, program });
  if (sc) {
    state.activeSession = session;
    await refreshState(session);
    setStatus(`Compiled custom policy into '${session}' (${String(sc.rule_count ?? 0)} rules).`);
  }
}

async function sendVerdictToChat(): Promise<void> {
  const v = state.verdict;
  if (!v || !state.canSendMessage) return;
  const lines = [
    `LatticeLog Guard verdict for session \`${state.activeSession}\`: **${(v.decision || "unknown").toUpperCase()}**`,
  ];
  if (v.reason) lines.push(`- Reason: ${v.reason}`);
  if (v.proof_summary) lines.push(`\n\`\`\`\n${v.proof_summary.slice(0, 1800)}\n\`\`\``);
  try {
    await app.sendMessage({
      role: "user",
      content: [{ type: "text", text: lines.join("\n") }],
    });
    setStatus("Sent verdict summary to conversation.");
  } catch (err) {
    setStatus(`sendMessage failed: ${String(err)}`, true);
  }
}

async function attachProofContext(): Promise<void> {
  const v = state.verdict;
  if (!v || !state.canUpdateContext) return;
  const summary = state.activeProof?.summary || v.proof_summary || v.reason || "";
  try {
    await app.updateModelContext({
      content: [
        {
          type: "text",
          text: `LatticeLog Guard (${state.activeSession}) decision=${v.decision ?? "unknown"}\n${summary.slice(0, 2400)}`,
        },
      ],
    });
    setStatus("Attached proof context for the next model turn.");
  } catch (err) {
    setStatus(`updateModelContext failed: ${String(err)}`, true);
  }
}

function renderButtonsDisabled(): void {
  const btns = document.querySelectorAll<HTMLButtonElement>("button[data-rpc]");
  btns.forEach((b) => {
    b.disabled = state.busy || !state.connected;
  });
}

function activeSessionPreset(): string {
  const found = state.sessions.find((s) => s.name === state.activeSession);
  return found?.preset || "";
}

function render(): void {
  const decBadge = document.getElementById("decision-badge");
  if (decBadge) {
    const dec = state.verdict?.decision || "ready";
    decBadge.className = decisionClass(dec);
    decBadge.textContent = dec.toUpperCase();
  }

  const sessSelect = document.getElementById("session-select") as HTMLSelectElement | null;
  if (sessSelect) {
    sessSelect.replaceChildren();
    const names = state.sessions.map((s) => s.name);
    if (!names.includes(state.activeSession)) {
      names.unshift(state.activeSession);
    }
    for (const n of names) {
      const info = state.sessions.find((s) => s.name === n);
      const opt = el("option", { value: n }, [
        info ? `${n} (${info.preset})` : `${n} (empty)`,
      ]);
      if (n === state.activeSession) opt.selected = true;
      sessSelect.append(opt);
    }
  }

  const metricsEl = document.getElementById("metrics-row");
  if (metricsEl) {
    metricsEl.replaceChildren();
    const v = state.verdict;
    if (v?.eval_us !== undefined) {
      metricsEl.append(el("span", { class: "chip" }, [`eval ${v.eval_us} us`]));
    }
    if (v?.stats?.total_facts !== undefined) {
      metricsEl.append(el("span", { class: "chip" }, [`facts ${v.stats.total_facts}`]));
    }
    if (v?.stats?.iterations !== undefined) {
      metricsEl.append(el("span", { class: "chip" }, [`iters ${v.stats.iterations}`]));
    }
    if (v?.stats?.proof_nodes !== undefined) {
      metricsEl.append(el("span", { class: "chip" }, [`proofs ${v.stats.proof_nodes}`]));
    }
  }

  const msgBtn = document.getElementById("btn-send-msg");
  const ctxBtn = document.getElementById("btn-attach-ctx");
  if (msgBtn) msgBtn.classList.toggle("hidden", !state.canSendMessage || !state.verdict);
  if (ctxBtn) ctxBtn.classList.toggle("hidden", !state.canUpdateContext || !state.verdict);

  // Verdict & violations card
  const reasonEl = document.getElementById("verdict-reason");
  const evidenceEl = document.getElementById("verdict-evidence");
  const violEl = document.getElementById("violations-list");
  if (reasonEl && evidenceEl && violEl) {
    const v = state.verdict;
    evidenceEl.replaceChildren();
    if (!v) {
      reasonEl.textContent =
        "No policy evaluated yet. Click a preset demo above or run load_policy -> ingest_json -> check_action.";
      evidenceEl.classList.add("hidden");
      violEl.replaceChildren();
    } else {
      reasonEl.textContent = v.reason || `Decision: ${v.decision || "unknown"}`;
      // Surface queried relation evidence (e.g., CVE IDs, conflicting licenses, prod depths)
      const qEntries = v.queried ? Object.entries(v.queried) : [];
      let chipCount = 0;
      for (const [rel, rows] of qEntries) {
        if (!Array.isArray(rows)) continue;
        for (const row of rows.slice(0, 6)) {
          const vals =
            row && typeof row === "object"
              ? Object.values(row as Record<string, unknown>)
                  .map((x) => String(x))
                  .join(" · ")
              : String(row);
          evidenceEl.append(
            el("span", { class: "evidence-chip" }, [
              el("strong", undefined, [`${rel}: `]),
              vals,
            ])
          );
          chipCount++;
          if (chipCount >= 12) break;
        }
        if (chipCount >= 12) break;
      }
      evidenceEl.classList.toggle("hidden", chipCount === 0);

      violEl.replaceChildren();
      const denies = v.deny_reasons || [];
      const escs = v.escalate_reasons || [];
      for (const d of denies) {
        const key = `DenyReason:${d}`;
        const btn = el(
          "button",
          {
            type: "button",
            class: `viol-btn deny${state.activeViolationKey === key ? " active" : ""}`,
            "data-rpc": "1",
          },
          [
            el("span", undefined, [formatViolationLabel(d)]),
            el("span", { class: "muted" }, ["Explain ->"]),
          ]
        );
        btn.addEventListener("click", () => {
          void explainViolation("DenyReason", d);
        });
        violEl.append(btn);
      }
      for (const e of escs) {
        const key = `EscalateReason:${e}`;
        const btn = el(
          "button",
          {
            type: "button",
            class: `viol-btn escalate${state.activeViolationKey === key ? " active" : ""}`,
            "data-rpc": "1",
          },
          [
            el("span", undefined, [formatViolationLabel(e)]),
            el("span", { class: "muted" }, ["Explain ->"]),
          ]
        );
        btn.addEventListener("click", () => {
          void explainViolation("EscalateReason", e);
        });
        violEl.append(btn);
      }
      if (denies.length === 0 && escs.length === 0) {
        violEl.append(el("div", { class: "muted" }, ["Zero violations."]));
      }
    }
  }

  // Proof DAG tree
  const proofEl = document.getElementById("proof-tree");
  const proofMetaEl = document.getElementById("proof-meta");
  if (proofEl && proofMetaEl) {
    proofEl.replaceChildren();
    const entry = state.activeProof;
    if (!entry) {
      proofMetaEl.textContent = "";
      proofEl.append(el("div", { class: "muted" }, ["No Proof DAG loaded yet."]));
    } else if (entry.proof && entry.proof.nodes && typeof entry.proof.root === "number") {
      const p = entry.proof;
      proofMetaEl.textContent = `${p.kept_nodes ?? Object.keys(p.nodes).length}/${p.total_nodes ?? Object.keys(p.nodes).length} nodes${p.truncated ? " (pruned)" : ""}`;
      proofEl.append(renderProofNode(p.nodes, p.root, 0, new Set()));
    } else if (entry.summary) {
      proofMetaEl.textContent = "summary";
      proofEl.append(el("pre", { style: "margin:0;white-space:pre-wrap" }, [entry.summary]));
    } else {
      proofMetaEl.textContent = "";
      proofEl.append(el("div", { class: "muted" }, ["Tuple absent or no proof available."]));
    }
  }

  // What-If shortcuts
  const quickWifEl = document.getElementById("wif-shortcuts");
  if (quickWifEl) {
    quickWifEl.replaceChildren();
    const preset = activeSessionPreset();
    if (preset === "sbom_audit" || state.activeSession === "sbom-demo") {
      const b1 = el("button", { type: "button", class: "ghost", "data-rpc": "1" }, [
        "Sim VEX Exempt",
      ]);
      b1.addEventListener("click", () => {
        const addObj = { VexExempt: [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]] };
        prefillWhatIf(JSON.stringify(addObj), "");
        void runWhatIfFromForm(addObj, undefined);
      });
      const b2 = el("button", { type: "button", class: "ghost", "data-rpc": "1" }, [
        "Sim VEX + Replace GPL",
      ]);
      b2.addEventListener("click", () => {
        const addObj = { VexExempt: [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]] };
        const retObj = { PkgLicense: [["pkg:legacy-codec@0.9.1", "GPL-3.0-only"]] };
        prefillWhatIf(JSON.stringify(addObj), JSON.stringify(retObj));
        void runWhatIfFromForm(addObj, retObj);
      });
      quickWifEl.append(b1, b2);
    } else if (preset === "rbac_audit" || state.activeSession === "rbac-demo") {
      const b1 = el("button", { type: "button", class: "ghost", "data-rpc": "1" }, [
        "Sim Retract ExplicitDeny",
      ]);
      b1.addEventListener("click", () => {
        const retObj = { ExplicitDeny: [["oncall", "prod-db", "write"]] };
        prefillWhatIf("", JSON.stringify(retObj));
        void runWhatIfFromForm(undefined, retObj);
      });
      quickWifEl.append(b1);
    }
  }

  // What-If diff output
  const wifOut = document.getElementById("wif-output");
  if (wifOut) {
    wifOut.replaceChildren();
    const w = state.whatIf;
    if (!w) {
      wifOut.classList.add("hidden");
    } else {
      wifOut.classList.remove("hidden");
      const header = el("div", { class: "diff-row" }, [
        el("span", { class: decisionClass(w.before_decision) }, [w.before_decision || "?"]),
        el("span", { class: "muted" }, ["->"]),
        el("span", { class: decisionClass(w.after_decision) }, [w.after_decision || "?"]),
        el("span", { class: "chip" }, [
          `parent_isolated=${String(w.parent_isolated ?? true)}`,
        ]),
        ...(w.eval_us !== undefined ? [el("span", { class: "chip" }, [`${w.eval_us} us`])] : []),
      ]);
      wifOut.append(header);
      for (const r of w.resolved_violations || []) {
        wifOut.append(
          el("div", { class: "diff-item diff-resolved" }, [
            `- RESOLVED: ${formatViolationLabel(r)}`,
          ])
        );
      }
      for (const a of w.added_violations || []) {
        wifOut.append(
          el("div", { class: "diff-item diff-added" }, [
            `+ ADDED: ${formatViolationLabel(a.violation || "")}`,
          ])
        );
      }
      if ((w.resolved_violations?.length ?? 0) === 0 && (w.added_violations?.length ?? 0) === 0) {
        wifOut.append(el("div", { class: "muted" }, ["No change in violations."]));
      }
    }
  }

  // Diagnostic output: wrap prose lines (error/hint) while preserving exact caret alignment on source lines
  const diagEl = document.getElementById("policy-diag");
  if (diagEl) {
    diagEl.replaceChildren();
    if (state.policyDiag) {
      diagEl.classList.remove("hidden");
      for (const line of state.policyDiag.split("\n")) {
        const isSpanLine =
          /^\s*\d*\s*\|/.test(line) ||
          /^\s*-->/.test(line) ||
          /^\s*\^/.test(line);
        diagEl.append(
          el("div", { class: isSpanLine ? "diag-span" : "diag-prose" }, [line || " "])
        );
      }
    } else {
      diagEl.classList.add("hidden");
    }
  }

  renderButtonsDisabled();
}

function mountShell(): void {
  const root = document.getElementById("root");
  if (!root) return;
  root.replaceChildren();

  const logoSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  logoSvg.setAttribute("width", "18");
  logoSvg.setAttribute("height", "18");
  logoSvg.setAttribute("viewBox", "0 0 24 24");
  logoSvg.setAttribute("fill", "none");
  logoSvg.setAttribute("stroke", "currentColor");
  logoSvg.setAttribute("stroke-width", "2");
  logoSvg.innerHTML =
    '<path d="M12 2L4 5.5v6.2c0 5 3.4 9.3 8 10.3 4.6-1 8-5.3 8-10.3V5.5L12 2z"/><path d="M12 6.5l4.5 4.5-4.5 4.5L7.5 11 12 6.5z"/>';

  const sessSelect = el("select", { id: "session-select", "aria-label": "Policy session" });
  sessSelect.addEventListener("change", () => {
    state.activeSession = sessSelect.value;
    void refreshState(state.activeSession);
  });

  const refreshBtn = el("button", { type: "button", class: "ghost", "data-rpc": "1" }, ["Refresh"]);
  refreshBtn.addEventListener("click", () => void refreshState(state.activeSession));

  const sendMsgBtn = el(
    "button",
    { id: "btn-send-msg", type: "button", class: "primary hidden", "data-rpc": "1" },
    ["Send Verdict to Chat"]
  );
  sendMsgBtn.addEventListener("click", () => void sendVerdictToChat());

  const attachCtxBtn = el(
    "button",
    { id: "btn-attach-ctx", type: "button", class: "ghost hidden", "data-rpc": "1" },
    ["Attach Proof Context"]
  );
  attachCtxBtn.addEventListener("click", () => void attachProofContext());

  const topbar = el("header", { class: "topbar" }, [
    el("div", { class: "brand-group" }, [
      logoSvg,
      el("span", { class: "brand-title" }, ["LatticeLog Guard"]),
      el("span", { class: "ver-tag" }, ["v0.2.0"]),
      el("span", { id: "decision-badge", class: "badge badge-ready" }, ["READY"]),
      el("div", { id: "metrics-row", class: "metrics-row" }),
    ]),
    el("div", { class: "controls" }, [sessSelect, refreshBtn, attachCtxBtn, sendMsgBtn]),
  ]);

  const btnSbom = el("button", { type: "button", class: "primary", "data-rpc": "1" }, [
    "Load SBOM Demo",
  ]);
  btnSbom.addEventListener("click", () => void runPresetDemo("sbom"));

  const btnRbac = el("button", { type: "button", "data-rpc": "1" }, ["Load RBAC Demo"]);
  btnRbac.addEventListener("click", () => void runPresetDemo("rbac"));

  const btnWs = el("button", { type: "button", "data-rpc": "1" }, ["Load Workspace Guard"]);
  btnWs.addEventListener("click", () => void runPresetDemo("ws"));

  const demoStrip = el("section", { class: "demo-strip" }, [
    el("span", { class: "demo-strip-label" }, [
      "Deterministic Neuro-Symbolic Presets (fork-isolated Wasm/Native engine):",
    ]),
    el("div", { class: "controls" }, [btnSbom, btnRbac, btnWs]),
  ]);

  const verdictCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("span", { class: "card-title" }, ["Verdict & Violations"]),
    ]),
    el("div", { id: "verdict-reason", class: "reason-box" }),
    el("div", { id: "verdict-evidence", class: "evidence-list hidden" }),
    el("div", { id: "violations-list", class: "viol-list" }),
  ]);

  const proofCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("span", { class: "card-title" }, ["Why-Provenance Proof DAG"]),
      el("span", { id: "proof-meta", class: "chip" }),
    ]),
    el("div", { id: "proof-tree", class: "proof-tree" }),
  ]);

  const runWifBtn = el("button", { type: "button", class: "primary", "data-rpc": "1" }, [
    "Run What-If (fork)",
  ]);
  runWifBtn.addEventListener("click", () => void runWhatIfFromForm());

  const wifCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("span", { class: "card-title" }, ["Counterfactual What-If Simulator"]),
      el("div", { id: "wif-shortcuts", class: "controls" }),
    ]),
    el("div", undefined, [
      el("label", { class: "form-label", for: "wif-add" }, ["add_rows (JSON)"]),
      el("textarea", {
        id: "wif-add",
        class: "code",
        placeholder: '{"RelName": [["col1", "col2"]]}',
      }),
    ]),
    el("div", undefined, [
      el("label", { class: "form-label", for: "wif-retract" }, ["retract_keys (JSON)"]),
      el("textarea", {
        id: "wif-retract",
        class: "code",
        placeholder: '{"RelName": [["key1", "key2"]]}',
      }),
    ]),
    el("div", { class: "controls" }, [runWifBtn]),
    el("div", { id: "wif-output", class: "diff-box hidden" }),
  ]);

  const loadCustomBtn = el("button", { type: "button", class: "primary", "data-rpc": "1" }, [
    "Load Policy",
  ]);
  loadCustomBtn.addEventListener("click", () => void loadCustomPolicy());

  const dlSessionInput = el("input", {
    id: "dl-session",
    type: "text",
    value: "custom",
    placeholder: "session name",
  });

  const dlEditor = el("textarea", { id: "dl-editor", class: "code", style: "min-height:175px" });
  dlEditor.value = DEFAULT_CUSTOM_DL;

  const workbenchDetails = el("details", { id: "dl-workbench", class: "workbench" }, [
    el("summary", undefined, ["Custom .dl Rule Workbench"]),
    el("div", { style: "display:flex;flex-direction:column;gap:8px;margin-top:8px" }, [
      el("div", { class: "controls" }, [
        el("span", { class: "muted" }, ["Session:"]),
        dlSessionInput,
        loadCustomBtn,
      ]),
      dlEditor,
    ]),
  ]);
  if (window.innerWidth >= 760) {
    workbenchDetails.open = true;
  }

  const workbenchCard = el("section", { class: "card" }, [
    workbenchDetails,
    el("div", { id: "policy-diag", class: "diag-box hidden" }),
  ]);

  const grid = el("main", { class: "grid" }, [
    el("div", { class: "col" }, [verdictCard, proofCard]),
    el("div", { class: "col" }, [wifCard, workbenchCard]),
  ]);

  const statusBar = el("footer", { id: "status-bar", class: "status-bar" }, [state.statusMsg]);
  root.append(el("div", { class: "shell" }, [topbar, demoStrip, grid, statusBar]));
}

async function boot(): Promise<void> {
  mountShell();
  render();
  try {
    await app.connect();
    state.connected = true;
    applyHostContext(app.getHostContext());
    const wb = document.getElementById("dl-workbench") as HTMLDetailsElement | null;
    if (wb && window.innerWidth >= 760) {
      wb.open = true;
    }
    const caps = app.getHostCapabilities();
    state.canSendMessage = Boolean(caps?.message);
    state.canUpdateContext = Boolean(caps?.updateModelContext);
    setStatus("Connected to MCP host.");
    render();
    await refreshState();
  } catch (err) {
    setStatus(`Standalone preview (host not attached): ${String(err)}`, false);
    render();
  }
}

void boot();

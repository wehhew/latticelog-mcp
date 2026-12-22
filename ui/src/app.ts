import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps/app-with-deps";

type Lang = "zh" | "en";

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
  added_violations?: Array<{
    violation?: string;
    explain?: { summary?: string; proof?: ProofDag } | null;
  }>;
  resolved_violations?: string[];
  relation_diffs?: Record<string, { added?: string[]; removed?: string[] }>;
  parent_isolated?: boolean;
  eval_us?: number;
}

interface Messages {
  brandSub: string;
  sessionAria: string;
  emptySessionSuffix: string;
  refreshBtn: string;
  attachCtxBtn: string;
  sendMsgBtn: string;
  langTitle: string;
  demoStripLabel: string;
  btnSbom: string;
  btnRbac: string;
  btnWs: string;
  cardViolations: string;
  subEvidence: string;
  emptyVerdict: string;
  explainBtn: string;
  zeroViolations: string;
  cardProof: string;
  noProofYet: string;
  proofAbsent: string;
  proofSummaryTag: string;
  proofPruned: string;
  cardWhatIf: string;
  simVex: string;
  simVexGpl: string;
  simRetractDeny: string;
  labelAddRows: string;
  labelRetractKeys: string;
  runWhatIfBtn: string;
  noViolationChange: string;
  cardWorkbench: string;
  labelSession: string;
  sessionPlaceholder: string;
  loadPolicyBtn: string;
  badgeAllow: string;
  badgeDeny: string;
  badgeEscalate: string;
  badgeReady: string;
  chipEval: (us: number | string) => string;
  chipFacts: (n: number | string) => string;
  chipIters: (n: number | string) => string;
  chipProofs: (n: number | string) => string;
  chipParentIsolated: (ok: boolean) => string;
  proofNodesMeta: (kept: number, total: number, truncated: boolean) => string;
  diffResolved: (label: string) => string;
  diffAdded: (label: string) => string;
  nodeRule: string;
  nodeFact: string;
  nodeNot: string;
  nodeJoin: string;
  nodeWiden: string;
  nodeNarrow: string;
  stConnecting: string;
  stConnected: string;
  stStandalone: (err: string) => string;
  stEvaluating: string;
  stToolErr: string;
  stUpdated: string;
  stCancelled: (reason?: string) => string;
  stNotConnected: string;
  stSynced: string;
  stLoadingSbom: string;
  stSbomReady: string;
  stLoadingRbac: string;
  stRbacReady: string;
  stLoadingWs: string;
  stWsReady: string;
  stInvalidJson: (err: string) => string;
  stRunningWhatIf: (sess: string) => string;
  stWhatIfDone: (before: string, after: string, us: string) => string;
  stExplaining: (label: string) => string;
  stExplained: (label: string) => string;
  stCompiling: (sess: string) => string;
  stCompiled: (sess: string, rules: string) => string;
  stSentChat: string;
  stAttachedCtx: string;
  stRpcFailed: (name: string, err: string) => string;
  stToolFailed: (name: string) => string;
}

const I18N: Record<Lang, Messages> = {
  zh: {
    brandSub: "神经符号策略护栏",
    sessionAria: "策略会话",
    emptySessionSuffix: "空会话",
    refreshBtn: "刷新状态",
    attachCtxBtn: "附加证明到上下文",
    sendMsgBtn: "发送结论到对话",
    langTitle: "切换中英文 / Switch Language",
    demoStripLabel: "一键预设演示（fork 隔离 · Wasm/Native 引擎）：",
    btnSbom: "加载 SBOM 演示",
    btnRbac: "加载 RBAC 演示",
    btnWs: "加载仓库守卫",
    cardViolations: "违例与审查项",
    subEvidence: "命中证据",
    emptyVerdict:
      "尚未执行策略评估。请点击上方一键演示，或依次调用 load_policy -> ingest_json -> check_action。",
    explainBtn: "查看证明",
    zeroViolations: "未发现策略违例。",
    cardProof: "因果证明树 (Proof DAG)",
    noProofYet: "尚未加载因果证明树。",
    proofAbsent: "该元组未推导或无可用证明。",
    proofSummaryTag: "摘要",
    proofPruned: "(已裁剪)",
    cardWhatIf: "What-If 反事实模拟",
    simVex: "模拟 VEX 豁免",
    simVexGpl: "模拟 VEX 豁免并替换 GPL",
    simRetractDeny: "模拟撤销显式拒绝",
    labelAddRows: "新增事实 add_rows (JSON)",
    labelRetractKeys: "回撤主键 retract_keys (JSON)",
    runWhatIfBtn: "运行模拟",
    noViolationChange: "违例集合无变化。",
    cardWorkbench: "自定义规则工作台 (.dl)",
    labelSession: "会话：",
    sessionPlaceholder: "会话名称",
    loadPolicyBtn: "加载规则",
    badgeAllow: "ALLOW · 已放行",
    badgeDeny: "DENY · 已拦截",
    badgeEscalate: "ESCALATE · 需复核",
    badgeReady: "READY · 就绪",
    chipEval: (us) => `耗时 ${us} us`,
    chipFacts: (n) => `事实数 ${n}`,
    chipIters: (n) => `迭代轮次 ${n}`,
    chipProofs: (n) => `证明节点 ${n}`,
    chipParentIsolated: (ok) => (ok ? "父会话零污染" : "父会话已中止"),
    proofNodesMeta: (kept, total, truncated) =>
      `${kept}/${total} 节点${truncated ? "（已裁剪）" : ""}`,
    diffResolved: (label) => `- 已消除: ${label}`,
    diffAdded: (label) => `+ 新增违例: ${label}`,
    nodeRule: "规则推导",
    nodeFact: "原始事实",
    nodeNot: "否定缺失",
    nodeJoin: "聚合计算",
    nodeWiden: "拓宽",
    nodeNarrow: "收窄",
    stConnecting: "正在连接 MCP 宿主...",
    stConnected: "已连接 MCP 宿主。",
    stStandalone: (err) => `独立预览模式（未挂载宿主）：${err}`,
    stEvaluating: "正在执行策略求值...",
    stToolErr: "工具返回错误（详见下方诊断信息）。",
    stUpdated: "已同步工具执行结果。",
    stCancelled: (r) => `工具执行已取消${r ? `：${r}` : "。"}`,
    stNotConnected: "尚未连接 MCP 宿主。",
    stSynced: "已刷新服务端实时会话状态。",
    stLoadingSbom: "正在加载 SBOM CycloneDX 演示...",
    stSbomReady: "SBOM 演示就绪：已检出高危 CVE 与 GPL-3.0 协议冲突。",
    stLoadingRbac: "正在加载 RBAC 多跳角色继承演示...",
    stRbacReady: "RBAC 演示就绪：继承权限已被 ExplicitDeny 拦截。",
    stLoadingWs: "正在加载仓库守卫演示...",
    stWsReady: "仓库守卫就绪：已检出传递发布包影响半径。",
    stInvalidJson: (err) => `What-If 输入 JSON 格式无效：${err}`,
    stRunningWhatIf: (s) => `正在对会话 '${s}' 执行 fork 隔离反事实模拟...`,
    stWhatIfDone: (b, a, us) =>
      `What-If 推演完成：${b.toUpperCase()} -> ${a.toUpperCase()}（父会话零污染，耗时 ${us} us）`,
    stExplaining: (l) => `正在获取 ${l} 的因果证明树...`,
    stExplained: (l) => `已加载 ${l} 的因果证明树。`,
    stCompiling: (s) => `正在编译自定义规则到会话 '${s}'...`,
    stCompiled: (s, rules) => `已加载自定义规则到 '${s}'（共 ${rules} 条规则）。`,
    stSentChat: "已发送裁决摘要到对话。",
    stAttachedCtx: "已附加因果证明到模型上下文。",
    stRpcFailed: (name, err) => `RPC 调用失败 (${name})：${err}`,
    stToolFailed: (name) => `${name} 执行报错，请查看下方诊断信息。`,
  },
  en: {
    brandSub: "Neuro-Symbolic Guardrail",
    sessionAria: "Policy session",
    emptySessionSuffix: "empty",
    refreshBtn: "Refresh",
    attachCtxBtn: "Attach Proof Context",
    sendMsgBtn: "Send Verdict to Chat",
    langTitle: "切换中英文 / Switch Language",
    demoStripLabel:
      "Deterministic Neuro-Symbolic Presets (fork-isolated Wasm/Native engine):",
    btnSbom: "Load SBOM Demo",
    btnRbac: "Load RBAC Demo",
    btnWs: "Load Workspace Guard",
    cardViolations: "Verdict & Violations",
    subEvidence: "Matched Evidence",
    emptyVerdict:
      "No policy evaluated yet. Click a preset demo above or run load_policy -> ingest_json -> check_action.",
    explainBtn: "Explain ->",
    zeroViolations: "Zero violations.",
    cardProof: "Why-Provenance Proof DAG",
    noProofYet: "No Proof DAG loaded yet.",
    proofAbsent: "Tuple absent or no proof available.",
    proofSummaryTag: "summary",
    proofPruned: "(pruned)",
    cardWhatIf: "Counterfactual What-If Simulator",
    simVex: "Sim VEX Exempt",
    simVexGpl: "Sim VEX + Replace GPL",
    simRetractDeny: "Sim Retract ExplicitDeny",
    labelAddRows: "add_rows (JSON)",
    labelRetractKeys: "retract_keys (JSON)",
    runWhatIfBtn: "Run What-If (fork)",
    noViolationChange: "No change in violations.",
    cardWorkbench: "Custom .dl Rule Workbench",
    labelSession: "Session:",
    sessionPlaceholder: "session name",
    loadPolicyBtn: "Load Policy",
    badgeAllow: "ALLOW",
    badgeDeny: "DENY",
    badgeEscalate: "ESCALATE",
    badgeReady: "READY",
    chipEval: (us) => `eval ${us} us`,
    chipFacts: (n) => `facts ${n}`,
    chipIters: (n) => `iters ${n}`,
    chipProofs: (n) => `proofs ${n}`,
    chipParentIsolated: (ok) => `parent_isolated=${String(ok)}`,
    proofNodesMeta: (kept, total, truncated) =>
      `${kept}/${total} nodes${truncated ? " (pruned)" : ""}`,
    diffResolved: (label) => `- RESOLVED: ${label}`,
    diffAdded: (label) => `+ ADDED: ${label}`,
    nodeRule: "RULE",
    nodeFact: "FACT",
    nodeNot: "NOT",
    nodeJoin: "JOIN",
    nodeWiden: "WIDEN",
    nodeNarrow: "NARROW",
    stConnecting: "Connecting to MCP host...",
    stConnected: "Connected to MCP host.",
    stStandalone: (err) => `Standalone preview (host not attached): ${err}`,
    stEvaluating: "Evaluating policy...",
    stToolErr: "Tool returned error (see diagnostic).",
    stUpdated: "Updated from tool result.",
    stCancelled: (r) => `Tool cancelled${r ? `: ${r}` : "."}`,
    stNotConnected: "Not connected to MCP host.",
    stSynced: "Synced live session state.",
    stLoadingSbom: "Loading SBOM CycloneDX demo...",
    stSbomReady: "SBOM Demo ready: critical CVE + GPL-3.0 conflict detected.",
    stLoadingRbac: "Loading RBAC inheritance demo...",
    stRbacReady: "RBAC Demo ready: inherited eng grant blocked by ExplicitDeny.",
    stLoadingWs: "Loading Workspace Guard demo...",
    stWsReady: "Workspace Guard ready: transitive release blast radius detected.",
    stInvalidJson: (err) => `Invalid JSON in What-If input: ${err}`,
    stRunningWhatIf: (s) => `Running fork-isolated simulate_what_if on '${s}'...`,
    stWhatIfDone: (b, a, us) =>
      `What-If: ${b} -> ${a} (parent isolated, ${us} us)`,
    stExplaining: (l) => `Explaining ${l}...`,
    stExplained: (l) => `Loaded Proof DAG for ${l}.`,
    stCompiling: (s) => `Compiling custom policy into session '${s}'...`,
    stCompiled: (s, rules) => `Compiled custom policy into '${s}' (${rules} rules).`,
    stSentChat: "Sent verdict summary to conversation.",
    stAttachedCtx: "Attached proof context for the next model turn.",
    stRpcFailed: (name, err) => `RPC failed (${name}): ${err}`,
    stToolFailed: (name) => `${name} error: see diagnostics below.`,
  },
};

function detectLangFromLocale(locale?: string): Lang {
  return typeof locale === "string" && /^zh/i.test(locale.trim()) ? "zh" : "en";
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
  lang: detectLangFromLocale(
    typeof navigator !== "undefined" ? navigator.language : "en"
  ) as Lang,
  manualLang: false,
  connected: false,
  busy: false,
  activeSession: "default",
  sessions: [] as SessionSummary[],
  verdict: null as VerdictPayload | null,
  activeProof: null as ProofEntry | null,
  activeViolationKey: "" as string,
  whatIf: null as WhatIfPayload | null,
  policyDiag: "" as string,
  statusRender: ((m: Messages) => m.stConnecting) as (m: Messages) => string,
  statusErr: false,
  canSendMessage: false,
  canUpdateContext: false,
};

function t(): Messages {
  return I18N[state.lang];
}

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

function decisionText(dec?: string): string {
  const m = t();
  switch ((dec || "").toLowerCase()) {
    case "allow":
      return m.badgeAllow;
    case "deny":
      return m.badgeDeny;
    case "escalate":
      return m.badgeEscalate;
    case "ready":
    case "":
      return m.badgeReady;
    default:
      return String(dec).toUpperCase();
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

function extractText(res: {
  content?: Array<{ type?: string; text?: string }>;
}): string {
  if (!Array.isArray(res.content)) return "";
  return res.content
    .filter((b) => b.type === "text" && typeof b.text === "string")
    .map((b) => b.text as string)
    .join("\n");
}

function nodeKindBadge(kind: string): [string, string] {
  const m = t();
  switch (kind) {
    case "RuleDerivation":
      return [m.nodeRule, "nk nk-rule"];
    case "EdbFact":
      return [m.nodeFact, "nk nk-fact"];
    case "NegatedAbsence":
      return [m.nodeNot, "nk nk-not"];
    case "LatticeJoin":
      return [m.nodeJoin, "nk nk-join"];
    case "Widened":
      return [m.nodeWiden, "nk nk-other"];
    case "Narrowed":
      return [m.nodeNarrow, "nk nk-other"];
    default:
      return [kind || "NODE", "nk nk-join"];
  }
}

function describeNode(n: Record<string, unknown>): string {
  const kind = String(n.type || "");
  if (kind === "EdbFact") {
    const key = Array.isArray(n.key)
      ? n.key.map((x) => JSON.stringify(x)).join(", ")
      : "";
    return `${String(n.rel || "?")}(${key})`;
  }
  if (kind === "RuleDerivation") {
    const h = (n.head || {}) as Record<string, unknown>;
    const key = Array.isArray(h.key)
      ? h.key.map((x) => JSON.stringify(x)).join(", ")
      : "";
    const val = h.value !== undefined ? `; ${JSON.stringify(h.value)}` : "";
    const rn =
      typeof n.rule_name === "string"
        ? ` <= ${n.rule_name.replace(/\s+/g, " ")}`
        : "";
    return `${String(h.rel || "?")}(${key}${val})${rn}`;
  }
  if (kind === "NegatedAbsence") {
    const kp = Array.isArray(n.key_pattern)
      ? n.key_pattern.map((x) => JSON.stringify(x)).join(", ")
      : "";
    return `not ${String(n.rel || "?")}(${kp}) [${String(n.reason || "absent")}]`;
  }
  if (kind === "LatticeJoin") {
    const key = Array.isArray(n.key)
      ? n.key.map((x) => JSON.stringify(x)).join(", ")
      : "";
    return `${String(n.rel || "?")}(${key}) = ${JSON.stringify(n.value)}`;
  }
  return `${String(n.rel || kind)}`;
}

function childIdsOf(n: Record<string, unknown>): number[] {
  const out: number[] = [];
  const pushArr = (v: unknown) => {
    if (Array.isArray(v)) {
      for (const x of v) if (typeof x === "number") out.push(x);
    }
  };
  const kind = String(n.type || "");
  if (kind === "RuleDerivation") {
    pushArr(n.premises);
    pushArr(n.negations);
  } else if (kind === "LatticeJoin") {
    pushArr(n.inputs);
  } else if (kind === "Widened") {
    if (typeof n.prev_node === "number") out.push(n.prev_node);
    if (typeof n.trigger_node === "number") out.push(n.trigger_node);
  } else if (kind === "Narrowed") {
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
      t().proofPruned,
    ]);
  }
  const [label, cls] = nodeKindBadge(String(n.type || ""));
  const headerChildren: Array<Node | string> = [
    el("span", { class: "nid" }, [`#${id}`]),
    el("span", { class: cls }, [label]),
    describeNode(n),
  ];
  if (seen.has(id) || depth > 14) {
    return el(
      "div",
      {
        class:
          depth === 0 ? "proof-node root proof-leaf" : "proof-node proof-leaf",
      },
      [...headerChildren, seen.has(id) ? " (ref)" : " (...)"]
    );
  }
  const nextSeen = new Set(seen);
  nextSeen.add(id);
  const children = childIdsOf(n);
  if (children.length === 0) {
    return el(
      "div",
      {
        class:
          depth === 0 ? "proof-node root proof-leaf" : "proof-node proof-leaf",
      },
      headerChildren
    );
  }
  const details = el("details", {
    class: depth === 0 ? "proof-node root" : "proof-node",
  });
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

function setStatus(fn: (m: Messages) => string, isErr = false): void {
  state.statusRender = fn;
  state.statusErr = isErr;
  const bar = document.getElementById("status-bar");
  if (bar) {
    bar.textContent = fn(t());
    bar.className = isErr ? "status-bar err" : "status-bar";
  }
}

function setLang(next: Lang, manual: boolean): void {
  if (manual) state.manualLang = true;
  state.lang = next;
  document.documentElement.lang = next === "zh" ? "zh-CN" : "en";
  render();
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
      relation:
        typeof payload.relation === "string" ? payload.relation : undefined,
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

function applyHostContext(
  ctx:
    | {
        locale?: string;
        theme?: "light" | "dark";
        styles?: {
          variables?: Record<string, string | undefined>;
          css?: { fonts?: string };
        };
      }
    | undefined
): void {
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
  if (typeof ctx.locale === "string" && !state.manualLang) {
    const detected = detectLangFromLocale(ctx.locale);
    if (detected !== state.lang) {
      setLang(detected, false);
    }
  }
}

// Register ALL callbacks BEFORE calling app.connect() per SEP-1865 lifecycle rules.
app.ontoolinput = (params) => {
  const args = (params.arguments || {}) as Record<string, unknown>;
  if (typeof args.session === "string" && args.session) {
    state.activeSession = args.session;
  }
  setStatus((m) => m.stEvaluating);
};

app.ontoolresult = (result) => {
  if (result.isError) {
    const txt = extractText(result);
    state.policyDiag = txt;
    setStatus((m) => m.stToolErr, true);
    render();
    return;
  }
  state.policyDiag = "";
  const sc = extractStructured(result);
  if (sc) {
    ingestToolPayload(sc);
    setStatus((m) => m.stUpdated);
  }
};

app.ontoolcancelled = (params) => {
  const reason = params.reason;
  setStatus((m) => m.stCancelled(reason), true);
};

app.onhostcontextchanged = (ctx) => {
  applyHostContext(ctx);
};

async function callServer(
  name: string,
  args: Record<string, unknown>
): Promise<Record<string, unknown> | null> {
  if (!state.connected) {
    setStatus((m) => m.stNotConnected, true);
    return null;
  }
  state.busy = true;
  renderButtonsDisabled();
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (res.isError) {
      const errText = extractText(res) || `${name} failed`;
      state.policyDiag = errText;
      setStatus((m) => m.stToolFailed(name), true);
      render();
      return null;
    }
    state.policyDiag = "";
    const sc = extractStructured(res);
    if (sc) ingestToolPayload(sc);
    return sc;
  } catch (err) {
    const msg = String(err);
    setStatus((m) => m.stRpcFailed(name, msg), true);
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
    setStatus((m) => m.stSynced);
  }
}

async function runPresetDemo(kind: "sbom" | "rbac" | "ws"): Promise<void> {
  state.whatIf = null;
  state.policyDiag = "";
  if (kind === "sbom") {
    setStatus((m) => m.stLoadingSbom);
    const ok = await callServer("load_policy", {
      session: "sbom-demo",
      preset: "sbom_audit",
    });
    if (!ok) return;
    const ing = await callServer("ingest_json", {
      session: "sbom-demo",
      json_data: SBOM_DEMO_CDX,
    });
    if (!ing) return;
    await callServer("check_action", {
      session: "sbom-demo",
      query_relations: ["VulnImpact", "LicenseConflict", "ProdDepth"],
    });
    await refreshState("sbom-demo");
    prefillWhatIf(
      JSON.stringify({
        VexExempt: [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]],
      }),
      ""
    );
    setStatus((m) => m.stSbomReady);
  } else if (kind === "rbac") {
    setStatus((m) => m.stLoadingRbac);
    const ok = await callServer("load_policy", {
      session: "rbac-demo",
      preset: "rbac_audit",
    });
    if (!ok) return;
    const ing = await callServer("ingest_json", {
      session: "rbac-demo",
      json_data: RBAC_DEMO_DATA,
    });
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
    setStatus((m) => m.stRbacReady);
  } else {
    setStatus((m) => m.stLoadingWs);
    const ok = await callServer("load_policy", {
      session: "ws-demo",
      preset: "workspace_guard",
      deny_only: true,
    });
    if (!ok) return;
    const ing = await callServer("ingest_json", {
      session: "ws-demo",
      json_data: WS_DEMO_DATA,
    });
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
    setStatus((m) => m.stWsReady);
  }
}

function prefillWhatIf(addText: string, retractText: string): void {
  const addEl = document.getElementById("wif-add") as HTMLTextAreaElement | null;
  const retEl = document.getElementById(
    "wif-retract"
  ) as HTMLTextAreaElement | null;
  if (addEl) addEl.value = addText;
  if (retEl) retEl.value = retractText;
}

async function runWhatIfFromForm(
  overrideAdd?: Record<string, unknown>,
  overrideRetract?: Record<string, unknown>
): Promise<void> {
  const addEl = document.getElementById("wif-add") as HTMLTextAreaElement | null;
  const retEl = document.getElementById(
    "wif-retract"
  ) as HTMLTextAreaElement | null;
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
    const msg = String(err);
    setStatus((m) => m.stInvalidJson(msg), true);
    return;
  }
  const sess = state.activeSession;
  setStatus((m) => m.stRunningWhatIf(sess));
  const sc = await callServer("simulate_what_if", args);
  if (sc) {
    const b = String(sc.before_decision ?? "?");
    const a = String(sc.after_decision ?? "?");
    const us = String(sc.eval_us ?? "?");
    setStatus((m) => m.stWhatIfDone(b, a, us));
  }
}

async function explainViolation(rel: string, rawTuple: string): Promise<void> {
  const tup = parseTupleString(rawTuple);
  if (!tup) return;
  const label = `${rel}(${tup.join(", ")})`;
  state.activeViolationKey = `${rel}:${rawTuple}`;
  setStatus((m) => m.stExplaining(label));
  await callServer("explain_verdict", {
    session: state.activeSession,
    relation: rel,
    tuple: tup,
    max_nodes: 64,
    max_depth: 32,
  });
  setStatus((m) => m.stExplained(label));
}

async function loadCustomPolicy(): Promise<void> {
  const progEl = document.getElementById(
    "dl-editor"
  ) as HTMLTextAreaElement | null;
  const sessEl = document.getElementById(
    "dl-session"
  ) as HTMLInputElement | null;
  const program = progEl ? progEl.value : "";
  const session = sessEl && sessEl.value.trim() ? sessEl.value.trim() : "custom";
  setStatus((m) => m.stCompiling(session));
  const sc = await callServer("load_policy", { session, program });
  if (sc) {
    state.activeSession = session;
    await refreshState(session);
    const rules = String(sc.rule_count ?? 0);
    setStatus((m) => m.stCompiled(session, rules));
  }
}

async function sendVerdictToChat(): Promise<void> {
  const v = state.verdict;
  if (!v || !state.canSendMessage) return;
  const lines = [
    `LatticeLog Guard (${state.activeSession}): **${(v.decision || "unknown").toUpperCase()}**`,
  ];
  if (v.reason) lines.push(`- ${v.reason}`);
  if (v.proof_summary)
    lines.push(`\n\`\`\`\n${v.proof_summary.slice(0, 1800)}\n\`\`\``);
  try {
    await app.sendMessage({
      role: "user",
      content: [{ type: "text", text: lines.join("\n") }],
    });
    setStatus((m) => m.stSentChat);
  } catch (err) {
    const msg = String(err);
    setStatus((m) => m.stRpcFailed("sendMessage", msg), true);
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
    setStatus((m) => m.stAttachedCtx);
  } catch (err) {
    const msg = String(err);
    setStatus((m) => m.stRpcFailed("updateModelContext", msg), true);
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

function setTextById(id: string, text: string): void {
  const node = document.getElementById(id);
  if (node) node.textContent = text;
}

function render(): void {
  const m = t();

  // Static translated chrome labels
  setTextById("brand-sub", m.brandSub);
  setTextById("btn-refresh", m.refreshBtn);
  setTextById("btn-attach-ctx", m.attachCtxBtn);
  setTextById("btn-send-msg", m.sendMsgBtn);
  setTextById("demo-strip-label", m.demoStripLabel);
  setTextById("btn-demo-sbom", m.btnSbom);
  setTextById("btn-demo-rbac", m.btnRbac);
  setTextById("btn-demo-ws", m.btnWs);
  setTextById("title-violations", m.cardViolations);
  setTextById("label-evidence", m.subEvidence);
  setTextById("title-proof", m.cardProof);
  setTextById("title-whatif", m.cardWhatIf);
  setTextById("label-wif-add", m.labelAddRows);
  setTextById("label-wif-retract", m.labelRetractKeys);
  setTextById("btn-run-wif", m.runWhatIfBtn);
  setTextById("title-workbench", m.cardWorkbench);
  setTextById("label-dl-session", m.labelSession);
  setTextById("btn-load-policy", m.loadPolicyBtn);

  const dlSessionInput = document.getElementById(
    "dl-session"
  ) as HTMLInputElement | null;
  if (dlSessionInput) dlSessionInput.placeholder = m.sessionPlaceholder;

  // Compact 中 / EN toggle button
  const langBtn = document.getElementById("btn-lang");
  if (langBtn) {
    langBtn.setAttribute("title", m.langTitle);
    langBtn.replaceChildren(
      el("span", { class: state.lang === "zh" ? "lang-on" : "" }, ["中"]),
      " / ",
      el("span", { class: state.lang === "en" ? "lang-on" : "" }, ["EN"])
    );
  }

  const decBadge = document.getElementById("decision-badge");
  if (decBadge) {
    const dec = state.verdict?.decision || "ready";
    decBadge.className = decisionClass(dec);
    decBadge.textContent = decisionText(dec);
  }

  const sessSelect = document.getElementById(
    "session-select"
  ) as HTMLSelectElement | null;
  if (sessSelect) {
    sessSelect.setAttribute("aria-label", m.sessionAria);
    sessSelect.replaceChildren();
    const names = state.sessions.map((s) => s.name);
    if (!names.includes(state.activeSession)) {
      names.unshift(state.activeSession);
    }
    for (const n of names) {
      const info = state.sessions.find((s) => s.name === n);
      const opt = el("option", { value: n }, [
        info ? `${n} (${info.preset})` : `${n} (${m.emptySessionSuffix})`,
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
      metricsEl.append(el("span", { class: "chip" }, [m.chipEval(v.eval_us)]));
    }
    if (v?.stats?.total_facts !== undefined) {
      metricsEl.append(
        el("span", { class: "chip" }, [m.chipFacts(v.stats.total_facts)])
      );
    }
    if (v?.stats?.iterations !== undefined) {
      metricsEl.append(
        el("span", { class: "chip" }, [m.chipIters(v.stats.iterations)])
      );
    }
    if (v?.stats?.proof_nodes !== undefined) {
      metricsEl.append(
        el("span", { class: "chip" }, [m.chipProofs(v.stats.proof_nodes)])
      );
    }
  }

  const msgBtn = document.getElementById("btn-send-msg");
  const ctxBtn = document.getElementById("btn-attach-ctx");
  if (msgBtn)
    msgBtn.classList.toggle("hidden", !state.canSendMessage || !state.verdict);
  if (ctxBtn)
    ctxBtn.classList.toggle(
      "hidden",
      !state.canUpdateContext || !state.verdict
    );

  // Verdict, evidence & violations card
  const reasonEl = document.getElementById("verdict-reason");
  const evidenceWrap = document.getElementById("verdict-evidence-wrap");
  const evidenceEl = document.getElementById("verdict-evidence");
  const violEl = document.getElementById("violations-list");
  if (reasonEl && evidenceWrap && evidenceEl && violEl) {
    const v = state.verdict;
    evidenceEl.replaceChildren();
    if (!v) {
      reasonEl.textContent = m.emptyVerdict;
      evidenceWrap.classList.add("hidden");
      violEl.replaceChildren();
    } else {
      reasonEl.textContent = v.reason || `Decision: ${v.decision || "unknown"}`;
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
      evidenceWrap.classList.toggle("hidden", chipCount === 0);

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
            el("span", { class: "muted" }, [m.explainBtn]),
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
            el("span", { class: "muted" }, [m.explainBtn]),
          ]
        );
        btn.addEventListener("click", () => {
          void explainViolation("EscalateReason", e);
        });
        violEl.append(btn);
      }
      if (denies.length === 0 && escs.length === 0) {
        violEl.append(el("div", { class: "muted" }, [m.zeroViolations]));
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
      proofEl.append(el("div", { class: "muted" }, [m.noProofYet]));
    } else if (
      entry.proof &&
      entry.proof.nodes &&
      typeof entry.proof.root === "number"
    ) {
      const p = entry.proof;
      const kept = p.kept_nodes ?? Object.keys(p.nodes).length;
      const total = p.total_nodes ?? Object.keys(p.nodes).length;
      proofMetaEl.textContent = m.proofNodesMeta(
        kept,
        total,
        Boolean(p.truncated)
      );
      proofEl.append(renderProofNode(p.nodes, p.root, 0, new Set()));
    } else if (entry.summary) {
      proofMetaEl.textContent = m.proofSummaryTag;
      proofEl.append(
        el("pre", { style: "margin:0;white-space:pre-wrap" }, [entry.summary])
      );
    } else {
      proofMetaEl.textContent = "";
      proofEl.append(el("div", { class: "muted" }, [m.proofAbsent]));
    }
  }

  // What-If shortcuts
  const quickWifEl = document.getElementById("wif-shortcuts");
  if (quickWifEl) {
    quickWifEl.replaceChildren();
    const preset = activeSessionPreset();
    if (preset === "sbom_audit" || state.activeSession === "sbom-demo") {
      const b1 = el(
        "button",
        { type: "button", class: "ghost", "data-rpc": "1" },
        [m.simVex]
      );
      b1.addEventListener("click", () => {
        const addObj = {
          VexExempt: [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]],
        };
        prefillWhatIf(JSON.stringify(addObj), "");
        void runWhatIfFromForm(addObj, undefined);
      });
      const b2 = el(
        "button",
        { type: "button", class: "ghost", "data-rpc": "1" },
        [m.simVexGpl]
      );
      b2.addEventListener("click", () => {
        const addObj = {
          VexExempt: [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]],
        };
        const retObj = {
          PkgLicense: [["pkg:legacy-codec@0.9.1", "GPL-3.0-only"]],
        };
        prefillWhatIf(JSON.stringify(addObj), JSON.stringify(retObj));
        void runWhatIfFromForm(addObj, retObj);
      });
      quickWifEl.append(b1, b2);
    } else if (preset === "rbac_audit" || state.activeSession === "rbac-demo") {
      const b1 = el(
        "button",
        { type: "button", class: "ghost", "data-rpc": "1" },
        [m.simRetractDeny]
      );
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
        el("span", { class: decisionClass(w.before_decision) }, [
          decisionText(w.before_decision),
        ]),
        el("span", { class: "muted" }, ["->"]),
        el("span", { class: decisionClass(w.after_decision) }, [
          decisionText(w.after_decision),
        ]),
        el("span", { class: "chip" }, [
          m.chipParentIsolated(w.parent_isolated ?? true),
        ]),
        ...(w.eval_us !== undefined
          ? [el("span", { class: "chip" }, [m.chipEval(w.eval_us)])]
          : []),
      ]);
      wifOut.append(header);
      for (const r of w.resolved_violations || []) {
        wifOut.append(
          el("div", { class: "diff-item diff-resolved" }, [
            m.diffResolved(formatViolationLabel(r)),
          ])
        );
      }
      for (const a of w.added_violations || []) {
        wifOut.append(
          el("div", { class: "diff-item diff-added" }, [
            m.diffAdded(formatViolationLabel(a.violation || "")),
          ])
        );
      }
      if (
        (w.resolved_violations?.length ?? 0) === 0 &&
        (w.added_violations?.length ?? 0) === 0
      ) {
        wifOut.append(el("div", { class: "muted" }, [m.noViolationChange]));
      }
    }
  }

  // Diagnostic output: wrap prose lines while keeping exact ^~~~~ caret alignment on source lines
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
          el("div", { class: isSpanLine ? "diag-span" : "diag-prose" }, [
            line || " ",
          ])
        );
      }
    } else {
      diagEl.classList.add("hidden");
    }
  }

  // Status bar
  const bar = document.getElementById("status-bar");
  if (bar) {
    bar.textContent = state.statusRender(m);
    bar.className = state.statusErr ? "status-bar err" : "status-bar";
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

  const sessSelect = el("select", { id: "session-select" });
  sessSelect.addEventListener("change", () => {
    state.activeSession = sessSelect.value;
    void refreshState(state.activeSession);
  });

  const refreshBtn = el("button", {
    id: "btn-refresh",
    type: "button",
    class: "ghost",
    "data-rpc": "1",
  });
  refreshBtn.addEventListener("click", () =>
    void refreshState(state.activeSession)
  );

  const sendMsgBtn = el("button", {
    id: "btn-send-msg",
    type: "button",
    class: "primary hidden",
    "data-rpc": "1",
  });
  sendMsgBtn.addEventListener("click", () => void sendVerdictToChat());

  const attachCtxBtn = el("button", {
    id: "btn-attach-ctx",
    type: "button",
    class: "ghost hidden",
    "data-rpc": "1",
  });
  attachCtxBtn.addEventListener("click", () => void attachProofContext());

  const langBtn = el("button", {
    id: "btn-lang",
    type: "button",
    class: "lang-toggle",
  });
  langBtn.addEventListener("click", () => {
    setLang(state.lang === "zh" ? "en" : "zh", true);
  });

  const topbar = el("header", { class: "topbar" }, [
    el("div", { class: "brand-group" }, [
      logoSvg,
      el("span", { class: "brand-title" }, ["LatticeLog Guard"]),
      el("span", { id: "brand-sub", class: "brand-sub" }),
      el("span", { class: "ver-tag" }, ["v0.2.0"]),
      el("span", { id: "decision-badge", class: "badge badge-ready" }),
      el("div", { id: "metrics-row", class: "metrics-row" }),
    ]),
    el("div", { class: "controls" }, [
      sessSelect,
      refreshBtn,
      attachCtxBtn,
      sendMsgBtn,
      langBtn,
    ]),
  ]);

  const btnSbom = el("button", {
    id: "btn-demo-sbom",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  btnSbom.addEventListener("click", () => void runPresetDemo("sbom"));

  const btnRbac = el("button", {
    id: "btn-demo-rbac",
    type: "button",
    "data-rpc": "1",
  });
  btnRbac.addEventListener("click", () => void runPresetDemo("rbac"));

  const btnWs = el("button", {
    id: "btn-demo-ws",
    type: "button",
    "data-rpc": "1",
  });
  btnWs.addEventListener("click", () => void runPresetDemo("ws"));

  const demoStrip = el("section", { class: "demo-strip" }, [
    el("span", { id: "demo-strip-label", class: "demo-strip-label" }),
    el("div", { class: "controls" }, [btnSbom, btnRbac, btnWs]),
  ]);

  const verdictCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("span", { id: "title-violations", class: "card-title" }),
    ]),
    el("div", { id: "verdict-reason", class: "reason-box" }),
    el("div", { id: "verdict-evidence-wrap", class: "hidden" }, [
      el("div", { id: "label-evidence", class: "form-label" }),
      el("div", { id: "verdict-evidence", class: "evidence-list" }),
    ]),
    el("div", { id: "violations-list", class: "viol-list" }),
  ]);

  const proofCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("span", { id: "title-proof", class: "card-title" }),
      el("span", { id: "proof-meta", class: "chip" }),
    ]),
    el("div", { id: "proof-tree", class: "proof-tree" }),
  ]);

  const runWifBtn = el("button", {
    id: "btn-run-wif",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  runWifBtn.addEventListener("click", () => void runWhatIfFromForm());

  const wifCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("span", { id: "title-whatif", class: "card-title" }),
      el("div", { id: "wif-shortcuts", class: "controls" }),
    ]),
    el("div", undefined, [
      el("label", { id: "label-wif-add", class: "form-label", for: "wif-add" }),
      el("textarea", {
        id: "wif-add",
        class: "code",
        placeholder: '{"RelName": [["col1", "col2"]]}',
      }),
    ]),
    el("div", undefined, [
      el("label", {
        id: "label-wif-retract",
        class: "form-label",
        for: "wif-retract",
      }),
      el("textarea", {
        id: "wif-retract",
        class: "code",
        placeholder: '{"RelName": [["key1", "key2"]]}',
      }),
    ]),
    el("div", { class: "controls" }, [runWifBtn]),
    el("div", { id: "wif-output", class: "diff-box hidden" }),
  ]);

  const loadCustomBtn = el("button", {
    id: "btn-load-policy",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  loadCustomBtn.addEventListener("click", () => void loadCustomPolicy());

  const dlSessionInput = el("input", {
    id: "dl-session",
    type: "text",
    value: "custom",
  });

  const dlEditor = el("textarea", {
    id: "dl-editor",
    class: "code",
    style: "min-height:175px",
  });
  dlEditor.value = DEFAULT_CUSTOM_DL;

  const workbenchDetails = el(
    "details",
    { id: "dl-workbench", class: "workbench" },
    [
      el("summary", { id: "title-workbench" }),
      el(
        "div",
        { style: "display:flex;flex-direction:column;gap:8px;margin-top:8px" },
        [
          el("div", { class: "controls" }, [
            el("span", { id: "label-dl-session", class: "muted" }),
            dlSessionInput,
            loadCustomBtn,
          ]),
          dlEditor,
        ]
      ),
    ]
  );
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

  const statusBar = el("footer", { id: "status-bar", class: "status-bar" });
  root.append(
    el("div", { class: "shell" }, [topbar, demoStrip, grid, statusBar])
  );
}

async function boot(): Promise<void> {
  mountShell();
  document.documentElement.lang = state.lang === "zh" ? "zh-CN" : "en";
  render();
  try {
    await app.connect();
    state.connected = true;
    applyHostContext(app.getHostContext());
    const wb = document.getElementById(
      "dl-workbench"
    ) as HTMLDetailsElement | null;
    if (wb && window.innerWidth >= 760) {
      wb.open = true;
    }
    const caps = app.getHostCapabilities();
    state.canSendMessage = Boolean(caps?.message);
    state.canUpdateContext = Boolean(caps?.updateModelContext);
    setStatus((m) => m.stConnected);
    render();
    await refreshState();
  } catch (err) {
    const msg = String(err);
    setStatus((m) => m.stStandalone(msg), false);
    render();
  }
}

void boot();

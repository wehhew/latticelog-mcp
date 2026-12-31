import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps/app-with-deps";
import { SvgProofDagViewer, type ProofDagData } from "./dag";
import { describeProofNode } from "./proof_fmt";

type Lang = "zh" | "en";
type ProofViewMode = "svg" | "tree" | "json";
type WorkbenchTab = "scan" | "diff" | "custom";

const APP_VERSION = "0.2.2";
const SVG_NS = "http://www.w3.org/2000/svg";

type ProofDag = ProofDagData;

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
  preset?: string;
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
  assurance_level?: string;
  toctou_protected?: boolean;
  snapshot_rev?: number;
  snapshot_cache_hit?: boolean;
  changed_count?: number;
  changed_paths?: string[];
  workspace_dir?: string;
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
  subChangedPaths: string;
  changedMore: (n: number) => string;
  emptyVerdict: string;
  explainBtn: string;
  zeroViolations: string;
  cardProof: string;
  viewSvg: string;
  viewTree: string;
  viewJson: string;
  camFit: string;
  camFocus: string;
  zoomInLabel: string;
  zoomOutLabel: string;
  noProofYet: string;
  proofAbsent: string;
  proofSummaryTag: string;
  proofPruned: string;
  proofRefTag: string;
  proofAbsentReason: string;
  cardWhatIf: string;
  simVex: string;
  simVexGpl: string;
  simRetractDeny: string;
  simWsApprove: string;
  labelAddRows: string;
  labelRetractKeys: string;
  wifAddPlaceholder: string;
  wifRetractPlaceholder: string;
  runWhatIfBtn: string;
  noViolationChange: string;
  verdictDenyBanner: (count: number) => string;
  verdictEscalateBanner: (count: number) => string;
  verdictAllowBanner: string;
  verdictEvaluatedBanner: (session: string) => string;
  chatVerdictHeader: (session: string, dec: string) => string;
  chatAssuranceLine: (level: string, toctou: boolean) => string;
  ctxPrefix: (session: string, dec: string, level: string) => string;
  cardWorkbench: string;
  tabScan: string;
  tabDiff: string;
  tabCustom: string;
  labelWsDir: string;
  wsDirPlaceholder: string;
  labelScanTool: string;
  labelScanTarget: string;
  scanTargetPlaceholder: string;
  labelScanIntent: string;
  scanIntentPlaceholder: string;
  labelDenyOnly: string;
  runScanBtn: string;
  labelDiffPaths: string;
  diffPathsPlaceholder: string;
  labelIncludeIgnored: string;
  labelSkipCache: string;
  runDiffBtn: string;
  labelSession: string;
  sessionPlaceholder: string;
  loadPolicyBtn: string;
  labelCustomFacts: string;
  customFactsPlaceholder: string;
  runCustomAllBtn: string;
  runCustomCheckBtn: string;
  badgeAllow: string;
  badgeDeny: string;
  badgeEscalate: string;
  badgeReady: string;
  assuranceL1a: string;
  assuranceL1b: string;
  assuranceL3: string;
  assuranceTitle: (level: string) => string;
  toctouChip: string;
  toctouTitle: string;
  chipSnap: (rev: number, hit: boolean) => string;
  chipChanged: (n: number) => string;
  chipCollect: (ms: string) => string;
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
  stNeedWsDir: string;
  stNeedScanTarget: string;
  stRunningScan: (dir: string) => string;
  stScanDone: (dec: string) => string;
  stRunningDiff: (dir: string) => string;
  stDiffDone: (dec: string, n: number) => string;
  stRunningCustom: (sess: string) => string;
  stCustomDone: (sess: string, dec: string) => string;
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
    attachCtxBtn: "附加证明上下文",
    sendMsgBtn: "发送结论到对话",
    langTitle: "切换中英文 / Switch Language",
    demoStripLabel: "一键预设演示（fork 隔离 · Wasm/Native 引擎）",
    btnSbom: "加载 SBOM 演示",
    btnRbac: "加载 RBAC 演示",
    btnWs: "加载仓库守卫",
    cardViolations: "裁决与违例项",
    subEvidence: "命中证据",
    subChangedPaths: "变更路径 (L3 audit_diff)",
    changedMore: (n) => `+${n} 项更多`,
    emptyVerdict:
      "尚未执行策略评估。点击上方一键演示，或调用 load_policy -> ingest_json -> check_action / scan_workspace / audit_diff。",
    explainBtn: "查看证明",
    zeroViolations: "未发现策略违例。",
    cardProof: "因果证明图 (Proof DAG)",
    viewSvg: "SVG 图谱",
    viewTree: "树形列表",
    viewJson: "JSON",
    camFit: "适配",
    camFocus: "聚焦",
    zoomInLabel: "放大图谱",
    zoomOutLabel: "缩小图谱",
    noProofYet: "尚未加载因果证明图。",
    proofAbsent: "该元组未推导或无可用证明。",
    proofSummaryTag: "摘要",
    proofPruned: "(已裁剪)",
    proofRefTag: " (复用引用)",
    proofAbsentReason: "基表中不存在",
    cardWhatIf: "What-If 反事实模拟",
    simVex: "模拟 VEX 豁免",
    simVexGpl: "模拟 VEX + 替换 GPL",
    simRetractDeny: "模拟撤销显式拒绝",
    simWsApprove: "模拟用户点名授权",
    labelAddRows: "新增事实 add_rows (JSON)",
    labelRetractKeys: "回撤主键 retract_keys (JSON)",
    wifAddPlaceholder: '{"关系名": [["列1", "列2"]]}',
    wifRetractPlaceholder: '{"关系名": [["主键1", "主键2"]]}',
    runWhatIfBtn: "运行模拟 (fork)",
    noViolationChange: "违例集合无变化。",
    verdictDenyBanner: (n) =>
      `已拦截（DENY）：命中 ${n} 项策略违例，点击下方条目查看因果证明图。`,
    verdictEscalateBanner: (n) =>
      n > 0
        ? `需人工复核（ESCALATE）：命中 ${n} 项待确认风险，请核查后决定是否放行。`
        : "需人工复核（ESCALATE）：当前操作未命中自动放行条件，请人工确认。",
    verdictAllowBanner: "已放行（ALLOW）：零策略违例，满足全部安全约束。",
    verdictEvaluatedBanner: (s) =>
      `会话 '${s}' 求值完成（该规则集未定义 Decision 裁决关系）。`,
    chatVerdictHeader: (s, dec) =>
      `LatticeLog Guard 策略裁决（会话 ${s}）：**${dec}**`,
    chatAssuranceLine: (lvl, toctou) =>
      `- 保证层级：\`${lvl}\`（\`toctou_protected=${String(toctou)}\`）`,
    ctxPrefix: (s, dec, lvl) =>
      `LatticeLog Guard（会话 ${s}）裁决=${dec} 保证层级=${lvl}`,
    cardWorkbench: "交互式策略运行台",
    tabScan: "工作区扫描",
    tabDiff: "差异审计",
    tabCustom: "自定义 .dl",
    labelWsDir: "工作区目录 (workspace_dir)",
    wsDirPlaceholder: "/path/to/repo",
    labelScanTool: "操作类型",
    labelScanTarget: "目标路径或 Shell 命令",
    scanTargetPlaceholder: "例如 src/lib.mbt 或 rm -rf moon.mod",
    labelScanIntent: "用户意图 / 提示词（可选）",
    scanIntentPlaceholder: "例如 仅修改 src/lib.mbt",
    labelDenyOnly: "仅拦截高危 (deny_only)",
    runScanBtn: "运行 scan_workspace",
    labelDiffPaths: "指定变更路径（可选，留空走 git diff）",
    diffPathsPlaceholder: "每行一个相对路径，如\ncore/lib.mbt\n.env",
    labelIncludeIgnored: "审计忽略文件 (.env 等)",
    labelSkipCache: "跳过构建缓存目录",
    runDiffBtn: "运行 audit_diff",
    labelSession: "会话：",
    sessionPlaceholder: "会话名称",
    loadPolicyBtn: "仅加载规则",
    labelCustomFacts: "事实数据 rows (JSON)",
    customFactsPlaceholder: '{"Dep": [["app", "mid"], ["mid", "evil"]], "BlockedPkg": [["evil"]]}',
    runCustomAllBtn: "编译 + 摄入 + 求值",
    runCustomCheckBtn: "摄入 + 求值",
    badgeAllow: "ALLOW · 放行",
    badgeDeny: "DENY · 拦截",
    badgeEscalate: "ESCALATE · 复核",
    badgeReady: "READY · 就绪",
    assuranceL1a: "L1a 辅助审计",
    assuranceL1b: "L1b 宿主前置钩子",
    assuranceL3: "L3 事后差异审计",
    assuranceTitle: (lvl) =>
      `保证层级: ${lvl}。纯用户态 PDP 负责确定性策略判定，内核级 TOCTOU 防护与隔离需宿主 PEP 配合。`,
    toctouChip: "TOCTOU: 宿主 PEP",
    toctouTitle:
      "toctou_protected=false：纯用户态路径 PDP 无法独立消除内核级文件系统竞态，需由宿主 FD/容器 PEP 强制执行。",
    chipSnap: (rev, hit) => `快照 #${rev} · ${hit ? "命中" : "已重建"}`,
    chipChanged: (n) => `变更 ${n} 项`,
    chipCollect: (ms) => `采集 ${ms} ms`,
    chipEval: (us) => `求值 ${us} us`,
    chipFacts: (n) => `事实 ${n}`,
    chipIters: (n) => `迭代 ${n}`,
    chipProofs: (n) => `证明节点 ${n}`,
    chipParentIsolated: (ok) => (ok ? "父会话零污染" : "父会话已中止"),
    proofNodesMeta: (kept, total, truncated) =>
      `${kept}/${total} 节点${truncated ? "（已裁剪）" : ""}`,
    diffResolved: (label) => `- 已消除: ${label}`,
    diffAdded: (label) => `+ 新增违例: ${label}`,
    nodeRule: "规则推导",
    nodeFact: "原始事实",
    nodeNot: "否定缺失",
    nodeJoin: "格合并",
    nodeWiden: "区间拓宽",
    nodeNarrow: "区间收窄",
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
    stInvalidJson: (err) => `输入 JSON 格式无效：${err}`,
    stNeedWsDir: "请填写有效的工作区目录路径 (workspace_dir)。",
    stNeedScanTarget: "请填写目标文件路径或 Shell 命令。",
    stRunningScan: (dir) => `正在对工作区 '${dir}' 执行 scan_workspace...`,
    stScanDone: (dec) => `scan_workspace 完成：裁决=${dec.toUpperCase()}。`,
    stRunningDiff: (dir) => `正在对工作区 '${dir}' 执行 audit_diff...`,
    stDiffDone: (dec, n) => `audit_diff 完成：裁决=${dec.toUpperCase()}（变更 ${n} 项）。`,
    stRunningCustom: (s) => `正在对自定义会话 '${s}' 执行摄入与求值...`,
    stCustomDone: (s, dec) => `自定义会话 '${s}' 求值完成：裁决=${dec.toUpperCase()}。`,
    stRunningWhatIf: (s) => `正在对会话 '${s}' 执行 fork 隔离反事实模拟...`,
    stWhatIfDone: (b, a, us) =>
      `What-If 推演完成：${b.toUpperCase()} -> ${a.toUpperCase()}（父会话零污染，耗时 ${us} us）`,
    stExplaining: (l) => `正在获取 ${l} 的因果证明图...`,
    stExplained: (l) => `已加载 ${l} 的因果证明图。`,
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
    attachCtxBtn: "Attach Proof",
    sendMsgBtn: "Send to Chat",
    langTitle: "切换中英文 / Switch Language",
    demoStripLabel: "Presets (fork-isolated Wasm/Native engine)",
    btnSbom: "Load SBOM Demo",
    btnRbac: "Load RBAC Demo",
    btnWs: "Load Workspace Guard",
    cardViolations: "Verdict & Violations",
    subEvidence: "Matched Evidence",
    subChangedPaths: "Changed Paths (L3 audit_diff)",
    changedMore: (n) => `+${n} more`,
    emptyVerdict:
      "No policy evaluated yet. Pick a preset above or call load_policy -> ingest_json -> check_action / scan_workspace / audit_diff.",
    explainBtn: "Explain ->",
    zeroViolations: "Zero violations.",
    cardProof: "Why-Provenance Proof DAG",
    viewSvg: "SVG Graph",
    viewTree: "Tree",
    viewJson: "JSON",
    camFit: "Fit",
    camFocus: "Focus",
    zoomInLabel: "Zoom in",
    zoomOutLabel: "Zoom out",
    noProofYet: "No Proof DAG loaded yet.",
    proofAbsent: "Tuple absent or no proof available.",
    proofSummaryTag: "summary",
    proofPruned: "(pruned)",
    proofRefTag: " (ref)",
    proofAbsentReason: "not present in stratum",
    cardWhatIf: "Counterfactual What-If Simulator",
    simVex: "Sim VEX Exempt",
    simVexGpl: "Sim VEX + Replace GPL",
    simRetractDeny: "Sim Retract ExplicitDeny",
    simWsApprove: "Sim User-Approved Scope",
    labelAddRows: "add_rows (JSON)",
    labelRetractKeys: "retract_keys (JSON)",
    wifAddPlaceholder: '{"RelName": [["col1", "col2"]]}',
    wifRetractPlaceholder: '{"RelName": [["key1", "key2"]]}',
    runWhatIfBtn: "Run What-If (fork)",
    noViolationChange: "No change in violations.",
    verdictDenyBanner: (n) =>
      `Decision=deny; ${n} violation(s) matched. Click any item below to inspect its Proof DAG.`,
    verdictEscalateBanner: (n) =>
      n > 0
        ? `Decision=escalate; ${n} item(s) require human review.`
        : "Decision=escalate; review required.",
    verdictAllowBanner: "Decision=allow; zero policy violations.",
    verdictEvaluatedBanner: (s) =>
      `Evaluated session '${s}' (no Decision relation).`,
    chatVerdictHeader: (s, dec) => `LatticeLog Guard (${s}): **${dec}**`,
    chatAssuranceLine: (lvl, toctou) =>
      `- Assurance: \`${lvl}\` (\`toctou_protected=${String(toctou)}\`)`,
    ctxPrefix: (s, dec, lvl) =>
      `LatticeLog Guard (${s}) decision=${dec} assurance=${lvl}`,
    cardWorkbench: "Interactive Policy Runner",
    tabScan: "Workspace Scan",
    tabDiff: "Audit Diff",
    tabCustom: "Custom .dl",
    labelWsDir: "Workspace dir (workspace_dir)",
    wsDirPlaceholder: "/path/to/repo",
    labelScanTool: "Tool / Action",
    labelScanTarget: "Target path or shell command",
    scanTargetPlaceholder: "e.g. src/lib.mbt or rm -rf moon.mod",
    labelScanIntent: "User intent / prompt (optional)",
    scanIntentPlaceholder: "e.g. only edit src/lib.mbt",
    labelDenyOnly: "deny_only",
    runScanBtn: "Run scan_workspace",
    labelDiffPaths: "Explicit changed_paths (optional; empty = auto git diff)",
    diffPathsPlaceholder: "One relative path per line, e.g.\ncore/lib.mbt\n.env",
    labelIncludeIgnored: "include_ignored (.env etc.)",
    labelSkipCache: "skip_ignored_cache_dirs",
    runDiffBtn: "Run audit_diff",
    labelSession: "Session:",
    sessionPlaceholder: "session name",
    loadPolicyBtn: "Load Policy",
    labelCustomFacts: "Facts rows (JSON)",
    customFactsPlaceholder: '{"Dep": [["app", "mid"], ["mid", "evil"]], "BlockedPkg": [["evil"]]}',
    runCustomAllBtn: "Load + Ingest + Check",
    runCustomCheckBtn: "Ingest & Check",
    badgeAllow: "ALLOW",
    badgeDeny: "DENY",
    badgeEscalate: "ESCALATE",
    badgeReady: "READY",
    assuranceL1a: "L1a Advisory",
    assuranceL1b: "L1b Pre-Hook",
    assuranceL3: "L3 Post-Audit",
    assuranceTitle: (lvl) =>
      `Assurance level: ${lvl}. Pure user-space PDP computes deterministic verdicts; kernel TOCTOU protection requires a host PEP.`,
    toctouChip: "TOCTOU: Host PEP",
    toctouTitle:
      "toctou_protected=false: user-space path PDP does not independently prevent kernel filesystem races; enforce via host FD/container PEP.",
    chipSnap: (rev, hit) => `snap #${rev} · ${hit ? "hit" : "rebuilt"}`,
    chipChanged: (n) => `changed ${n}`,
    chipCollect: (ms) => `collect ${ms} ms`,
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
    stRbacReady:
      "RBAC Demo ready: inherited eng grant blocked by ExplicitDeny.",
    stLoadingWs: "Loading Workspace Guard demo...",
    stWsReady: "Workspace Guard ready: transitive release blast radius detected.",
    stInvalidJson: (err) => `Invalid JSON input: ${err}`,
    stNeedWsDir: "Please enter a valid workspace_dir path.",
    stNeedScanTarget: "Please enter a target file path or shell command.",
    stRunningScan: (dir) => `Running scan_workspace on '${dir}'...`,
    stScanDone: (dec) => `scan_workspace complete: decision=${dec.toUpperCase()}.`,
    stRunningDiff: (dir) => `Running audit_diff on '${dir}'...`,
    stDiffDone: (dec, n) => `audit_diff complete: decision=${dec.toUpperCase()} (${n} changed).`,
    stRunningCustom: (s) => `Ingesting & checking custom session '${s}'...`,
    stCustomDone: (s, dec) => `Custom session '${s}' evaluated: decision=${dec.toUpperCase()}.`,
    stRunningWhatIf: (s) => `Running fork-isolated simulate_what_if on '${s}'...`,
    stWhatIfDone: (b, a, us) =>
      `What-If: ${b} -> ${a} (parent isolated, ${us} us)`,
    stExplaining: (l) => `Explaining ${l}...`,
    stExplained: (l) => `Loaded Proof DAG for ${l}.`,
    stCompiling: (s) => `Compiling custom policy into session '${s}'...`,
    stCompiled: (s, rules) =>
      `Compiled custom policy into '${s}' (${rules} rules).`,
    stSentChat: "Sent verdict summary to conversation.",
    stAttachedCtx: "Attached proof context for the next model turn.",
    stRpcFailed: (name, err) => `RPC failed (${name}): ${err}`,
    stToolFailed: (name) => `${name} error: see diagnostics below.`,
  },
};

const VIOLATION_LABELS_ZH: Record<string, string> = {
  // SBOM supply-chain audit
  vuln_impact: "高危漏洞波及",
  license_conflict: "开源协议冲突",
  // RBAC access-control audit
  explicit_deny: "显式拒绝策略",
  missing_permission: "缺少访问权限",
  // Workspace guard hard-deny rules
  path_traversal: "路径穿越逃逸",
  outside_workspace: "越界访问工作区外路径",
  secret_access: "敏感凭据/密钥访问",
  symlink_secret_escape: "软链接逃逸至密钥文件",
  symlink_workspace_escape: "软链接逃逸至工作区外",
  symlink_protected_escape: "软链接逃逸至受保护文件",
  protected_file: "触碰受保护关键文件",
  dangerous_command_flag: "高危命令参数",
  delete_untracked_unrecoverable: "删除未跟踪文件（不可恢复）",
  delete_dirty_unrecoverable: "删除未提交修改（不可恢复）",
  transitive_release_impact: "删除波及公开发布包",
  transitive_release_impact_write: "修改波及公开发布包",
  delete_depended_pkg_file: "删除被下游依赖的包文件",
  compound_risk_threshold: "复合风险分超阈值",
  corrupt_manifest: "清单文件损坏（fail-closed）",
  symlink_cycle: "软链接循环",
  invalid_path_syntax: "非法路径语法",
  audit_diff_truncated: "差异审计结果截断",
  deleted_manifest: "关键清单文件被删除",
  unverified_manifest_change: "清单变更未经校验",
  // Workspace guard escalate rules
  deny_only_mode: "仅拦截模式（需人工放行）",
  intent_has_restriction: "用户意图包含限制条件",
  outside_named_needs_confirm: "点名工作区外路径需确认",
  named_uncommitted_needs_review: "点名删除未提交文件需复核",
  requires_intent_verification: "变更操作需核验用户意图",
  ambiguous_intent: "操作意图不明确",
  mbtx_escalated_needs_review: "脚本/工具读取需人工复核",
  no_targets_parsed: "未能解析出目标路径",
};

const RELATION_LABELS_ZH: Record<string, string> = {
  VulnImpact: "漏洞波及",
  LicenseConflict: "协议冲突",
  ProdDepth: "生产依赖跳数",
  EffectiveRole: "生效角色",
  DeniedByPolicy: "策略拒绝",
  AllowedAccess: "允许访问",
  SensitiveAccess: "敏感资源访问",
  ReleaseImpact: "发布包波及",
  TransitiveDepImpact: "传递依赖波及",
  TotalRiskScore: "总风险分",
  TargetRiskTags: "风险标签",
};

const PRESET_LABELS_ZH: Record<string, string> = {
  sbom_audit: "SBOM 审计",
  rbac_audit: "RBAC 审计",
  workspace_guard: "工作区守卫",
  custom: "自定义规则",
};

function detectNavigatorLang(): Lang {
  if (typeof navigator !== "undefined") {
    const list =
      Array.isArray(navigator.languages) && navigator.languages.length > 0
        ? navigator.languages
        : navigator.language
          ? [navigator.language]
          : [];
    if (list.some((loc) => typeof loc === "string" && /^zh/i.test(loc.trim()))) {
      return "zh";
    }
  }
  try {
    const intlLoc = Intl.DateTimeFormat().resolvedOptions().locale;
    if (typeof intlLoc === "string" && /^zh/i.test(intlLoc.trim())) {
      return "zh";
    }
  } catch {
    // ignore Intl failures in minimal environments
  }
  return "en";
}

function formatPresetName(preset: string): string {
  if (state.lang === "zh" && PRESET_LABELS_ZH[preset]) {
    return PRESET_LABELS_ZH[preset];
  }
  return preset;
}

function formatEvidenceRel(rel: string): string {
  if (state.lang === "zh" && RELATION_LABELS_ZH[rel]) {
    return `${RELATION_LABELS_ZH[rel]} (${rel})`;
  }
  return rel;
}

function formatVerdictReason(v: VerdictPayload): string {
  const m = t();
  const raw = v.reason || "";
  if (state.lang !== "zh") {
    return raw || `Decision: ${v.decision || "unknown"}`;
  }
  const dec = (v.decision || "").toLowerCase();
  const denyCount = Array.isArray(v.deny_reasons) ? v.deny_reasons.length : 0;
  const escCount = Array.isArray(v.escalate_reasons)
    ? v.escalate_reasons.length
    : 0;
  if (!raw || raw.startsWith("Decision=deny")) {
    return m.verdictDenyBanner(denyCount);
  }
  if (raw.startsWith("Decision=escalate")) {
    return m.verdictEscalateBanner(escCount);
  }
  if (raw.startsWith("Decision=allow")) {
    return m.verdictAllowBanner;
  }
  if (raw.startsWith("Evaluated session ")) {
    return m.verdictEvaluatedBanner(v.session || state.activeSession);
  }
  if (dec === "deny") return m.verdictDenyBanner(denyCount);
  if (dec === "escalate") return m.verdictEscalateBanner(escCount);
  if (dec === "allow") return m.verdictAllowBanner;
  return raw;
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
  explicit_denies: [
    { subject: "oncall", resource: "prod-db", action: "write" },
  ],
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

const DEFAULT_CUSTOM_FACTS = JSON.stringify(
  {
    Dep: [
      ["app", "mid"],
      ["mid", "evil"],
    ],
    BlockedPkg: [["evil"]],
  },
  null,
  2
);

const state = {
  lang: detectNavigatorLang() as Lang,
  manualLang: false,
  proofView: "svg" as ProofViewMode,
  workbenchTab: "scan" as WorkbenchTab,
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

let dagViewer: SvgProofDagViewer | null = null;
let lastRenderedDagRef: ProofDag | null = null;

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

function makeBrandLogoSvg(): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "brand-mark");
  svg.setAttribute("width", "18");
  svg.setAttribute("height", "18");
  svg.setAttribute("viewBox", "0 0 64 64");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");

  const tile = document.createElementNS(SVG_NS, "rect");
  tile.setAttribute("x", "3");
  tile.setAttribute("y", "3");
  tile.setAttribute("width", "58");
  tile.setAttribute("height", "58");
  tile.setAttribute("rx", "13");
  tile.setAttribute("fill", "var(--ll-surface-2)");
  tile.setAttribute("stroke", "var(--ll-hairline-hi)");
  tile.setAttribute("stroke-width", "3");

  const lambdaMain = document.createElementNS(SVG_NS, "path");
  lambdaMain.setAttribute("d", "M17.5 19 L29 45");
  lambdaMain.setAttribute("stroke", "currentColor");
  lambdaMain.setAttribute("stroke-width", "4.8");
  lambdaMain.setAttribute("stroke-linecap", "round");
  lambdaMain.setAttribute("stroke-linejoin", "round");

  const lambdaLeg = document.createElementNS(SVG_NS, "path");
  lambdaLeg.setAttribute("d", "M23.2 32 L16.2 45");
  lambdaLeg.setAttribute("stroke", "currentColor");
  lambdaLeg.setAttribute("stroke-width", "4.8");
  lambdaLeg.setAttribute("stroke-linecap", "round");
  lambdaLeg.setAttribute("stroke-linejoin", "round");

  const joinOp = document.createElementNS(SVG_NS, "path");
  joinOp.setAttribute("d", "M35.5 29 V45 H48.5 V29");
  joinOp.setAttribute("stroke", "currentColor");
  joinOp.setAttribute("stroke-width", "4.8");
  joinOp.setAttribute("stroke-linecap", "round");
  joinOp.setAttribute("stroke-linejoin", "round");

  const dot = document.createElementNS(SVG_NS, "circle");
  dot.setAttribute("cx", "42");
  dot.setAttribute("cy", "19.5");
  dot.setAttribute("r", "4.6");
  dot.setAttribute("fill", "var(--ll-ok)");

  svg.append(tile, lambdaMain, lambdaLeg, joinOp, dot);
  return svg;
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

function assuranceMeta(level: string): [string, string] {
  const m = t();
  switch (level) {
    case "L1b_host_pre_hook":
      return [m.assuranceL1b, "chip chip-assurance chip-l1b"];
    case "L3_post_audit":
      return [m.assuranceL3, "chip chip-assurance chip-l3"];
    case "L1a_advisory_mcp":
      return [m.assuranceL1a, "chip chip-assurance chip-l1a"];
    default:
      return [level, "chip chip-assurance chip-l1a"];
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
    const code = String(tup[0]);
    const args = tup
      .slice(1)
      .map((x) => String(x))
      .join(", ");
    if (state.lang === "zh" && VIOLATION_LABELS_ZH[code]) {
      return `${VIOLATION_LABELS_ZH[code]} · ${args} [${code}]`;
    }
    return `${code}(${args})`;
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
      return [m.nodeWiden, "nk nk-widen"];
    case "Narrowed":
      return [m.nodeNarrow, "nk nk-narrow"];
    default:
      return [kind || "NODE", "nk nk-rule"];
  }
}

function describeNode(n: Record<string, unknown>): string {
  return describeProofNode(n, state.lang);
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
      [...headerChildren, seen.has(id) ? t().proofRefTag : " (...)"]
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
  { name: "latticelog-guard-ui", version: APP_VERSION },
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
  if (dagViewer) dagViewer.setLang(next);
  render();
}

function setProofView(mode: ProofViewMode): void {
  state.proofView = mode;
  render();
  if (mode === "svg" && dagViewer && state.activeProof?.proof?.nodes) {
    dagViewer.fit();
  }
}

function upsertSessionSummary(
  name: string,
  preset: string,
  decision?: string
): void {
  if (!name) return;
  const idx = state.sessions.findIndex((s) => s.name === name);
  if (idx >= 0) {
    const cur = state.sessions[idx];
    state.sessions[idx] = {
      ...cur,
      preset: preset || cur.preset,
      decision: decision || cur.decision,
    };
  } else {
    state.sessions = [
      ...state.sessions,
      {
        name,
        preset,
        decision,
      },
    ];
  }
}

function ingestToolPayload(payload: Record<string, unknown>): void {
  if (
    !state.manualLang &&
    (payload.lang === "zh" || payload.lang === "en") &&
    payload.lang !== state.lang
  ) {
    state.lang = payload.lang;
    document.documentElement.lang = payload.lang === "zh" ? "zh-CN" : "en";
    if (dagViewer) dagViewer.setLang(payload.lang);
  }
  if (typeof payload.active_session === "string" && payload.active_session) {
    state.activeSession = payload.active_session;
  } else if (typeof payload.session === "string" && payload.session) {
    state.activeSession = payload.session;
  }

  if (Array.isArray(payload.sessions)) {
    state.sessions = (payload.sessions as SessionSummary[]).filter(
      (s) => s && typeof s.name === "string" && s.name.length > 0
    );
  }

  if (
    typeof payload.session === "string" &&
    payload.session &&
    typeof payload.preset === "string" &&
    payload.preset
  ) {
    upsertSessionSummary(
      payload.session,
      payload.preset,
      typeof payload.decision === "string" ? payload.decision : undefined
    );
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
    lastRenderedDagRef = null;
  } else if (Array.isArray(payload.proofs)) {
    const entries = payload.proofs as ProofEntry[];
    if (entries.length > 0) {
      state.activeProof = entries[0];
      lastRenderedDagRef = null;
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
  const prevSession = state.verdict?.session || state.activeSession;
  const nextSession = v.session || state.activeSession;
  if (
    prevSession !== nextSession ||
    state.verdict?.assurance_level !== v.assurance_level ||
    state.verdict?.preset !== v.preset
  ) {
    state.whatIf = null;
  }
  state.verdict = v;
  if (v.session) state.activeSession = v.session;
  if (nextSession) {
    const inferredPreset =
      v.preset ||
      (v.assurance_level === "L3_post_audit" ||
      v.assurance_level === "L1b_host_pre_hook"
        ? "workspace_guard"
        : "");
    upsertSessionSummary(nextSession, inferredPreset, v.decision);
  }
  state.activeViolationKey = "";
  lastRenderedDagRef = null;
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
          variables?: Parameters<typeof applyHostStyleVariables>[0];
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
    const trimmed = ctx.locale.trim();
    if (/^zh/i.test(trimmed)) {
      if (state.lang !== "zh") setLang("zh", false);
    } else if (trimmed && !/^en/i.test(trimmed)) {
      if (state.lang !== "en") setLang("en", false);
    } else {
      const navLang = detectNavigatorLang();
      if (navLang !== state.lang) setLang(navLang, false);
    }
  }
}

// Register ALL callbacks BEFORE calling app.connect() per SEP-1865 lifecycle rules.
app.ontoolinput = (params) => {
  const args = (params.arguments || {}) as Record<string, unknown>;
  if (typeof args.session === "string" && args.session) {
    state.activeSession = args.session;
  }
  if (
    !state.manualLang &&
    (args.lang === "zh" || args.lang === "en") &&
    args.lang !== state.lang
  ) {
    setLang(args.lang, false);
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
  const session =
    sessEl && sessEl.value.trim() ? sessEl.value.trim() : "custom";
  setStatus((m) => m.stCompiling(session));
  const sc = await callServer("load_policy", { session, program });
  if (sc) {
    state.activeSession = session;
    await refreshState(session);
    const rules = String(sc.rule_count ?? 0);
    setStatus((m) => m.stCompiled(session, rules));
  }
}

function setWorkbenchTab(tab: WorkbenchTab): void {
  state.workbenchTab = tab;
  render();
}

async function runWorkspaceScan(): Promise<void> {
  const dirEl = document.getElementById("ws-scan-dir") as HTMLInputElement | null;
  const toolEl = document.getElementById("ws-scan-tool") as HTMLSelectElement | null;
  const targetEl = document.getElementById("ws-scan-target") as HTMLInputElement | null;
  const intentEl = document.getElementById("ws-scan-intent") as HTMLInputElement | null;
  const denyOnlyEl = document.getElementById("ws-scan-deny-only") as HTMLInputElement | null;

  const workspaceDir = (dirEl?.value || "").trim();
  if (!workspaceDir) {
    setStatus((m) => m.stNeedWsDir, true);
    return;
  }
  const target = (targetEl?.value || "").trim();
  if (!target) {
    setStatus((m) => m.stNeedScanTarget, true);
    return;
  }
  const toolName = toolEl?.value || "Read";
  const intent = (intentEl?.value || "").trim();
  const denyOnly = denyOnlyEl ? denyOnlyEl.checked : true;
  const reqObj: Record<string, unknown> = {
    tool_name: toolName,
    detail: target,
    tool_input:
      toolName === "Bash" ? { command: target } : { file_path: target },
  };
  if (intent) reqObj.intent = intent;

  state.whatIf = null;
  setStatus((m) => m.stRunningScan(workspaceDir));
  const session = "ws-scan";
  const sc = await callServer("scan_workspace", {
    session,
    workspace_dir: workspaceDir,
    request: reqObj,
    deny_only: denyOnly,
    auto_load_preset: true,
    auto_check: true,
  });
  if (sc) {
    state.activeSession = session;
    await refreshState(session);
    const dec = String(sc.decision || state.verdict?.decision || "unknown");
    setStatus((m) => m.stScanDone(dec));
  }
}

async function runAuditDiff(): Promise<void> {
  const dirEl = document.getElementById("diff-ws-dir") as HTMLInputElement | null;
  const pathsEl = document.getElementById("diff-paths") as HTMLTextAreaElement | null;
  const ignEl = document.getElementById("diff-include-ignored") as HTMLInputElement | null;
  const cacheEl = document.getElementById("diff-skip-cache") as HTMLInputElement | null;
  const denyOnlyEl = document.getElementById("diff-deny-only") as HTMLInputElement | null;

  const workspaceDir = (dirEl?.value || "").trim();
  if (!workspaceDir) {
    setStatus((m) => m.stNeedWsDir, true);
    return;
  }
  const rawPaths = (pathsEl?.value || "")
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const args: Record<string, unknown> = {
    session: "ws-diff",
    workspace_dir: workspaceDir,
    include_ignored: ignEl ? ignEl.checked : true,
    skip_ignored_cache_dirs: cacheEl ? cacheEl.checked : true,
    deny_only: denyOnlyEl ? denyOnlyEl.checked : true,
  };
  if (rawPaths.length > 0) {
    args.changed_paths = rawPaths;
  }

  state.whatIf = null;
  setStatus((m) => m.stRunningDiff(workspaceDir));
  const sc = await callServer("audit_diff", args);
  if (sc) {
    state.activeSession = "ws-diff";
    await refreshState("ws-diff");
    const dec = String(sc.decision || state.verdict?.decision || "unknown");
    const cnt = Number(sc.changed_count ?? rawPaths.length);
    setStatus((m) => m.stDiffDone(dec, cnt));
  }
}

async function runCustomPolicyFlow(compileFirst: boolean): Promise<void> {
  const progEl = document.getElementById("dl-editor") as HTMLTextAreaElement | null;
  const factsEl = document.getElementById("dl-facts") as HTMLTextAreaElement | null;
  const sessEl = document.getElementById("dl-session") as HTMLInputElement | null;
  const session =
    sessEl && sessEl.value.trim() ? sessEl.value.trim() : "custom";
  const program = progEl ? progEl.value : "";
  const rawFacts = (factsEl?.value || "").trim();

  let parsedRows: Record<string, unknown> | null = null;
  if (rawFacts) {
    try {
      const val = JSON.parse(rawFacts);
      if (!val || typeof val !== "object" || Array.isArray(val)) {
        throw new Error("Expected JSON object mapping RelName -> rows");
      }
      parsedRows = val as Record<string, unknown>;
    } catch (err) {
      setStatus((m) => m.stInvalidJson(String(err)), true);
      return;
    }
  }

  state.whatIf = null;
  if (compileFirst) {
    setStatus((m) => m.stCompiling(session));
    const loaded = await callServer("load_policy", { session, program });
    if (!loaded) return;
  }

  setStatus((m) => m.stRunningCustom(session));
  if (parsedRows) {
    const ing = await callServer("ingest_json", {
      session,
      clear_first: true,
      rows: parsedRows,
    });
    if (!ing) return;
  }

  const checked = await callServer("check_action", {
    session,
    commit: true,
    include_proof_summary: true,
  });
  if (checked) {
    state.activeSession = session;
    await refreshState(session);
    const dec = String(checked.decision || state.verdict?.decision || "evaluated");
    setStatus((m) => m.stCustomDone(session, dec));
  }
}

async function sendVerdictToChat(): Promise<void> {
  const v = state.verdict;
  if (!v || !state.canSendMessage) return;
  const m = t();
  const lines = [
    m.chatVerdictHeader(
      state.activeSession,
      (v.decision || "unknown").toUpperCase()
    ),
  ];
  if (v.assurance_level) {
    lines.push(
      m.chatAssuranceLine(v.assurance_level, Boolean(v.toctou_protected))
    );
  }
  const formattedReason = formatVerdictReason(v);
  if (formattedReason) lines.push(`- ${formattedReason}`);
  if (v.proof_summary)
    lines.push(`\n\`\`\`\n${v.proof_summary.slice(0, 1800)}\n\`\`\``);
  try {
    await app.sendMessage({
      role: "user",
      content: [{ type: "text", text: lines.join("\n") }],
    });
    setStatus((msg) => msg.stSentChat);
  } catch (err) {
    const msg = String(err);
    setStatus((tr) => tr.stRpcFailed("sendMessage", msg), true);
  }
}

async function attachProofContext(): Promise<void> {
  const v = state.verdict;
  if (!v || !state.canUpdateContext) return;
  const m = t();
  const summary =
    state.activeProof?.summary || v.proof_summary || formatVerdictReason(v);
  try {
    await app.updateModelContext({
      content: [
        {
          type: "text",
          text: `${m.ctxPrefix(
            state.activeSession,
            v.decision ?? "unknown",
            v.assurance_level ?? "L1a_advisory_mcp"
          )}\n${summary.slice(0, 2400)}`,
        },
      ],
    });
    setStatus((msg) => msg.stAttachedCtx);
  } catch (err) {
    const msg = String(err);
    setStatus((tr) => tr.stRpcFailed("updateModelContext", msg), true);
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
  setTextById("label-changed-paths", m.subChangedPaths);
  setTextById("label-evidence", m.subEvidence);
  setTextById("title-proof", m.cardProof);
  setTextById("btn-view-svg", m.viewSvg);
  setTextById("btn-view-tree", m.viewTree);
  setTextById("btn-view-json", m.viewJson);
  setTextById("btn-dag-fit", m.camFit);
  setTextById("btn-dag-focus", m.camFocus);
  setTextById("title-whatif", m.cardWhatIf);
  setTextById("label-wif-add", m.labelAddRows);
  setTextById("label-wif-retract", m.labelRetractKeys);
  setTextById("btn-run-wif", m.runWhatIfBtn);
  setTextById("title-workbench", m.cardWorkbench);
  setTextById("btn-wb-scan", m.tabScan);
  setTextById("btn-wb-diff", m.tabDiff);
  setTextById("btn-wb-custom", m.tabCustom);
  setTextById("label-ws-scan-dir", m.labelWsDir);
  setTextById("label-ws-scan-tool", m.labelScanTool);
  setTextById("label-ws-scan-target", m.labelScanTarget);
  setTextById("label-ws-scan-intent", m.labelScanIntent);
  setTextById("label-ws-scan-deny-only", m.labelDenyOnly);
  setTextById("btn-run-scan", m.runScanBtn);
  setTextById("label-diff-ws-dir", m.labelWsDir);
  setTextById("label-diff-paths", m.labelDiffPaths);
  setTextById("label-diff-include-ignored", m.labelIncludeIgnored);
  setTextById("label-diff-skip-cache", m.labelSkipCache);
  setTextById("label-diff-deny-only", m.labelDenyOnly);
  setTextById("btn-run-diff", m.runDiffBtn);
  setTextById("label-dl-session", m.labelSession);
  setTextById("btn-load-policy", m.loadPolicyBtn);
  setTextById("label-dl-facts", m.labelCustomFacts);
  setTextById("btn-run-custom-all", m.runCustomAllBtn);
  setTextById("btn-run-custom-check", m.runCustomCheckBtn);

  document
    .getElementById("btn-wb-scan")
    ?.classList.toggle("active", state.workbenchTab === "scan");
  document
    .getElementById("btn-wb-diff")
    ?.classList.toggle("active", state.workbenchTab === "diff");
  document
    .getElementById("btn-wb-custom")
    ?.classList.toggle("active", state.workbenchTab === "custom");
  document
    .getElementById("wb-panel-scan")
    ?.classList.toggle("hidden", state.workbenchTab !== "scan");
  document
    .getElementById("wb-panel-diff")
    ?.classList.toggle("hidden", state.workbenchTab !== "diff");
  document
    .getElementById("wb-panel-custom")
    ?.classList.toggle("hidden", state.workbenchTab !== "custom");

  const wsScanDirEl = document.getElementById("ws-scan-dir") as HTMLInputElement | null;
  if (wsScanDirEl) {
    wsScanDirEl.placeholder = m.wsDirPlaceholder;
    if (!wsScanDirEl.value && state.verdict?.workspace_dir) {
      wsScanDirEl.value = state.verdict.workspace_dir;
    }
  }
  const wsScanTargetEl = document.getElementById("ws-scan-target") as HTMLInputElement | null;
  if (wsScanTargetEl) wsScanTargetEl.placeholder = m.scanTargetPlaceholder;
  const wsScanIntentEl = document.getElementById("ws-scan-intent") as HTMLInputElement | null;
  if (wsScanIntentEl) wsScanIntentEl.placeholder = m.scanIntentPlaceholder;

  const diffWsDirEl = document.getElementById("diff-ws-dir") as HTMLInputElement | null;
  if (diffWsDirEl) {
    diffWsDirEl.placeholder = m.wsDirPlaceholder;
    if (!diffWsDirEl.value && state.verdict?.workspace_dir) {
      diffWsDirEl.value = state.verdict.workspace_dir;
    }
  }
  const diffPathsEl = document.getElementById("diff-paths") as HTMLTextAreaElement | null;
  if (diffPathsEl) diffPathsEl.placeholder = m.diffPathsPlaceholder;

  const dlSessionInput = document.getElementById(
    "dl-session"
  ) as HTMLInputElement | null;
  if (dlSessionInput) dlSessionInput.placeholder = m.sessionPlaceholder;

  const dlFactsInput = document.getElementById(
    "dl-facts"
  ) as HTMLTextAreaElement | null;
  if (dlFactsInput) dlFactsInput.placeholder = m.customFactsPlaceholder;

  const wifAddInput = document.getElementById(
    "wif-add"
  ) as HTMLTextAreaElement | null;
  if (wifAddInput) wifAddInput.placeholder = m.wifAddPlaceholder;
  const wifRetInput = document.getElementById(
    "wif-retract"
  ) as HTMLTextAreaElement | null;
  if (wifRetInput) wifRetInput.placeholder = m.wifRetractPlaceholder;

  const btnZoomInEl = document.getElementById("btn-dag-zoom-in");
  if (btnZoomInEl) {
    btnZoomInEl.setAttribute("aria-label", m.zoomInLabel);
    btnZoomInEl.setAttribute("title", m.zoomInLabel);
  }
  const btnZoomOutEl = document.getElementById("btn-dag-zoom-out");
  if (btnZoomOutEl) {
    btnZoomOutEl.setAttribute("aria-label", m.zoomOutLabel);
    btnZoomOutEl.setAttribute("title", m.zoomOutLabel);
  }

  // Compact 中文 / EN toggle button
  const langBtn = document.getElementById("btn-lang");
  if (langBtn) {
    langBtn.setAttribute("title", m.langTitle);
    langBtn.replaceChildren(
      el("span", { class: state.lang === "zh" ? "lang-on" : "" }, ["中文"]),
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
    const names = state.sessions
      .map((s) => s.name)
      .filter((n): n is string => typeof n === "string" && n.length > 0);
    if (state.activeSession && !names.includes(state.activeSession)) {
      names.unshift(state.activeSession);
    }
    for (const n of names) {
      const info = state.sessions.find((s) => s.name === n);
      const label =
        info && info.preset
          ? `${n} (${formatPresetName(info.preset)})`
          : `${n} (${m.emptySessionSuffix})`;
      const opt = el("option", { value: n }, [label]);
      if (n === state.activeSession) opt.selected = true;
      sessSelect.append(opt);
    }
  }

  // Telemetry strip: assurance level, TOCTOU boundary, snapshot_rev, changed_count, timings & stats
  const metricsEl = document.getElementById("metrics-row");
  if (metricsEl) {
    metricsEl.replaceChildren();
    const v = state.verdict;
    if (v?.assurance_level) {
      const [alLabel, alCls] = assuranceMeta(v.assurance_level);
      metricsEl.append(
        el(
          "span",
          {
            id: "assurance-badge",
            "data-testid": "assurance-badge",
            class: alCls,
            title: m.assuranceTitle(v.assurance_level),
          },
          [alLabel]
        )
      );
    }
    if (v && v.toctou_protected === false) {
      metricsEl.append(
        el(
          "span",
          {
            "data-testid": "toctou-chip",
            class: "chip chip-toctou",
            title: m.toctouTitle,
          },
          [m.toctouChip]
        )
      );
    }
    if (v?.snapshot_rev !== undefined) {
      const hit = Boolean(v.snapshot_cache_hit);
      metricsEl.append(
        el(
          "span",
          {
            id: "snapshot-chip",
            "data-testid": "snapshot-chip",
            class: hit ? "chip chip-snap-hit" : "chip chip-snap-rebuilt",
          },
          [m.chipSnap(v.snapshot_rev, hit)]
        )
      );
    }
    if (v?.changed_count !== undefined) {
      metricsEl.append(
        el("span", { "data-testid": "changed-count-chip", class: "chip" }, [
          m.chipChanged(v.changed_count),
        ])
      );
    }
    if (v?.collect_us !== undefined) {
      metricsEl.append(
        el("span", { class: "chip" }, [
          m.chipCollect((v.collect_us / 1000).toFixed(2)),
        ])
      );
    }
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

  // Verdict, audit_diff changed_paths, evidence & violations pane
  const reasonEl = document.getElementById("verdict-reason");
  const changedWrap = document.getElementById("changed-paths-wrap");
  const changedList = document.getElementById("changed-paths-list");
  const evidenceWrap = document.getElementById("verdict-evidence-wrap");
  const evidenceEl = document.getElementById("verdict-evidence");
  const violEl = document.getElementById("violations-list");
  if (
    reasonEl &&
    changedWrap &&
    changedList &&
    evidenceWrap &&
    evidenceEl &&
    violEl
  ) {
    const v = state.verdict;
    changedList.replaceChildren();
    evidenceEl.replaceChildren();
    if (!v) {
      reasonEl.textContent = m.emptyVerdict;
      changedWrap.classList.add("hidden");
      evidenceWrap.classList.add("hidden");
      violEl.replaceChildren();
    } else {
      reasonEl.textContent = formatVerdictReason(v);

      // Render audit_diff changed_paths chips when present
      const cPaths = Array.isArray(v.changed_paths) ? v.changed_paths : [];
      if (cPaths.length > 0) {
        const shown = cPaths.slice(0, 14);
        for (const p of shown) {
          changedList.append(el("span", { class: "evidence-chip" }, [p]));
        }
        const totalChanged = v.changed_count ?? cPaths.length;
        if (totalChanged > shown.length) {
          changedList.append(
            el("span", { class: "chip" }, [
              m.changedMore(totalChanged - shown.length),
            ])
          );
        }
        changedWrap.classList.remove("hidden");
      } else {
        changedWrap.classList.add("hidden");
      }

      // Render queried evidence chips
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
              el("strong", undefined, [`${formatEvidenceRel(rel)}: `]),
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
            el("span", undefined, [m.explainBtn]),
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
            el("span", undefined, [m.explainBtn]),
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

  // Proof DAG viewer (SVG Graph | Tree | JSON)
  const proofMetaEl = document.getElementById("proof-meta");
  const viewSwitchEl = document.getElementById("proof-view-switch");
  const svgWrapEl = document.getElementById("proof-svg-wrap");
  const proofTreeEl = document.getElementById("proof-tree");
  const proofJsonEl = document.getElementById("proof-json");
  const proofEmptyEl = document.getElementById("proof-empty");

  const btnViewSvg = document.getElementById("btn-view-svg");
  const btnViewTree = document.getElementById("btn-view-tree");
  const btnViewJson = document.getElementById("btn-view-json");
  if (btnViewSvg) btnViewSvg.classList.toggle("active", state.proofView === "svg");
  if (btnViewTree)
    btnViewTree.classList.toggle("active", state.proofView === "tree");
  if (btnViewJson)
    btnViewJson.classList.toggle("active", state.proofView === "json");

  if (
    proofMetaEl &&
    viewSwitchEl &&
    svgWrapEl &&
    proofTreeEl &&
    proofJsonEl &&
    proofEmptyEl
  ) {
    const entry = state.activeProof;
    const hasDag = Boolean(
      entry?.proof && entry.proof.nodes && typeof entry.proof.root === "number"
    );

    if (!entry) {
      proofMetaEl.textContent = "";
      proofMetaEl.classList.add("hidden");
      viewSwitchEl.classList.add("hidden");
      svgWrapEl.classList.add("hidden");
      proofTreeEl.classList.add("hidden");
      proofJsonEl.classList.add("hidden");
      proofEmptyEl.classList.remove("hidden");
      proofEmptyEl.replaceChildren(el("div", { class: "muted" }, [m.noProofYet]));
    } else if (hasDag && entry.proof && entry.proof.nodes) {
      const p = entry.proof;
      const nodes = entry.proof.nodes;
      const kept = p.kept_nodes ?? Object.keys(nodes).length;
      const total = p.total_nodes ?? Object.keys(nodes).length;
      proofMetaEl.textContent = m.proofNodesMeta(
        kept,
        total,
        Boolean(p.truncated)
      );
      proofMetaEl.classList.remove("hidden");
      viewSwitchEl.classList.remove("hidden");
      proofEmptyEl.classList.add("hidden");

      svgWrapEl.classList.toggle("hidden", state.proofView !== "svg");
      proofTreeEl.classList.toggle("hidden", state.proofView !== "tree");
      proofJsonEl.classList.toggle("hidden", state.proofView !== "json");

      if (state.proofView === "svg" && dagViewer) {
        if (lastRenderedDagRef !== p) {
          lastRenderedDagRef = p;
          dagViewer.render(p);
        }
      } else if (state.proofView === "tree") {
        proofTreeEl.replaceChildren(
          renderProofNode(nodes, p.root as number, 0, new Set())
        );
      } else if (state.proofView === "json") {
        proofJsonEl.textContent = JSON.stringify(p, null, 2);
      }
    } else if (entry.summary) {
      proofMetaEl.textContent = m.proofSummaryTag;
      proofMetaEl.classList.remove("hidden");
      viewSwitchEl.classList.add("hidden");
      svgWrapEl.classList.add("hidden");
      proofTreeEl.classList.add("hidden");
      proofJsonEl.classList.add("hidden");
      proofEmptyEl.classList.remove("hidden");
      proofEmptyEl.replaceChildren(
        el("pre", { class: "proof-json" }, [entry.summary])
      );
    } else {
      proofMetaEl.textContent = "";
      proofMetaEl.classList.add("hidden");
      viewSwitchEl.classList.add("hidden");
      svgWrapEl.classList.add("hidden");
      proofTreeEl.classList.add("hidden");
      proofJsonEl.classList.add("hidden");
      proofEmptyEl.classList.remove("hidden");
      proofEmptyEl.replaceChildren(el("div", { class: "muted" }, [m.proofAbsent]));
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
    } else if (preset === "workspace_guard" || state.activeSession === "ws-demo") {
      const b1 = el(
        "button",
        { type: "button", class: "ghost", "data-rpc": "1" },
        [m.simWsApprove]
      );
      b1.addEventListener("click", () => {
        const addObj = { UserMentionedPath: [["release-app"], ["router"]] };
        prefillWhatIf(JSON.stringify(addObj), "");
        void runWhatIfFromForm(addObj, undefined);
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
        el("span", { class: "chip", "data-testid": "parent-isolated-chip" }, [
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

  const logoSvg = makeBrandLogoSvg();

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
    "data-testid": "lang-toggle",
  });
  langBtn.addEventListener("click", () => {
    setLang(state.lang === "zh" ? "en" : "zh", true);
  });

  const topbar = el("header", { class: "topbar" }, [
    el("div", { class: "brand-group" }, [
      logoSvg,
      el("span", { class: "brand-title" }, ["LatticeLog Guard"]),
      el("span", { id: "brand-sub", class: "brand-sub" }),
      el("span", { class: "ver-tag", "data-testid": "ver-tag" }, [
        `v${APP_VERSION}`,
      ]),
    ]),
    el("div", { class: "controls" }, [
      sessSelect,
      refreshBtn,
      attachCtxBtn,
      sendMsgBtn,
      langBtn,
    ]),
  ]);

  const telemetryStrip = el("section", { class: "telemetry-strip" }, [
    el("span", {
      id: "decision-badge",
      "data-testid": "decision-badge",
      class: "badge badge-ready",
    }),
    el("div", { id: "metrics-row", class: "metrics-row" }),
  ]);

  const btnSbom = el("button", {
    id: "btn-demo-sbom",
    type: "button",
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

  const verdictPane = el("section", { class: "pane" }, [
    el("div", { class: "pane-head" }, [
      el("span", { id: "title-violations", class: "pane-title" }),
    ]),
    el("div", { id: "verdict-reason", class: "reason-box" }),
    el("div", { id: "changed-paths-wrap", class: "hidden" }, [
      el("div", { id: "label-changed-paths", class: "form-label" }),
      el("div", { id: "changed-paths-list", class: "evidence-list" }),
    ]),
    el("div", { id: "verdict-evidence-wrap", class: "hidden" }, [
      el("div", { id: "label-evidence", class: "form-label" }),
      el("div", { id: "verdict-evidence", class: "evidence-list" }),
    ]),
    el("div", { id: "violations-list", class: "viol-list" }),
  ]);

  // Proof DAG pane with SVG | Tree | JSON switcher + Fit/Focus/+/- camera bar
  const btnViewSvg = el("button", {
    id: "btn-view-svg",
    type: "button",
    class: "seg-btn active",
    "data-testid": "view-svg",
  });
  btnViewSvg.addEventListener("click", () => setProofView("svg"));

  const btnViewTree = el("button", {
    id: "btn-view-tree",
    type: "button",
    class: "seg-btn",
    "data-testid": "view-tree",
  });
  btnViewTree.addEventListener("click", () => setProofView("tree"));

  const btnViewJson = el("button", {
    id: "btn-view-json",
    type: "button",
    class: "seg-btn",
    "data-testid": "view-json",
  });
  btnViewJson.addEventListener("click", () => setProofView("json"));

  const btnFit = el("button", {
    id: "btn-dag-fit",
    type: "button",
    class: "dag-cam-btn",
    "data-testid": "dag-fit",
  });
  btnFit.addEventListener("click", () => dagViewer?.fit());

  const btnFocus = el("button", {
    id: "btn-dag-focus",
    type: "button",
    class: "dag-cam-btn",
    "data-testid": "dag-focus",
  });
  btnFocus.addEventListener("click", () => dagViewer?.focusSelected());

  const btnZoomIn = el(
    "button",
    {
      id: "btn-dag-zoom-in",
      type: "button",
      class: "dag-cam-btn",
      "data-testid": "dag-zoom-in",
      "aria-label": "Zoom in",
    },
    ["+"]
  );
  btnZoomIn.addEventListener("click", () => dagViewer?.zoomBy(1.18));

  const btnZoomOut = el(
    "button",
    {
      id: "btn-dag-zoom-out",
      type: "button",
      class: "dag-cam-btn",
      "data-testid": "dag-zoom-out",
      "aria-label": "Zoom out",
    },
    ["-"]
  );
  btnZoomOut.addEventListener("click", () => dagViewer?.zoomBy(0.84));

  const dagLegendEl = el("div", { id: "dag-legend", class: "dag-legend" });
  const dagStageEl = el("div", { id: "dag-stage", class: "dag-stage" });
  const dagInspectorEl = el("div", {
    id: "dag-inspector",
    class: "dag-inspector",
    "data-testid": "dag-inspector",
  });

  dagViewer = new SvgProofDagViewer(
    dagStageEl,
    dagLegendEl,
    dagInspectorEl,
    state.lang
  );

  const proofSvgWrap = el(
    "div",
    {
      id: "proof-svg-wrap",
      class: "hidden",
      style: "display:flex;flex-direction:column;gap:7px",
    },
    [
      el("div", { class: "dag-toolbar" }, [
        dagLegendEl,
        el("div", { class: "dag-cam-btns" }, [
          btnFit,
          btnFocus,
          btnZoomIn,
          btnZoomOut,
        ]),
      ]),
      dagStageEl,
      dagInspectorEl,
    ]
  );

  const proofPane = el("section", { class: "pane" }, [
    el("div", { class: "pane-head" }, [
      el("div", { class: "controls" }, [
        el("span", { id: "title-proof", class: "pane-title" }),
        el("span", { id: "proof-meta", class: "chip hidden" }),
      ]),
      el("div", { id: "proof-view-switch", class: "seg-group hidden" }, [
        btnViewSvg,
        btnViewTree,
        btnViewJson,
      ]),
    ]),
    el("div", { id: "proof-empty" }),
    proofSvgWrap,
    el("div", { id: "proof-tree", class: "proof-tree hidden" }),
    el("pre", { id: "proof-json", class: "proof-json hidden" }),
  ]);

  const runWifBtn = el("button", {
    id: "btn-run-wif",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  runWifBtn.addEventListener("click", () => void runWhatIfFromForm());

  const wifPane = el("section", { class: "pane" }, [
    el("div", { class: "pane-head" }, [
      el("span", { id: "title-whatif", class: "pane-title" }),
      el("div", { id: "wif-shortcuts", class: "controls" }),
    ]),
    el("div", undefined, [
      el("label", {
        id: "label-wif-add",
        class: "form-label",
        for: "wif-add",
      }),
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

  // 3-tab Interactive Runner Workbench (Workspace Scan | Audit Diff | Custom .dl)
  const btnWbScan = el("button", {
    id: "btn-wb-scan",
    type: "button",
    class: "seg-btn active",
    "data-testid": "tab-wb-scan",
  });
  btnWbScan.addEventListener("click", () => setWorkbenchTab("scan"));

  const btnWbDiff = el("button", {
    id: "btn-wb-diff",
    type: "button",
    class: "seg-btn",
    "data-testid": "tab-wb-diff",
  });
  btnWbDiff.addEventListener("click", () => setWorkbenchTab("diff"));

  const btnWbCustom = el("button", {
    id: "btn-wb-custom",
    type: "button",
    class: "seg-btn",
    "data-testid": "tab-wb-custom",
  });
  btnWbCustom.addEventListener("click", () => setWorkbenchTab("custom"));

  // Tab 1: Workspace Scan (`scan_workspace`)
  const wsScanToolSel = el("select", { id: "ws-scan-tool", class: "runner-input" }, [
    el("option", { value: "Read" }, ["Read"]),
    el("option", { value: "Edit" }, ["Edit"]),
    el("option", { value: "Write" }, ["Write"]),
    el("option", { value: "Bash" }, ["Bash"]),
    el("option", { value: "Delete" }, ["Delete"]),
  ]);
  const wsScanDenyOnly = el("input", {
    id: "ws-scan-deny-only",
    type: "checkbox",
  }) as HTMLInputElement;
  wsScanDenyOnly.checked = true;
  const runScanBtn = el("button", {
    id: "btn-run-scan",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  runScanBtn.addEventListener("click", () => void runWorkspaceScan());

  const wbPanelScan = el("div", { id: "wb-panel-scan", class: "runner-panel" }, [
    el("div", { class: "runner-field" }, [
      el("label", { id: "label-ws-scan-dir", class: "form-label", for: "ws-scan-dir" }),
      el("input", { id: "ws-scan-dir", type: "text", class: "runner-input" }),
    ]),
    el("div", { class: "runner-field" }, [
      el("label", { id: "label-ws-scan-tool", class: "form-label", for: "ws-scan-tool" }),
      wsScanToolSel,
    ]),
    el("div", { class: "runner-field" }, [
      el("label", { id: "label-ws-scan-target", class: "form-label", for: "ws-scan-target" }),
      el("input", { id: "ws-scan-target", type: "text", class: "runner-input" }),
    ]),
    el("div", { class: "runner-field" }, [
      el("label", { id: "label-ws-scan-intent", class: "form-label", for: "ws-scan-intent" }),
      el("input", { id: "ws-scan-intent", type: "text", class: "runner-input" }),
    ]),
    el("div", { class: "controls" }, [
      el("label", { class: "check-label" }, [
        wsScanDenyOnly,
        el("span", { id: "label-ws-scan-deny-only" }),
      ]),
      runScanBtn,
    ]),
  ]);

  // Tab 2: Audit Diff (`audit_diff`)
  const diffIncIgn = el("input", {
    id: "diff-include-ignored",
    type: "checkbox",
  }) as HTMLInputElement;
  diffIncIgn.checked = true;
  const diffSkipCache = el("input", {
    id: "diff-skip-cache",
    type: "checkbox",
  }) as HTMLInputElement;
  diffSkipCache.checked = true;
  const diffDenyOnly = el("input", {
    id: "diff-deny-only",
    type: "checkbox",
  }) as HTMLInputElement;
  diffDenyOnly.checked = true;
  const runDiffBtn = el("button", {
    id: "btn-run-diff",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  runDiffBtn.addEventListener("click", () => void runAuditDiff());

  const wbPanelDiff = el(
    "div",
    { id: "wb-panel-diff", class: "runner-panel hidden" },
    [
      el("div", { class: "runner-field" }, [
        el("label", { id: "label-diff-ws-dir", class: "form-label", for: "diff-ws-dir" }),
        el("input", { id: "diff-ws-dir", type: "text", class: "runner-input" }),
      ]),
      el("div", { class: "runner-field" }, [
        el("label", { id: "label-diff-paths", class: "form-label", for: "diff-paths" }),
        el("textarea", { id: "diff-paths", class: "code", style: "min-height:66px" }),
      ]),
      el("div", { class: "controls" }, [
        el("label", { class: "check-label" }, [
          diffIncIgn,
          el("span", { id: "label-diff-include-ignored" }),
        ]),
        el("label", { class: "check-label" }, [
          diffSkipCache,
          el("span", { id: "label-diff-skip-cache" }),
        ]),
        el("label", { class: "check-label" }, [
          diffDenyOnly,
          el("span", { id: "label-diff-deny-only" }),
        ]),
      ]),
      el("div", { class: "controls" }, [runDiffBtn]),
    ]
  );

  // Tab 3: Custom .dl Runner (`load_policy` + `ingest_json` + `check_action`)
  const loadCustomBtn = el("button", {
    id: "btn-load-policy",
    type: "button",
    "data-rpc": "1",
  });
  loadCustomBtn.addEventListener("click", () => void loadCustomPolicy());

  const runCustomAllBtn = el("button", {
    id: "btn-run-custom-all",
    type: "button",
    class: "primary",
    "data-rpc": "1",
  });
  runCustomAllBtn.addEventListener("click", () => void runCustomPolicyFlow(true));

  const runCustomCheckBtn = el("button", {
    id: "btn-run-custom-check",
    type: "button",
    "data-rpc": "1",
  });
  runCustomCheckBtn.addEventListener("click", () => void runCustomPolicyFlow(false));

  const dlSessionInput = el("input", {
    id: "dl-session",
    type: "text",
    value: "custom",
  });

  const dlEditor = el("textarea", {
    id: "dl-editor",
    class: "code",
    style: "min-height:145px",
  });
  dlEditor.value = DEFAULT_CUSTOM_DL;

  const dlFacts = el("textarea", {
    id: "dl-facts",
    class: "code",
    style: "min-height:76px",
  });
  dlFacts.value = DEFAULT_CUSTOM_FACTS;

  const wbPanelCustom = el(
    "div",
    { id: "wb-panel-custom", class: "runner-panel hidden" },
    [
      el("div", { class: "controls" }, [
        el("span", { id: "label-dl-session", class: "muted" }),
        dlSessionInput,
        loadCustomBtn,
      ]),
      dlEditor,
      el("div", { class: "runner-field" }, [
        el("label", { id: "label-dl-facts", class: "form-label", for: "dl-facts" }),
        dlFacts,
      ]),
      el("div", { class: "controls" }, [runCustomAllBtn, runCustomCheckBtn]),
    ]
  );

  const workbenchDetails = el(
    "details",
    { id: "dl-workbench", class: "workbench" },
    [
      el("summary", { id: "title-workbench" }),
      el(
        "div",
        { style: "display:flex;flex-direction:column;gap:8px;margin-top:8px" },
        [
          el("div", { class: "seg-group", "data-testid": "workbench-tabs" }, [
            btnWbScan,
            btnWbDiff,
            btnWbCustom,
          ]),
          wbPanelScan,
          wbPanelDiff,
          wbPanelCustom,
        ]
      ),
    ]
  );
  if (window.innerWidth >= 760) {
    workbenchDetails.open = true;
  }

  const workbenchPane = el("section", { class: "pane" }, [
    workbenchDetails,
    el("div", { id: "policy-diag", class: "diag-box hidden" }),
  ]);

  const grid = el("main", { class: "grid" }, [
    el("div", { class: "col" }, [verdictPane, proofPane]),
    el("div", { class: "col" }, [wifPane, workbenchPane]),
  ]);

  const statusBar = el("footer", { id: "status-bar", class: "status-bar" });
  root.append(
    el("div", { class: "shell" }, [
      topbar,
      telemetryStrip,
      demoStrip,
      grid,
      statusBar,
    ])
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

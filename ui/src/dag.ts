// Zero-dependency, pure-DOM pure-SVG layered topological Proof DAG viewer
// for wehhew/latticelog_mcp v0.2.1 (Carbon Graphite Dark & Swiss Editorial Light).

export type DagLang = "zh" | "en";

export interface ProofDagData {
  version?: number;
  root?: number;
  total_nodes?: number;
  kept_nodes?: number;
  truncated?: boolean;
  nodes?: Record<string, Record<string, unknown>>;
}

interface DagDep {
  id: number;
  kind:
    | "premise"
    | "negation"
    | "join"
    | "widen-prev"
    | "widen-trig"
    | "narrow-prior"
    | "narrow-rhs";
}

interface NodePos {
  x: number;
  y: number;
  cx: number;
  cy: number;
  topY: number;
  botY: number;
  leftX: number;
  rightX: number;
}

interface NodePalette {
  accentVar: string;
  labelVar: string;
  chipClass: string;
  zh: string;
  en: string;
  zhExplain: string;
  enExplain: string;
}

const SVG_NS = "http://www.w3.org/2000/svg";

const NODE_PALETTE: Record<string, NodePalette> = {
  EdbFact: {
    accentVar: "var(--ll-dag-edb)",
    labelVar: "var(--ll-dag-edb-lbl)",
    chipClass: "nk nk-fact",
    zh: "原始事实",
    en: "FACT",
    zhExplain: "输入到引擎的原始基础事实 (EdbFact)。",
    enExplain: "Base input fact loaded directly into the engine (EdbFact).",
  },
  RuleDerivation: {
    accentVar: "var(--ll-dag-rule)",
    labelVar: "var(--ll-dag-rule-lbl)",
    chipClass: "nk nk-rule",
    zh: "规则推导",
    en: "RULE",
    zhExplain: "由 Datalog 规则根据上游前提与否定条件确定性推导得出。",
    enExplain:
      "Deterministically derived by a Datalog rule from its upstream premises and negations.",
  },
  LatticeJoin: {
    accentVar: "var(--ll-dag-join)",
    labelVar: "var(--ll-dag-join-lbl)",
    chipClass: "nk nk-join",
    zh: "格合并",
    en: "JOIN",
    zhExplain: "多条推导路径按半格运算单调合并得到的结果 (LatticeJoin)。",
    enExplain:
      "Monotone semilattice join combining multiple derivation branches (LatticeJoin).",
  },
  Widened: {
    accentVar: "var(--ll-dag-widen)",
    labelVar: "var(--ll-dag-widen-lbl)",
    chipClass: "nk nk-widen",
    zh: "区间拓宽",
    en: "WIDEN",
    zhExplain: "循环达到阈值后执行区间拓宽以确保不动点收敛 (Widened)。",
    enExplain:
      "Interval widening applied after threshold to guarantee fixed-point convergence (Widened).",
  },
  Narrowed: {
    accentVar: "var(--ll-dag-narrow)",
    labelVar: "var(--ll-dag-narrow-lbl)",
    chipClass: "nk nk-narrow",
    zh: "区间收窄",
    en: "NARROW",
    zhExplain: "不动点收敛后执行区间收窄恢复精确边界 (Narrowed)。",
    enExplain:
      "Post-fixpoint interval narrowing restoring tighter bounds (Narrowed).",
  },
  NegatedAbsence: {
    accentVar: "var(--ll-dag-neg)",
    labelVar: "var(--ll-dag-neg-lbl)",
    chipClass: "nk nk-not",
    zh: "否定缺失",
    en: "NOT",
    zhExplain: "分层否定核验目标元组在基表中不存在 (NegatedAbsence)。",
    enExplain:
      "Stratified negation confirming no matching tuple exists in the base relation (NegatedAbsence).",
  },
};

function paletteOf(type: string): NodePalette {
  return NODE_PALETTE[type] || NODE_PALETTE.EdbFact;
}

function svgEl(tag: string, attrs?: Record<string, string | number>): SVGElement {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  return node;
}

function htmlEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  children?: Array<Node | string>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (children) {
    for (const c of children) {
      node.append(typeof c === "string" ? document.createTextNode(c) : c);
    }
  }
  return node;
}

function truncate(s: string, maxLen: number): string {
  if (!s) return "";
  return s.length <= maxLen ? s : `${s.slice(0, maxLen - 1)}…`;
}

export function formatProofValue(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
    return String(v);
  }
  if (Array.isArray(v)) {
    return `{${v.map(formatProofValue).join(", ")}}`;
  }
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    if ("$set" in o && Array.isArray(o.$set)) {
      return `{${o.$set.map(formatProofValue).join(", ")}}`;
    }
    if ("$interval" in o) {
      const iv = o.$interval;
      if (iv === "empty") return "∅";
      if (iv && typeof iv === "object") {
        const ivObj = iv as Record<string, unknown>;
        const lo =
          ivObj.lo === null || ivObj.lo === undefined ? "-∞" : String(ivObj.lo);
        const hi =
          ivObj.hi === null || ivObj.hi === undefined ? "+∞" : String(ivObj.hi);
        return `[${lo}, ${hi}]`;
      }
    }
    if ("$top" in o) return "⊤";
    if ("$custom" in o) {
      const tag = String(o.$custom);
      const payload =
        typeof o.payload === "string" && o.payload.length > 0
          ? `:0x${o.payload}`
          : "";
      return `Custom(#${tag}${payload})`;
    }
  }
  return JSON.stringify(v);
}

function getNodeDeps(node: Record<string, unknown>): DagDep[] {
  const deps: DagDep[] = [];
  const kind = String(node.type || "");
  if (kind === "RuleDerivation") {
    if (Array.isArray(node.premises)) {
      for (const p of node.premises) {
        if (typeof p === "number") deps.push({ id: p, kind: "premise" });
      }
    }
    if (Array.isArray(node.negations)) {
      for (const n of node.negations) {
        if (typeof n === "number") deps.push({ id: n, kind: "negation" });
      }
    }
  } else if (kind === "LatticeJoin") {
    if (Array.isArray(node.inputs)) {
      for (const inp of node.inputs) {
        if (typeof inp === "number") deps.push({ id: inp, kind: "join" });
      }
    }
  } else if (kind === "Widened") {
    if (typeof node.prev_node === "number") {
      deps.push({ id: node.prev_node, kind: "widen-prev" });
    }
    if (typeof node.trigger_node === "number") {
      deps.push({ id: node.trigger_node, kind: "widen-trig" });
    }
  } else if (kind === "Narrowed") {
    if (typeof node.prior_node === "number") {
      deps.push({ id: node.prior_node, kind: "narrow-prior" });
    }
    if (typeof node.rhs_node === "number") {
      deps.push({ id: node.rhs_node, kind: "narrow-rhs" });
    }
  }
  return deps;
}

function getNodeSummary(
  id: number,
  node: Record<string, unknown>,
  lang: DagLang
): { rel: string; title: string; sub: string; full: string } {
  const kind = String(node.type || "");
  const isZh = lang === "zh";
  if (kind === "EdbFact") {
    const keys = Array.isArray(node.key) ? node.key.map(formatProofValue) : [];
    const rel = String(node.rel || "?");
    const title = keys[0] ?? rel;
    let sub =
      node.value !== undefined
        ? `= ${formatProofValue(node.value)}`
        : keys.length >= 2
          ? `→ ${keys.slice(1).join(" · ")}`
          : isZh
            ? `轮次 ${String(node.epoch ?? 0)}`
            : `epoch ${String(node.epoch ?? 0)}`;
    const full = `${rel}(${keys.join(", ")})${node.value !== undefined ? `; ${formatProofValue(node.value)}` : ""}`;
    return { rel, title, sub, full };
  }
  if (kind === "RuleDerivation") {
    const h = (node.head || {}) as Record<string, unknown>;
    const rel = String(h.rel || "?");
    const keys = Array.isArray(h.key) ? h.key.map(formatProofValue) : [];
    const title = keys[0] ?? rel;
    let sub =
      h.value !== undefined
        ? `= ${formatProofValue(h.value)}`
        : keys.length >= 2
          ? `← ${keys.slice(1).join(" · ")}`
          : isZh
            ? `规则 #${String(node.rule_id ?? "?")}`
            : `rule #${String(node.rule_id ?? "?")}`;
    if (Array.isArray(node.aggregates) && node.aggregates.length > 0) {
      const a = node.aggregates[0] as Record<string, unknown>;
      sub = `${String(a.op)}(${String(a.rel)}) = ${formatProofValue(a.result)}`;
    }
    const rn =
      typeof node.rule_name === "string"
        ? ` <= ${node.rule_name.replace(/\s+/g, " ")}`
        : "";
    const full = `${rel}(${keys.join(", ")}${h.value !== undefined ? `; ${formatProofValue(h.value)}` : ""})${rn}`;
    return { rel, title, sub, full };
  }
  if (kind === "LatticeJoin") {
    const rel = String(node.rel || "?");
    const keys = Array.isArray(node.key) ? node.key.map(formatProofValue) : [];
    const val = formatProofValue(node.value);
    return {
      rel,
      title: keys.join(" · ") || rel,
      sub: `⊔ ${val}`,
      full: `${rel}(${keys.join(", ")}) = ${val}`,
    };
  }
  if (kind === "Widened") {
    const rel = String(node.rel || "?");
    const keys = Array.isArray(node.key) ? node.key.map(formatProofValue) : [];
    const val = formatProofValue(node.widened_value);
    return {
      rel,
      title: keys.join(" · ") || rel,
      sub: `∇ ${val} (k=${String(node.threshold_k ?? "?")})`,
      full: `${rel}(${keys.join(", ")}) ∇ ${val}`,
    };
  }
  if (kind === "Narrowed") {
    const rel = String(node.rel || "?");
    const keys = Array.isArray(node.key) ? node.key.map(formatProofValue) : [];
    const val = formatProofValue(node.narrowed_value);
    return {
      rel,
      title: keys.join(" · ") || rel,
      sub: isZh
        ? `Δ ${val} (第 ${String(node.step ?? "?")} 步)`
        : `Δ ${val} (step ${String(node.step ?? "?")})`,
      full: `${rel}(${keys.join(", ")}) Δ ${val}`,
    };
  }
  if (kind === "NegatedAbsence") {
    const rel = `not ${String(node.rel || "?")}`;
    const pat = Array.isArray(node.key_pattern)
      ? node.key_pattern.map(formatProofValue)
      : [];
    const rawReason = String(node.reason || "absent");
    const reason = isZh && rawReason === "absent" ? "基表中不存在" : rawReason;
    return {
      rel,
      title: pat.join(" · ") || rel,
      sub: reason,
      full: `${rel}(${pat.join(", ")}) [${reason}]`,
    };
  }
  return {
    rel: kind || (isZh ? "节点" : "Node"),
    title: `#${id}`,
    sub: "",
    full: `${kind || (isZh ? "节点" : "Node")} #${id}`,
  };
}

export class SvgProofDagViewer {
  private stageEl: HTMLElement;
  private legendEl: HTMLElement;
  private inspectorEl: HTMLElement;
  private lang: DagLang;
  private dag: ProofDagData | null = null;
  private selectedId: number | null = null;
  private scale = 1;
  private tx = 0;
  private ty = 0;
  private contentW = 520;
  private contentH = 260;
  private readonly nodeW = 224;
  private readonly nodeH = 54;
  private viewportG: SVGElement | null = null;
  private nodeElements = new Map<number, SVGElement>();
  private edgeElements: Array<{
    el: SVGElement;
    from: number;
    to: number;
    baseStroke: string;
    baseMarker: string;
  }> = [];
  private posMap = new Map<number, NodePos>();
  private depsMap = new Map<number, DagDep[]>();
  private parentsMap = new Map<number, number[]>();
  private dragging = false;
  private dragStart = { x: 0, y: 0, tx: 0, ty: 0 };
  private horizontal = false;
  private lastStageWidth = 0;

  constructor(
    stageEl: HTMLElement,
    legendEl: HTMLElement,
    inspectorEl: HTMLElement,
    lang: DagLang
  ) {
    this.stageEl = stageEl;
    this.legendEl = legendEl;
    this.inspectorEl = inspectorEl;
    this.lang = lang;
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(() => {
        if (!this.dag) return;
        const w = this.stageEl.getBoundingClientRect().width;
        if (w <= 40 || Math.abs(w - this.lastStageWidth) < 8) return;
        const prevHorizontal = this.horizontal;
        this.lastStageWidth = w;
        const wantHorizontal = this.shouldUseHorizontal(w);
        if (wantHorizontal !== prevHorizontal) {
          this.render(this.dag, this.selectedId);
        } else {
          this.fit();
        }
      });
      ro.observe(this.stageEl);
    }
  }

  private lastMaxDepth = 0;

  private shouldUseHorizontal(stageW: number): boolean {
    return this.lastMaxDepth >= 4 && stageW >= 500;
  }

  public setLang(lang: DagLang): void {
    this.lang = lang;
    if (this.dag) {
      const prevSel = this.selectedId;
      this.render(this.dag, prevSel);
    }
  }

  public render(dag: ProofDagData, preserveSelectedId?: number | null): void {
    this.dag = dag;
    this.nodeElements.clear();
    this.edgeElements = [];
    this.posMap.clear();
    this.depsMap.clear();
    this.parentsMap.clear();

    const nodesMap = dag.nodes || {};
    const ids = Object.keys(nodesMap)
      .map((k) => Number(k))
      .filter((n) => Number.isFinite(n))
      .sort((a, b) => a - b);

    if (ids.length === 0) {
      this.stageEl.replaceChildren();
      this.legendEl.replaceChildren();
      this.inspectorEl.replaceChildren();
      return;
    }

    const rootId =
      typeof dag.root === "number" && nodesMap[String(dag.root)]
        ? dag.root
        : ids[ids.length - 1];

    // Present node types for minimal legend (only show types present in current DAG)
    const presentTypes = new Set<string>();
    for (const id of ids) {
      const n = nodesMap[String(id)];
      if (n && typeof n.type === "string") presentTypes.add(n.type);
    }
    this.renderLegend(presentTypes);

    // 1. Topological depth (leaves = 0, parent = 1 + max dep depth)
    const depth = new Map<number, number>();
    for (const id of ids) this.parentsMap.set(id, []);
    for (const id of ids) {
      const deps = getNodeDeps(nodesMap[String(id)]).filter(
        (d) => nodesMap[String(d.id)] !== undefined
      );
      this.depsMap.set(id, deps);
      let d = 0;
      for (const dep of deps) {
        d = Math.max(d, (depth.get(dep.id) ?? 0) + 1);
        this.parentsMap.get(dep.id)?.push(id);
      }
      depth.set(id, d);
    }

    const maxDepth = Math.max(0, ...depth.values());
    this.lastMaxDepth = maxDepth;
    const rawLayers: number[][] = Array.from({ length: maxDepth + 1 }, () => []);
    for (const id of ids) {
      rawLayers[depth.get(id) ?? 0].push(id);
    }

    // 2. Barycenter sort to reduce edge crossings
    const xIdx = new Map<number, number>();
    rawLayers[0].forEach((id, i) => xIdx.set(id, i));
    for (let l = 1; l <= maxDepth; l++) {
      rawLayers[l].sort((a, b) => {
        const da = this.depsMap.get(a) || [];
        const db = this.depsMap.get(b) || [];
        const avgA = da.length
          ? da.reduce((s, x) => s + (xIdx.get(x.id) ?? 0), 0) / da.length
          : 0;
        const avgB = db.length
          ? db.reduce((s, x) => s + (xIdx.get(x.id) ?? 0), 0) / db.length
          : 0;
        return avgA - avgB || a - b;
      });
      rawLayers[l].forEach((id, i) => xIdx.set(id, i));
    }

    const stageRect = this.stageEl.getBoundingClientRect();
    const stageW = stageRect.width > 40 ? stageRect.width : 640;
    this.lastStageWidth = stageW;
    this.horizontal = this.shouldUseHorizontal(stageW);

    if (this.horizontal) {
      // Left-to-Right layout: maximizes legibility on wide aspect-ratio IDE panes
      const MAX_PER_COL = 4;
      const cols: Array<{ ids: number[]; staggered: boolean }> = [];
      for (let l = 0; l <= maxDepth; l++) {
        const layer = rawLayers[l];
        if (layer.length <= MAX_PER_COL) {
          cols.push({ ids: layer, staggered: false });
        } else {
          for (let i = 0; i < layer.length; i += MAX_PER_COL) {
            cols.push({
              ids: layer.slice(i, i + MAX_PER_COL),
              staggered: i > 0,
            });
          }
        }
      }
      const gapX = 24;
      const staggerGapX = 14;
      const gapY = 12;
      const pad = 18;
      const maxRows = Math.max(1, ...cols.map((c) => c.ids.length));
      const totalH = Math.max(
        220,
        maxRows * (this.nodeH + gapY) - gapY + pad * 2
      );
      let curX = pad;
      cols.forEach((col, cIdx) => {
        if (cIdx > 0) curX += col.staggered ? staggerGapX : gapX;
        const colH = col.ids.length * (this.nodeH + gapY) - gapY;
        const startY = (totalH - colH) / 2;
        col.ids.forEach((id, i) => {
          const y = startY + i * (this.nodeH + gapY);
          this.posMap.set(id, {
            x: curX,
            y,
            cx: curX + this.nodeW / 2,
            cy: y + this.nodeH / 2,
            topY: y,
            botY: y + this.nodeH,
            leftX: curX,
            rightX: curX + this.nodeW,
          });
        });
        curX += this.nodeW;
      });
      this.contentW = Math.max(420, curX + pad);
      this.contentH = totalH;
    } else {
      // Top-Down layout: crisp for compact proofs and narrow <= 500px sidebars
      const MAX_PER_ROW = 3;
      const rows: Array<{ ids: number[]; staggered: boolean }> = [];
      for (let l = 0; l <= maxDepth; l++) {
        const layer = rawLayers[l];
        if (layer.length <= MAX_PER_ROW) {
          rows.push({ ids: layer, staggered: false });
        } else {
          for (let i = 0; i < layer.length; i += MAX_PER_ROW) {
            rows.push({
              ids: layer.slice(i, i + MAX_PER_ROW),
              staggered: i > 0,
            });
          }
        }
      }

      const gapX = 24;
      const gapY = 40;
      const staggerGapY = 18;
      const pad = 24;
      const maxCols = Math.max(1, ...rows.map((r) => r.ids.length));
      const totalW = Math.max(
        340,
        maxCols * (this.nodeW + gapX) - gapX + pad * 2
      );

      let curY = pad;
      rows.forEach((row, rIdx) => {
        if (rIdx > 0) curY += row.staggered ? staggerGapY : gapY;
        const rowW = row.ids.length * (this.nodeW + gapX) - gapX;
        const startX = (totalW - rowW) / 2;
        row.ids.forEach((id, i) => {
          const x = startX + i * (this.nodeW + gapX);
          this.posMap.set(id, {
            x,
            y: curY,
            cx: x + this.nodeW / 2,
            cy: curY + this.nodeH / 2,
            topY: curY,
            botY: curY + this.nodeH,
            leftX: x,
            rightX: x + this.nodeW,
          });
        });
        curY += this.nodeH;
      });
      this.contentW = totalW;
      this.contentH = Math.max(200, curY + pad);
    }

    // 4. Construct pure SVG DOM via createElementNS (no raw HTML injection)
    const svg = svgEl("svg", {
      class: "dag-svg",
      width: "100%",
      height: "100%",
      "data-testid": "proof-dag-svg",
      role: "img",
      "aria-label":
        this.lang === "zh" ? "因果证明有向无环图" : "Why-Provenance Proof DAG",
    });

    const defs = svgEl("defs");
    const makeMarker = (id: string, fillVar: string) => {
      const m = svgEl("marker", {
        id,
        viewBox: "0 0 10 10",
        refX: 9,
        refY: 5,
        markerWidth: 5.5,
        markerHeight: 5.5,
        orient: "auto-start-reverse",
      });
      m.appendChild(
        svgEl("path", { d: "M 0 1.2 L 9 5 L 0 8.8 z", fill: fillVar })
      );
      return m;
    };
    defs.appendChild(makeMarker("ll-arrow-premise", "var(--ll-dag-edge)"));
    defs.appendChild(makeMarker("ll-arrow-negation", "var(--ll-dag-neg)"));
    defs.appendChild(makeMarker("ll-arrow-join", "var(--ll-dag-join)"));
    defs.appendChild(makeMarker("ll-arrow-widen", "var(--ll-dag-widen)"));
    defs.appendChild(makeMarker("ll-arrow-narrow", "var(--ll-dag-narrow)"));
    defs.appendChild(makeMarker("ll-arrow-active", "var(--ll-accent)"));
    svg.appendChild(defs);

    const vp = svgEl("g", { class: "dag-viewport" });
    this.viewportG = vp;
    svg.appendChild(vp);

    const edgesG = svgEl("g", { class: "dag-edges" });
    const nodesG = svgEl("g", { class: "dag-nodes" });
    vp.appendChild(edgesG);
    vp.appendChild(nodesG);

    // Draw smooth cubic Bezier edges
    for (const id of ids) {
      const target = this.posMap.get(id);
      const deps = this.depsMap.get(id) || [];
      for (const dep of deps) {
        const src = this.posMap.get(dep.id);
        if (!src || !target) continue;
        let d: string;
        if (this.horizontal) {
          const distX = target.leftX - src.rightX;
          const dx = Math.max(18, Math.min(54, Math.abs(distX) * 0.5));
          d = `M ${src.rightX} ${src.cy} C ${src.rightX + dx} ${src.cy}, ${target.leftX - dx} ${target.cy}, ${target.leftX - 2} ${target.cy}`;
        } else {
          const distY = target.topY - src.botY;
          const dy = Math.max(16, Math.min(48, Math.abs(distY) * 0.52));
          d = `M ${src.cx} ${src.botY} C ${src.cx} ${src.botY + dy}, ${target.cx} ${target.topY - dy}, ${target.cx} ${target.topY - 2}`;
        }

        let stroke = "var(--ll-dag-edge)";
        let marker = "url(#ll-arrow-premise)";
        let dash = "";
        if (dep.kind === "negation") {
          stroke = "var(--ll-dag-neg)";
          marker = "url(#ll-arrow-negation)";
          dash = "4 3";
        } else if (dep.kind === "join") {
          stroke = "var(--ll-dag-join)";
          marker = "url(#ll-arrow-join)";
        } else if (dep.kind === "widen-prev" || dep.kind === "widen-trig") {
          stroke = "var(--ll-dag-widen)";
          marker = "url(#ll-arrow-widen)";
        } else if (dep.kind === "narrow-prior" || dep.kind === "narrow-rhs") {
          stroke = "var(--ll-dag-narrow)";
          marker = "url(#ll-arrow-narrow)";
          if (dep.kind === "narrow-rhs") dash = "4 3";
        }

        const pathEl = svgEl("path", {
          d,
          fill: "none",
          stroke,
          "stroke-width": 1.3,
          "marker-end": marker,
          class: "dag-edge",
          "data-from": dep.id,
          "data-to": id,
        });
        if (dash) pathEl.setAttribute("stroke-dasharray", dash);
        edgesG.appendChild(pathEl);
        this.edgeElements.push({
          el: pathEl,
          from: dep.id,
          to: id,
          baseStroke: stroke,
          baseMarker: marker,
        });
      }
    }

    // Draw nodes
    const rootSuffix = this.lang === "zh" ? "根" : "ROOT";
    for (const id of ids) {
      const node = nodesMap[String(id)];
      const p = this.posMap.get(id);
      if (!p) continue;
      const typeStr = String(node.type || "EdbFact");
      const pal = paletteOf(typeStr);
      const isRoot = id === rootId;
      const summary = getNodeSummary(id, node, this.lang);

      const g = svgEl("g", {
        class: `dag-node${isRoot ? " is-root" : ""}`,
        transform: `translate(${p.x}, ${p.y})`,
        "data-node-id": id,
        "data-node-type": typeStr,
        tabindex: 0,
      });

      g.appendChild(
        svgEl("rect", {
          class: "dag-node-box",
          x: 0,
          y: 0,
          width: this.nodeW,
          height: this.nodeH,
          rx: 4,
        })
      );

      // Left 3px semantic accent bar
      g.appendChild(
        svgEl("rect", {
          x: 0,
          y: 0,
          width: 3,
          height: this.nodeH,
          rx: 1.5,
          fill: pal.accentVar,
        })
      );

      const typeLabel = this.lang === "zh" ? pal.zh : pal.en;
      const relPart = summary.rel ? ` · ${summary.rel}` : "";
      const badgeStr = truncate(
        isRoot
          ? `#${id} · ${typeLabel}${relPart} · ${rootSuffix}`
          : `#${id} · ${typeLabel}${relPart}`,
        32
      );
      const badgeEl = svgEl("text", {
        x: 10,
        y: 15,
        fill: pal.labelVar,
        "font-size": 9.5,
        "font-weight": 600,
        "font-family": "var(--ll-mono)",
      });
      badgeEl.textContent = badgeStr;
      g.appendChild(badgeEl);

      const titleEl = svgEl("text", {
        x: 10,
        y: 31,
        fill: "var(--ll-fg)",
        "font-size": 11,
        "font-weight": 600,
        "font-family": "var(--ll-mono)",
      });
      titleEl.textContent = truncate(summary.title, 29);
      g.appendChild(titleEl);

      const subEl = svgEl("text", {
        x: 10,
        y: 45,
        fill: "var(--ll-fg-dim)",
        "font-size": 10,
        "font-family": "var(--ll-mono)",
      });
      subEl.textContent = truncate(summary.sub, 31);
      g.appendChild(subEl);

      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        this.selectNode(id);
      });
      g.addEventListener("keydown", (ev) => {
        const kev = ev as KeyboardEvent;
        if (kev.key === "Enter" || kev.key === " ") {
          kev.preventDefault();
          this.selectNode(id);
        }
      });

      nodesG.appendChild(g);
      this.nodeElements.set(id, g);
    }

    this.stageEl.replaceChildren(svg);
    this.bindPanZoom(svg);

    const initialSel =
      preserveSelectedId !== undefined &&
      preserveSelectedId !== null &&
      nodesMap[String(preserveSelectedId)]
        ? preserveSelectedId
        : rootId;
    this.selectNode(initialSel);
    this.fit();
  }

  private renderLegend(presentTypes: Set<string>): void {
    this.legendEl.replaceChildren();
    const order = [
      "EdbFact",
      "RuleDerivation",
      "LatticeJoin",
      "Widened",
      "Narrowed",
      "NegatedAbsence",
    ];
    for (const typeKey of order) {
      if (!presentTypes.has(typeKey)) continue;
      const pal = paletteOf(typeKey);
      const dot = htmlEl("span", "legend-dot");
      dot.style.background = pal.accentVar;
      const label = this.lang === "zh" ? pal.zh : pal.en;
      const item = htmlEl("span", "legend-item", [dot, label]);
      item.title = this.lang === "zh" ? pal.zhExplain : pal.enExplain;
      this.legendEl.append(item);
    }
  }

  private bindPanZoom(svg: SVGElement): void {
    svg.addEventListener("pointerdown", (ev) => {
      const pev = ev as PointerEvent;
      if ((pev.target as Element | null)?.closest(".dag-node")) return;
      this.dragging = true;
      this.dragStart = {
        x: pev.clientX,
        y: pev.clientY,
        tx: this.tx,
        ty: this.ty,
      };
      svg.setPointerCapture(pev.pointerId);
    });
    svg.addEventListener("pointermove", (ev) => {
      if (!this.dragging) return;
      const pev = ev as PointerEvent;
      this.tx = this.dragStart.tx + (pev.clientX - this.dragStart.x);
      this.ty = this.dragStart.ty + (pev.clientY - this.dragStart.y);
      this.applyTransform();
    });
    const endDrag = () => {
      this.dragging = false;
    };
    svg.addEventListener("pointerup", endDrag);
    svg.addEventListener("pointercancel", endDrag);
    svg.addEventListener(
      "wheel",
      (ev) => {
        const wev = ev as WheelEvent;
        wev.preventDefault();
        const factor = wev.deltaY < 0 ? 1.12 : 0.89;
        this.zoomBy(factor);
      },
      { passive: false }
    );
  }

  public fit(): void {
    const rect = this.stageEl.getBoundingClientRect();
    const w = rect.width > 40 ? rect.width : 480;
    const h = rect.height > 40 ? rect.height : 260;
    const s = Math.min((w - 16) / this.contentW, (h - 16) / this.contentH, 1.05);
    this.scale = Math.max(0.18, s);
    this.tx = (w - this.contentW * this.scale) / 2;
    this.ty = (h - this.contentH * this.scale) / 2;
    this.applyTransform();
  }

  public focusSelected(): void {
    if (!this.dag) return;
    const targetId =
      this.selectedId ??
      (typeof this.dag.root === "number" ? this.dag.root : null);
    if (targetId === null) {
      this.fit();
      return;
    }
    const p = this.posMap.get(targetId);
    if (!p) {
      this.fit();
      return;
    }
    const rect = this.stageEl.getBoundingClientRect();
    const w = rect.width > 40 ? rect.width : 480;
    const h = rect.height > 40 ? rect.height : 260;
    this.scale = Math.min(1.05, Math.max(0.75, w / (this.nodeW * 2.1)));
    this.tx = w / 2 - p.cx * this.scale;
    this.ty = h / 2 - (p.y + this.nodeH / 2) * this.scale;
    this.applyTransform();
  }

  public zoomBy(factor: number): void {
    const rect = this.stageEl.getBoundingClientRect();
    const cx = (rect.width > 40 ? rect.width : 480) / 2;
    const cy = (rect.height > 40 ? rect.height : 260) / 2;
    const nextScale = Math.max(0.3, Math.min(2.2, this.scale * factor));
    const ratio = nextScale / this.scale;
    this.tx = cx - (cx - this.tx) * ratio;
    this.ty = cy - (cy - this.ty) * ratio;
    this.scale = nextScale;
    this.applyTransform();
  }

  private applyTransform(): void {
    if (!this.viewportG) return;
    this.viewportG.setAttribute(
      "transform",
      `translate(${this.tx.toFixed(1)}, ${this.ty.toFixed(1)}) scale(${this.scale.toFixed(3)})`
    );
  }

  public selectNode(id: number): void {
    if (!this.dag?.nodes?.[String(id)]) return;
    this.selectedId = id;

    // Highlight causal chain (ancestors + descendants of selected node)
    const chain = new Set<number>([id]);
    const walkDeps = (cur: number) => {
      for (const d of this.depsMap.get(cur) || []) {
        if (!chain.has(d.id)) {
          chain.add(d.id);
          walkDeps(d.id);
        }
      }
    };
    const walkParents = (cur: number) => {
      for (const p of this.parentsMap.get(cur) || []) {
        if (!chain.has(p)) {
          chain.add(p);
          walkParents(p);
        }
      }
    };
    walkDeps(id);
    walkParents(id);

    for (const [nid, g] of this.nodeElements.entries()) {
      g.classList.toggle("is-selected", nid === id);
      g.classList.toggle("is-dimmed", !chain.has(nid));
    }
    for (const edge of this.edgeElements) {
      const active = chain.has(edge.from) && chain.has(edge.to);
      edge.el.classList.toggle("is-dimmed", !active);
      edge.el.setAttribute(
        "stroke",
        active && (edge.from === id || edge.to === id)
          ? "var(--ll-accent)"
          : edge.baseStroke
      );
      edge.el.setAttribute(
        "marker-end",
        active && (edge.from === id || edge.to === id)
          ? "url(#ll-arrow-active)"
          : edge.baseMarker
      );
    }

    this.renderInspector(id);
  }

  private renderInspector(id: number): void {
    const node = this.dag?.nodes?.[String(id)];
    if (!node) return;
    const typeStr = String(node.type || "EdbFact");
    const pal = paletteOf(typeStr);
    const summary = getNodeSummary(id, node, this.lang);
    const deps = this.depsMap.get(id) || [];

    const head = htmlEl("div", "dag-ins-head", [
      htmlEl("span", "nid", [`#${id}`]),
      htmlEl("span", pal.chipClass, [this.lang === "zh" ? pal.zh : pal.en]),
      htmlEl("span", "muted", [
        this.lang === "zh" ? pal.zhExplain : pal.enExplain,
      ]),
    ]);
    const code = htmlEl("div", "dag-ins-code", [summary.full]);

    const items: Array<Node | string> = [head, code];
    if (deps.length > 0) {
      const depsRow = htmlEl("div", "dag-ins-deps", [
        htmlEl("span", "muted", [
          this.lang === "zh" ? "上游依据：" : "Derived from:",
        ]),
      ]);
      for (const d of deps) {
        const btn = htmlEl("button", "dag-dep-jump", [`#${d.id}`]);
        btn.type = "button";
        btn.addEventListener("click", () => {
          this.selectNode(d.id);
          this.focusSelected();
        });
        depsRow.append(btn);
      }
      items.push(depsRow);
    }
    this.inspectorEl.replaceChildren(...items);
  }
}

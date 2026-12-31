// Shared pure formatting utilities for Proof DAG (SVG) and Tree views.
// Zero DOM dependencies so node unit tests can verify exact i18n and node fidelity.

export type ProofLang = "zh" | "en";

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

function formatTreeArg(v: unknown): string {
  if (v !== null && typeof v === "object") {
    return formatProofValue(v);
  }
  return JSON.stringify(v);
}

export function formatNegatedReason(
  node: Record<string, unknown>,
  lang: ProofLang
): string {
  const isZh = lang === "zh";
  const rawReason = String(node.reason || "absent_in_stratum");
  if (rawReason === "absent_in_stratum" || rawReason === "absent") {
    return isZh ? "当前层中不存在" : "not present in stratum";
  }
  if (rawReason === "bottom_value") {
    return isZh ? "格底值 (⊥)" : "lattice bottom (⊥)";
  }
  if (rawReason === "value_mismatch") {
    const hasExp = node.expected !== undefined;
    const hasAct = node.actual !== undefined;
    if (hasExp || hasAct) {
      const exp = hasExp ? formatProofValue(node.expected) : "?";
      const act = hasAct ? formatProofValue(node.actual) : "?";
      return isZh
        ? `值不匹配 (期望 ${exp}, 实际 ${act})`
        : `value mismatch (expected ${exp}, actual ${act})`;
    }
    return isZh ? "值不匹配" : "value mismatch";
  }
  return rawReason;
}

export function formatAggregateSummary(agg: Record<string, unknown>): string {
  const op = String(agg.op || "agg");
  const rel = String(agg.rel || "?");
  const gk = Array.isArray(agg.group_key) && agg.group_key.length > 0
    ? `[${agg.group_key.map(formatProofValue).join(", ")}]`
    : "";
  const res = formatProofValue(agg.result);
  const cnt =
    typeof agg.matched_count === "number" ? ` (${agg.matched_count})` : "";
  return `${op}(${rel}${gk}) = ${res}${cnt}`;
}

export function describeProofNode(
  n: Record<string, unknown>,
  lang: ProofLang
): string {
  const isZh = lang === "zh";
  const kind = String(n.type || "");
  if (kind === "EdbFact") {
    const key = Array.isArray(n.key)
      ? n.key.map(formatTreeArg).join(", ")
      : "";
    const val = n.value !== undefined ? `; ${formatTreeArg(n.value)}` : "";
    return `${String(n.rel || "?")}(${key}${val})`;
  }
  if (kind === "RuleDerivation") {
    const h = (n.head || {}) as Record<string, unknown>;
    const key = Array.isArray(h.key)
      ? h.key.map(formatTreeArg).join(", ")
      : "";
    const val = h.value !== undefined ? `; ${formatTreeArg(h.value)}` : "";
    const aggList =
      Array.isArray(n.aggregates) && n.aggregates.length > 0
        ? ` [agg: ${n.aggregates
            .filter((a): a is Record<string, unknown> => Boolean(a && typeof a === "object"))
            .map(formatAggregateSummary)
            .join("; ")}]`
        : "";
    const rn =
      typeof n.rule_name === "string"
        ? ` <= ${n.rule_name.replace(/\s+/g, " ")}`
        : "";
    return `${String(h.rel || "?")}(${key}${val})${aggList}${rn}`;
  }
  if (kind === "NegatedAbsence") {
    const kp = Array.isArray(n.key_pattern)
      ? n.key_pattern.map(formatTreeArg).join(", ")
      : "";
    const vp =
      n.val_pattern !== undefined ? `; ${formatTreeArg(n.val_pattern)}` : "";
    const reason = formatNegatedReason(n, lang);
    return `not ${String(n.rel || "?")}(${kp}${vp}) [${reason}]`;
  }
  if (kind === "LatticeJoin") {
    const key = Array.isArray(n.key)
      ? n.key.map(formatTreeArg).join(", ")
      : "";
    return `${String(n.rel || "?")}(${key}) = ${formatProofValue(n.value)}`;
  }
  if (kind === "Widened") {
    const key = Array.isArray(n.key)
      ? n.key.map(formatTreeArg).join(", ")
      : "";
    const val = formatProofValue(n.widened_value);
    const k = String(n.threshold_k ?? "?");
    return `${String(n.rel || "?")}(${key}) ∇ ${val} (k=${k})`;
  }
  if (kind === "Narrowed") {
    const key = Array.isArray(n.key)
      ? n.key.map(formatTreeArg).join(", ")
      : "";
    const val = formatProofValue(n.narrowed_value);
    const stepStr = isZh
      ? `第 ${String(n.step ?? "?")} 步`
      : `step ${String(n.step ?? "?")}`;
    return `${String(n.rel || "?")}(${key}) Δ ${val} (${stepStr})`;
  }
  return `${String(n.rel || kind)}`;
}

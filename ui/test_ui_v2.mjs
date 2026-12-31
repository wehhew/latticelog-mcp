import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.join(__dirname, "src");
const proofFmtPath = path.join(srcDir, "proof_fmt.ts");

async function loadProofFmt() {
  const built = await esbuild.build({
    entryPoints: [proofFmtPath],
    bundle: true,
    format: "esm",
    platform: "neutral",
    write: false,
  });
  const code = built.outputFiles[0].text;
  const dataUrl = `data:text/javascript;base64,${Buffer.from(code, "utf8").toString("base64")}`;
  return await import(dataUrl);
}

async function main() {
  assert.ok(fs.existsSync(proofFmtPath), "ui/src/proof_fmt.ts must exist");
  const mod = await loadProofFmt();
  const { formatNegatedReason, describeProofNode } = mod;

  // 1. NegatedAbsence i18n (zh & en) across all 3 real engine reasons + legacy absent
  const nAbsent = {
    type: "NegatedAbsence",
    rel: "ExplicitDeny",
    key_pattern: ["alice", "prod-db"],
    reason: "absent_in_stratum",
  };
  assert.match(formatNegatedReason(nAbsent, "zh"), /不存在/);
  assert.doesNotMatch(formatNegatedReason(nAbsent, "zh"), /absent_in_stratum/);
  assert.match(formatNegatedReason(nAbsent, "en"), /not present in stratum/i);
  assert.match(describeProofNode(nAbsent, "zh"), /not ExplicitDeny\("alice", "prod-db"\).*不存在/);

  const nBottom = {
    type: "NegatedAbsence",
    rel: "Cost",
    key_pattern: ["svc-a"],
    reason: "bottom_value",
  };
  assert.match(formatNegatedReason(nBottom, "zh"), /底值|⊥/);
  assert.match(formatNegatedReason(nBottom, "en"), /bottom|⊥/i);

  const nMismatch = {
    type: "NegatedAbsence",
    rel: "Risk",
    key_pattern: ["pkg-a"],
    val_pattern: "100",
    reason: "value_mismatch",
    expected: "100",
    actual: "25",
  };
  const mmZh = formatNegatedReason(nMismatch, "zh");
  const mmEn = formatNegatedReason(nMismatch, "en");
  assert.match(mmZh, /值不匹配/);
  assert.match(mmZh, /100/);
  assert.match(mmZh, /25/);
  assert.match(mmEn, /value mismatch/i);
  assert.match(mmEn, /100/);
  assert.match(mmEn, /25/);
  assert.match(describeProofNode(nMismatch, "zh"), /not Risk\("pkg-a"; "100"\)/);

  // 2. Tree view fidelity: Widened, Narrowed, EdbFact.value, RuleDerivation.aggregates
  const nEdbVal = {
    type: "EdbFact",
    rel: "Weight",
    key: ["a", "b"],
    value: "42",
  };
  assert.equal(describeProofNode(nEdbVal, "en"), 'Weight("a", "b"; "42")');

  const nRuleAgg = {
    type: "RuleDerivation",
    rule_id: 2,
    rule_name: "TotalRisk(p; s) :- agg sum(w) from RiskSig(p, _, w).",
    head: { rel: "TotalRisk", key: ["pkg-x"], value: "75" },
    aggregates: [
      { op: "sum", rel: "RiskSig", group_key: ["pkg-x"], matched_count: 3, result: "75" },
    ],
  };
  const ruleStr = describeProofNode(nRuleAgg, "en");
  assert.match(ruleStr, /TotalRisk\("pkg-x"; "75"\)/);
  assert.match(ruleStr, /sum\(RiskSig/);
  assert.match(ruleStr, /75/);

  const nWidened = {
    type: "Widened",
    rel: "Range",
    key: ["k1"],
    widened_value: { $interval: { lo: "0", hi: null } },
    threshold_k: 3,
  };
  const wStr = describeProofNode(nWidened, "en");
  assert.match(wStr, /Range\("k1"\)/);
  assert.match(wStr, /∇/);
  assert.match(wStr, /\[0, \+∞\]/);
  assert.match(wStr, /k=3/);

  const nNarrowed = {
    type: "Narrowed",
    rel: "Range",
    key: ["k1"],
    narrowed_value: { $interval: { lo: "0", hi: "10" } },
    step: 2,
  };
  assert.match(describeProofNode(nNarrowed, "en"), /Range\("k1"\).*Δ.*\[0, 10\].*step 2/);
  assert.match(describeProofNode(nNarrowed, "zh"), /Range\("k1"\).*Δ.*\[0, 10\].*第 2 步/);

  // 3. Static security & SVG namespace invariants across own ui/src/ files
  for (const fname of ["app.ts", "dag.ts", "proof_fmt.ts"]) {
    const src = fs.readFileSync(path.join(srcDir, fname), "utf8");
    assert.equal(/\binnerHTML\b/.test(src), false, `${fname} must never use innerHTML`);
    assert.equal(/rawReason === "absent"\s*\?/.test(src), false, `${fname} must not use stale absent-only check`);
  }
  const dagSrc = fs.readFileSync(path.join(srcDir, "dag.ts"), "utf8");
  assert.ok(
    dagSrc.includes("http://www.w3.org/2000/svg"),
    "dag.ts must preserve SVG namespace"
  );

  // 4. Built guard.html invariants (when dist exists)
  const distHtml = path.join(__dirname, "dist", "guard.html");
  if (fs.existsSync(distHtml)) {
    const html = fs.readFileSync(distHtml, "utf8");
    const bytes = Buffer.byteLength(html, "utf8");
    assert.ok(bytes > 0 && bytes < 512 * 1024, `guard.html size ${bytes} must be < 512 KiB`);
    assert.ok(html.includes("http://www.w3.org/2000/svg"), "guard.html must preserve SVG namespace");
    assert.equal(/<(script|link)\b[^>]*(src|href)\s*=\s*["']?https?:\/\//i.test(html), false, "no external CDN scripts/links");
    assert.ok(html.includes("scan_workspace"), "guard.html must expose scan_workspace runner");
    assert.ok(html.includes("audit_diff"), "guard.html must expose audit_diff runner");
    assert.ok(html.includes("ingest_json"), "guard.html must expose ingest_json runner");
    assert.ok(html.includes("check_action"), "guard.html must expose check_action runner");
  }

  console.log("UI_V2_TESTS_PASS");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

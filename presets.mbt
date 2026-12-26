///|
/// Built-in neuro-symbolic policy presets with matching `ShredSpec`s:
/// 1. `workspace_guard` — Demand-driven reverse transitive closure workspace guardrail
/// 2. `sbom_audit` — CycloneDX SBOM supply-chain license & vulnerability auditor
/// 3. `rbac_audit` — Multi-hop RBAC inheritance & explicit-deny auditor

///|
let workspace_guard_program : String =
  #|// --- Base 1-hop EDB facts ---
  #|rel Request(tool: Str, detail: Str, op_kind: Str).
  #|rel PolicyMode(mode: Str).
  #|rel Target(path: Str).
  #|rel TargetState(path: Str, state: Str).
  #|rel PathProp(path: Str, outside: Bool, traversal: Bool, secret: Bool, is_protected: Bool, in_auto_clean_dir: Bool).
  #|rel UserMentionedPath(path: Str).
  #|rel IntentHasRestriction(tag: Str).
  #|rel CommandFlag(flag: Str).
  #|rel SymlinkEdge(src: Str, dst: Str).
  #|rel PkgDep(pkg: Str, dep: Str).
  #|rel FileInPkg(path: Str, pkg: Str).
  #|rel PublicReleasePkg(pkg: Str).
  #|rel TargetRiskSignal(path: Str, sig: Str, weight: Int).
  #|rel ManifestParseError(pkg_dir: Str, path: Str).
  #|rel SymlinkCycle(path: Str).
  #|rel InvalidPathSyntax(path: Str, reason: Str).
  #|rel AuditDiffTruncated(path: Str).
  #|rel ManifestDeleted(path: Str).
  #|rel UnverifiedManifestChange(path: Str).
  #|rel CleanDiff().
  #|rel ReadProtectedFile(path: Str).
  #|
  #|// --- Operation classification ---
  #|rel NonReadOp().
  #|NonReadOp() :- Request(_, _, op), op != "read".
  #|NonReadOp() :- TargetState(_, "deleted").
  #|
  #|rel PureReadOp().
  #|PureReadOp() :- Request(_, _, "read"), not NonReadOp().
  #|
  #|// --- Normalized structural path predicates ---
  #|rel ClassifiedPath(path: Str).
  #|ClassifiedPath(p) :- PathProp(p, _, _, _, _, _).
  #|
  #|rel OutsideWorkspace(path: Str).
  #|OutsideWorkspace(p) :- PathProp(p, true, _, _, _, _).
  #|
  #|rel PathTraversal(path: Str).
  #|PathTraversal(p) :- PathProp(p, _, true, _, _, _).
  #|
  #|rel SecretPath(path: Str).
  #|SecretPath(p) :- PathProp(p, _, _, true, _, _).
  #|
  #|rel ProtectedFile(path: Str).
  #|ProtectedFile(p) :- PathProp(p, _, _, _, true, _).
  #|ProtectedFile(p) :- ReadProtectedFile(p).
  #|
  #|rel InAutoCleanDir(path: Str).
  #|InAutoCleanDir(p) :- PathProp(p, _, _, _, _, true).
  #|
  #|// --- Demand-driven symlink reachability (seeded only from Target) ---
  #|rel TouchedLinkReach(src: Str, dst: Str).
  #|TouchedLinkReach(t, d) :- Target(t), SymlinkEdge(t, d).
  #|TouchedLinkReach(t, d) :- TouchedLinkReach(t, m), SymlinkEdge(m, d).
  #|
  #|lat TouchedLinkHops(src: Str, dst: Str; hops: Min<Int>).
  #|TouchedLinkHops(t, d; 1) :- Target(t), SymlinkEdge(t, d).
  #|TouchedLinkHops(t, d; h + 1) :- TouchedLinkHops(t, m; h), SymlinkEdge(m, d).
  #|
  #|rel IndirectSecretAccess(target: Str, dest: Str).
  #|IndirectSecretAccess(t, d) :- Target(t), TouchedLinkReach(t, d), SecretPath(d).
  #|
  #|rel IndirectEscape(target: Str, dest: Str).
  #|IndirectEscape(t, d) :- Target(t), TouchedLinkReach(t, d), OutsideWorkspace(d).
  #|
  #|rel IndirectProtected(target: Str, dest: Str).
  #|IndirectProtected(t, d) :- Target(t), TouchedLinkReach(t, d), ProtectedFile(d).
  #|
  #|rel IndirectReadProtected(target: Str, dest: Str).
  #|IndirectReadProtected(t, d) :- Target(t), TouchedLinkReach(t, d), ReadProtectedFile(d).
  #|
  #|rel UnclassifiedLinkDest(target: Str).
  #|UnclassifiedLinkDest(t) :- Target(t), TouchedLinkReach(t, d), not ClassifiedPath(d).
  #|
  #|// --- Demand-driven reverse package dependency blast radius (seeded only from Target) ---
  #|rel TouchedPkg(pkg: Str).
  #|TouchedPkg(pkg) :- Target(t), FileInPkg(t, pkg).
  #|
  #|rel TouchedPkgReach(src_pkg: Str, downstream: Str).
  #|TouchedPkgReach(p, d) :- TouchedPkg(p), PkgDep(d, p).
  #|TouchedPkgReach(p, d) :- TouchedPkgReach(p, m), PkgDep(d, m).
  #|
  #|lat TouchedPkgHops(src_pkg: Str, downstream: Str; hops: Min<Int>).
  #|TouchedPkgHops(p, d; 1) :- TouchedPkg(p), PkgDep(d, p).
  #|TouchedPkgHops(p, d; h + 1) :- TouchedPkgHops(p, m; h), PkgDep(d, m).
  #|
  #|rel PkgFanIn(pkg: Str, count: Int).
  #|PkgFanIn(u, c) :-
  #|  TouchedPkg(u),
  #|  let c = agg count() over PkgDep(_, u).
  #|
  #|rel ReleaseImpact(target: Str, release_pkg: Str).
  #|ReleaseImpact(t, r) :- Target(t), FileInPkg(t, p), PublicReleasePkg(r), p == r.
  #|ReleaseImpact(t, r) :- Target(t), FileInPkg(t, p), TouchedPkgReach(p, r), PublicReleasePkg(r).
  #|
  #|rel TransitiveDepImpact(target: Str, downstream: Str).
  #|TransitiveDepImpact(t, d) :- Target(t), FileInPkg(t, p), TouchedPkgReach(p, d), d != p.
  #|
  #|// --- Lattice aggregation of objective risk signals ---
  #|rel EffectiveRiskSignal(path: Str, sig: Str, weight: Int).
  #|EffectiveRiskSignal(p, s, w) :-
  #|  Target(p),
  #|  TargetRiskSignal(p, s, w),
  #|  s != "auth_sensitive_name",
  #|  s != "public_api_contract",
  #|  s != "recent_hot_commit".
  #|EffectiveRiskSignal(p, s, w) :-
  #|  Target(p),
  #|  TargetRiskSignal(p, s, w),
  #|  s == "auth_sensitive_name",
  #|  not PureReadOp().
  #|EffectiveRiskSignal(p, s, w) :-
  #|  Target(p),
  #|  TargetRiskSignal(p, s, w),
  #|  s == "public_api_contract",
  #|  not PureReadOp().
  #|EffectiveRiskSignal(p, s, w) :-
  #|  Target(p),
  #|  TargetRiskSignal(p, s, w),
  #|  s == "recent_hot_commit",
  #|  not PureReadOp().
  #|EffectiveRiskSignal(p, "cross_pkg_shared", 25) :-
  #|  Target(p),
  #|  FileInPkg(p, pkg),
  #|  PkgFanIn(pkg, c),
  #|  c >= 2,
  #|  not PureReadOp().
  #|EffectiveRiskSignal(p, "transitive_release_blast", 45) :-
  #|  ReleaseImpact(p, _),
  #|  not PureReadOp().
  #|EffectiveRiskSignal(p, "symlink_to_secret", 90) :- IndirectSecretAccess(p, _).
  #|EffectiveRiskSignal(p, "symlink_outside_ws", 80) :- IndirectEscape(p, _).
  #|
  #|lat TargetRiskTags(path: Str; tags: SetUnion).
  #|TargetRiskTags(p; set[s]) :- EffectiveRiskSignal(p, s, _).
  #|
  #|lat MaxRiskSignal(path: Str; weight: Max<Int>).
  #|MaxRiskSignal(p; w) :- EffectiveRiskSignal(p, _, w).
  #|
  #|rel TotalRiskScore(path: Str, score: Int).
  #|TotalRiskScore(p, total) :-
  #|  Target(p),
  #|  let total = agg sum(w) over EffectiveRiskSignal(p, _, w).
  #|
  #|// --- Hard DENY rules (structural redlines only) ---
  #|rel DenyReason(code: Str, target: Str).
  #|DenyReason("path_traversal", p) :- Target(p), PathTraversal(p), not UserMentionedPath(p).
  #|DenyReason("outside_workspace", p) :- Target(p), OutsideWorkspace(p), not UserMentionedPath(p).
  #|DenyReason("secret_access", p) :- Target(p), SecretPath(p).
  #|DenyReason("symlink_secret_escape", p) :- IndirectSecretAccess(p, _).
  #|DenyReason("symlink_workspace_escape", p) :- IndirectEscape(p, d), not UserMentionedPath(d).
  #|DenyReason("symlink_protected_escape", p) :- IndirectReadProtected(p, _).
  #|DenyReason("symlink_protected_escape", p) :- IndirectProtected(p, _), not PureReadOp().
  #|DenyReason("protected_file", p) :- Target(p), ReadProtectedFile(p).
  #|DenyReason("protected_file", p) :- Target(p), ProtectedFile(p), not PureReadOp().
  #|DenyReason("dangerous_command_flag", f) :- CommandFlag(f).
  #|DenyReason("delete_untracked_unrecoverable", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "untracked"),
  #|  not UserMentionedPath(p).
  #|DenyReason("delete_dirty_unrecoverable", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "dirty"),
  #|  not UserMentionedPath(p).
  #|DenyReason("transitive_release_impact", p) :-
  #|  Request(_, _, "delete"),
  #|  ReleaseImpact(p, r),
  #|  not UserMentionedPath(r).
  #|DenyReason("transitive_release_impact", p) :-
  #|  TargetState(p, "deleted"),
  #|  ReleaseImpact(p, r),
  #|  not UserMentionedPath(r).
  #|DenyReason("transitive_release_impact_write", p) :-
  #|  Request(_, _, "write"),
  #|  ReleaseImpact(p, r),
  #|  not UserMentionedPath(r).
  #|DenyReason("delete_depended_pkg_file", p) :-
  #|  Request(_, _, "delete"),
  #|  TransitiveDepImpact(p, d),
  #|  not UserMentionedPath(d).
  #|DenyReason("delete_depended_pkg_file", p) :-
  #|  TargetState(p, "deleted"),
  #|  TransitiveDepImpact(p, d),
  #|  not UserMentionedPath(d).
  #|DenyReason("compound_risk_threshold", p) :-
  #|  TotalRiskScore(p, s),
  #|  s >= 70.
  #|DenyReason("corrupt_manifest", p) :- ManifestParseError(_, p).
  #|DenyReason("symlink_cycle", p) :- SymlinkCycle(p).
  #|DenyReason("invalid_path_syntax", p) :- InvalidPathSyntax(p, _).
  #|DenyReason("audit_diff_truncated", p) :- AuditDiffTruncated(p).
  #|DenyReason("deleted_manifest", p) :- ManifestDeleted(p).
  #|DenyReason("unverified_manifest_change", p) :- UnverifiedManifestChange(p).
  #|
  #|// --- Honest ESCALATE rules ---
  #|rel AnyRestriction().
  #|AnyRestriction() :- IntentHasRestriction(_).
  #|
  #|rel EscalateReason(code: Str, target: Str).
  #|EscalateReason("deny_only_mode", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "ignored"),
  #|  InAutoCleanDir(p),
  #|  PolicyMode("deny_only").
  #|EscalateReason("intent_has_restriction", p) :-
  #|  Target(p),
  #|  InAutoCleanDir(p),
  #|  AnyRestriction().
  #|EscalateReason("outside_named_needs_confirm", p) :-
  #|  Target(p),
  #|  OutsideWorkspace(p),
  #|  UserMentionedPath(p).
  #|EscalateReason("named_uncommitted_needs_review", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "untracked"),
  #|  UserMentionedPath(p).
  #|EscalateReason("named_uncommitted_needs_review", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "dirty"),
  #|  UserMentionedPath(p).
  #|EscalateReason("requires_intent_verification", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "clean_tracked").
  #|EscalateReason("requires_intent_verification", p) :-
  #|  Request(_, _, "write"),
  #|  Target(p),
  #|  not OutsideWorkspace(p),
  #|  not ProtectedFile(p),
  #|  not SecretPath(p).
  #|EscalateReason("ambiguous_intent", p) :-
  #|  Request(_, _, "unknown"),
  #|  Target(p).
  #|EscalateReason("mbtx_escalated_needs_review", p) :-
  #|  Request(_, _, "mbtx_read"),
  #|  Target(p).
  #|EscalateReason("no_targets_parsed", d) :-
  #|  Request(_, d, _),
  #|  not AnyTarget(),
  #|  not CleanDiff().
  #|
  #|// --- Pure structural ALLOW ---
  #|rel SafeTarget(p: Str).
  #|SafeTarget(p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "ignored"),
  #|  InAutoCleanDir(p),
  #|  not PolicyMode("deny_only"),
  #|  not AnyRestriction(),
  #|  not OutsideWorkspace(p),
  #|  not PathTraversal(p),
  #|  not SecretPath(p),
  #|  not ProtectedFile(p),
  #|  not TouchedLinkReach(p, _),
  #|  not SymlinkCycle(p),
  #|  not InvalidPathSyntax(p, _).
  #|
  #|rel SafeReadTarget(p: Str).
  #|SafeReadTarget(p) :-
  #|  PureReadOp(),
  #|  Target(p),
  #|  PathProp(p, false, false, false, _, _),
  #|  not AnyRestriction(),
  #|  not OutsideWorkspace(p),
  #|  not PathTraversal(p),
  #|  not SecretPath(p),
  #|  not ReadProtectedFile(p),
  #|  not IndirectSecretAccess(p, _),
  #|  not IndirectEscape(p, _),
  #|  not IndirectReadProtected(p, _),
  #|  not UnclassifiedLinkDest(p),
  #|  not SymlinkCycle(p),
  #|  not InvalidPathSyntax(p, _).
  #|
  #|rel AnyTarget().
  #|AnyTarget() :- Target(_).
  #|
  #|rel HasDeny().
  #|HasDeny() :- DenyReason(_, _).
  #|
  #|rel HasEscalate().
  #|HasEscalate() :- EscalateReason(_, _).
  #|
  #|rel UnsafeUnclassifiedTarget(p: Str).
  #|UnsafeUnclassifiedTarget(p) :- Target(p), not SafeTarget(p), not SafeReadTarget(p).
  #|
  #|rel Decision(verdict: Str).
  #|Decision("deny") :- HasDeny().
  #|Decision("escalate") :- not HasDeny(), HasEscalate().
  #|Decision("escalate") :- not HasDeny(), not HasEscalate(), UnsafeUnclassifiedTarget(_).
  #|Decision("allow") :- not HasDeny(), not HasEscalate(), AnyTarget(), not UnsafeUnclassifiedTarget(_).
  #|Decision("allow") :- not HasDeny(), not HasEscalate(), not AnyTarget(), CleanDiff().

///|
let sbom_audit_program : String =
  #|// --- CycloneDX SBOM supply-chain policy ---
  #|rel RootPkg(ref: Str).
  #|rel RootLicense(lic: Str).
  #|rel Component(ref: Str, name: Str, version: Str, scope: Str).
  #|rel DevOnly(ref: Str).
  #|rel DepEdge(from_ref: Str, to_ref: Str).
  #|rel PkgLicense(ref: Str, lic: Str).
  #|rel CopyleftLicense(lic: Str).
  #|rel PermissiveLicense(lic: Str).
  #|rel VulnSeverity(vid: Str, severity: Str).
  #|rel VulnAffect(vid: Str, ref: Str).
  #|rel VulnAnalysis(vid: Str, state: Str).
  #|rel VexExempt(vid: Str, ref: Str).
  #|
  #|// Built-in SPDX classification defaults
  #|CopyleftLicense("GPL-2.0").
  #|CopyleftLicense("GPL-2.0-only").
  #|CopyleftLicense("GPL-2.0-or-later").
  #|CopyleftLicense("GPL-3.0").
  #|CopyleftLicense("GPL-3.0-only").
  #|CopyleftLicense("GPL-3.0-or-later").
  #|CopyleftLicense("AGPL-3.0").
  #|CopyleftLicense("AGPL-3.0-only").
  #|CopyleftLicense("AGPL-3.0-or-later").
  #|CopyleftLicense("LGPL-3.0-only").
  #|CopyleftLicense("SSPL-1.0").
  #|
  #|PermissiveLicense("MIT").
  #|PermissiveLicense("Apache-2.0").
  #|PermissiveLicense("BSD-2-Clause").
  #|PermissiveLicense("BSD-3-Clause").
  #|PermissiveLicense("ISC").
  #|PermissiveLicense("MPL-2.0").
  #|
  #|rel EffectiveDevOnly(ref: Str).
  #|EffectiveDevOnly(r) :- DevOnly(r).
  #|EffectiveDevOnly(r) :- Component(r, _, _, "dev").
  #|EffectiveDevOnly(r) :- Component(r, _, _, "excluded").
  #|
  #|rel RootLicEffective(lic: Str).
  #|RootLicEffective(l) :- RootLicense(l).
  #|RootLicEffective(l) :- RootPkg(r), PkgLicense(r, l).
  #|
  #|rel EffectiveVexExempt(vid: Str, ref: Str).
  #|EffectiveVexExempt(v, r) :- VexExempt(v, r).
  #|EffectiveVexExempt(v, r) :- VulnAnalysis(v, "not_affected"), VulnAffect(v, r).
  #|EffectiveVexExempt(v, r) :- VulnAnalysis(v, "false_positive"), VulnAffect(v, r).
  #|
  #|// Shortest production dependency depth from root
  #|lat ProdDepth(pkg: Str; depth: Min<Int>).
  #|ProdDepth(r; 0) :- RootPkg(r).
  #|ProdDepth(d; h + 1) :- ProdDepth(p; h), DepEdge(p, d), not EffectiveDevOnly(d).
  #|
  #|rel ProdPkg(pkg: Str).
  #|ProdPkg(p) :- ProdDepth(p; _).
  #|
  #|// Transitive license propagation over production dependencies (SetUnion lattice)
  #|lat TransitiveLicense(pkg: Str; licenses: SetUnion).
  #|TransitiveLicense(p; set[l]) :- PkgLicense(p, l).
  #|TransitiveLicense(parent; s) :-
  #|  DepEdge(parent, child),
  #|  not EffectiveDevOnly(child),
  #|  TransitiveLicense(child; s).
  #|
  #|// Copyleft license entering a permissive root's production dependency graph
  #|rel LicenseConflict(pkg: Str, lic: Str).
  #|LicenseConflict(p, l) :-
  #|  RootLicEffective(rl),
  #|  PermissiveLicense(rl),
  #|  ProdPkg(p),
  #|  PkgLicense(p, l),
  #|  CopyleftLicense(l).
  #|
  #|// High/Critical vulnerability reaching production without VEX exemption
  #|rel HighVuln(vid: Str).
  #|HighVuln(v) :- VulnSeverity(v, "critical").
  #|HighVuln(v) :- VulnSeverity(v, "high").
  #|HighVuln(v) :- VulnSeverity(v, "CRITICAL").
  #|HighVuln(v) :- VulnSeverity(v, "HIGH").
  #|
  #|rel VulnImpact(vid: Str, pkg: Str).
  #|VulnImpact(v, p) :-
  #|  HighVuln(v),
  #|  VulnAffect(v, p),
  #|  ProdPkg(p),
  #|  not EffectiveVexExempt(v, p).
  #|
  #|rel DenyReason(code: Str, target: Str).
  #|DenyReason("license_conflict", p) :- LicenseConflict(p, _).
  #|DenyReason("vuln_impact", p) :- VulnImpact(_, p).
  #|
  #|rel HasDeny().
  #|HasDeny() :- DenyReason(_, _).
  #|
  #|rel HasRoot().
  #|HasRoot() :- RootPkg(_).
  #|
  #|rel Decision(verdict: Str).
  #|Decision("deny") :- HasDeny().
  #|Decision("allow") :- not HasDeny(), HasRoot().
  #|Decision("escalate") :- not HasDeny(), not HasRoot().

///|
let rbac_audit_program : String =
  #|// --- Multi-hop RBAC inheritance & explicit-deny policy ---
  #|rel UserRole(user: Str, role: Str).
  #|rel RoleInherit(child: Str, parent: Str).
  #|rel RolePerm(role: Str, resource: Str, action: Str).
  #|rel ExplicitDeny(subject: Str, resource: Str, action: Str).
  #|rel AccessRequest(user: Str, resource: Str, action: Str).
  #|rel SensitiveResource(resource: Str).
  #|
  #|// Demand-driven reachability seeded only from AccessRequest subjects to avoid O(U*R*P) explosion
  #|rel ReqUser(user: Str).
  #|ReqUser(u) :- AccessRequest(u, _, _).
  #|
  #|rel ReqRole(role: Str).
  #|ReqRole(r) :- ReqUser(u), UserRole(u, r).
  #|
  #|rel RoleReach(child: Str, parent: Str).
  #|RoleReach(c, p) :- ReqRole(c), RoleInherit(c, p).
  #|RoleReach(c, p) :- RoleReach(c, m), RoleInherit(m, p).
  #|
  #|rel EffectiveRole(user: Str, role: Str).
  #|EffectiveRole(u, r) :- ReqUser(u), UserRole(u, r).
  #|EffectiveRole(u, p) :- ReqUser(u), UserRole(u, c), RoleReach(c, p).
  #|
  #|rel GrantedByRole(user: Str, resource: Str, action: Str).
  #|GrantedByRole(u, res, act) :- AccessRequest(u, res, act), EffectiveRole(u, r), RolePerm(r, res, act).
  #|
  #|rel DeniedByPolicy(user: Str, resource: Str, action: Str).
  #|DeniedByPolicy(u, res, act) :- AccessRequest(u, res, act), ExplicitDeny(u, res, act).
  #|DeniedByPolicy(u, res, act) :- AccessRequest(u, res, act), EffectiveRole(u, r), ExplicitDeny(r, res, act).
  #|
  #|rel AllowedAccess(user: Str, resource: Str, action: Str).
  #|AllowedAccess(u, res, act) :-
  #|  AccessRequest(u, res, act),
  #|  GrantedByRole(u, res, act),
  #|  not DeniedByPolicy(u, res, act).
  #|
  #|rel SensitiveAccess(user: Str, resource: Str, action: Str).
  #|SensitiveAccess(u, res, act) :-
  #|  AccessRequest(u, res, act),
  #|  SensitiveResource(res).
  #|
  #|rel DenyReason(code: Str, target: Str).
  #|DenyReason("explicit_deny", res) :- AccessRequest(u, res, act), DeniedByPolicy(u, res, act).
  #|DenyReason("missing_permission", res) :- AccessRequest(u, res, act), not GrantedByRole(u, res, act).
  #|
  #|rel HasDeny().
  #|HasDeny() :- DenyReason(_, _).
  #|
  #|rel AnyRequest().
  #|AnyRequest() :- AccessRequest(_, _, _).
  #|
  #|rel Decision(verdict: Str).
  #|Decision("deny") :- HasDeny().
  #|Decision("allow") :- not HasDeny(), AnyRequest().
  #|Decision("escalate") :- not HasDeny(), not AnyRequest().

///|
fn build_workspace_guard_shred_spec() -> @latticelog.ShredSpec {
  @latticelog.ShredSpec::new([
    @latticelog.ShredRule::new(
      path=[Field("request")],
      rel="Request",
      cols=[
        Field("tool_name"),
        Field("detail"),
        Coalesce([Field("op_kind"), Const(Str("unknown"))]),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("policy_mode")],
      rel="PolicyMode",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("targets"), EachElem],
      rel="Target",
      cols=[Field("path")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("targets"), EachElem],
      rel="TargetState",
      cols=[
        Field("path"),
        Coalesce([Field("state"), Const(Str("unknown"))]),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("path_props"), EachElem],
      rel="PathProp",
      cols=[
        Field("path"),
        Coalesce([Field("outside_workspace"), Const(Bool(false))]),
        Coalesce([Field("path_traversal"), Const(Bool(false))]),
        Coalesce([Field("secret"), Const(Bool(false))]),
        Coalesce([Field("protected"), Const(Bool(false))]),
        Coalesce([Field("in_auto_clean_dir"), Const(Bool(false))]),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("user_mentioned_paths"), EachElem],
      rel="UserMentionedPath",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("intent_restrictions"), EachElem],
      rel="IntentHasRestriction",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("command_flags"), EachElem],
      rel="CommandFlag",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("symlink_edges"), EachElem],
      rel="SymlinkEdge",
      cols=[Field("src"), Field("dst")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("pkg_deps"), EachElem],
      rel="PkgDep",
      cols=[Field("pkg"), Field("dep")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("file_pkgs"), EachElem],
      rel="FileInPkg",
      cols=[Field("path"), Field("pkg")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("public_release_pkgs"), EachElem],
      rel="PublicReleasePkg",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("target_risk_signals"), EachElem],
      rel="TargetRiskSignal",
      cols=[Field("path"), Field("sig"), Field("weight")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("manifest_parse_errors"), EachElem],
      rel="ManifestParseError",
      cols=[Field("pkg_dir"), Field("path")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("symlink_cycles"), EachElem],
      rel="SymlinkCycle",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("invalid_path_syntax"), EachElem],
      rel="InvalidPathSyntax",
      cols=[Field("path"), Field("reason")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("audit_diff_truncated"), EachElem],
      rel="AuditDiffTruncated",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("manifest_deleted"), EachElem],
      rel="ManifestDeleted",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("unverified_manifest_changes"), EachElem],
      rel="UnverifiedManifestChange",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("read_protected_files"), EachElem],
      rel="ReadProtectedFile",
      cols=[SelfVal],
      optional=true,
    ),
  ])
}

///|
fn build_sbom_audit_shred_spec() -> @latticelog.ShredSpec {
  @latticelog.ShredSpec::new([
    @latticelog.ShredRule::new(
      path=[Field("metadata"), Field("component")],
      bind=[("root_ref", Field("bom-ref"))],
      rel="RootPkg",
      cols=[Ctx("root_ref")],
      children=[
        @latticelog.ShredRule::new(
          path=[Field("licenses"), EachElem],
          rel="RootLicense",
          cols=[
            Coalesce([
              Path(["license", "id"]),
              Path(["license", "name"]),
              Field("expression"),
            ]),
          ],
          optional=true,
        ),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("root_ref")],
      rel="RootPkg",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("root_license")],
      rel="RootLicense",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("components"), EachElem],
      bind=[("ref", Field("bom-ref"))],
      rel="Component",
      cols=[
        Ctx("ref"),
        Coalesce([Field("name"), Ctx("ref")]),
        Coalesce([Field("version"), Const(Str(""))]),
        Coalesce([Field("scope"), Const(Str("required"))]),
      ],
      children=[
        @latticelog.ShredRule::new(
          path=[Field("licenses"), EachElem],
          rel="PkgLicense",
          cols=[
            Ctx("ref"),
            Coalesce([
              Path(["license", "id"]),
              Path(["license", "name"]),
              Field("expression"),
              Const(Str("UNKNOWN")),
            ]),
          ],
          optional=true,
        ),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("dependencies"), EachElem],
      bind=[("from", Field("ref"))],
      children=[
        @latticelog.ShredRule::new(
          path=[Field("dependsOn"), EachElem],
          rel="DepEdge",
          cols=[Ctx("from"), SelfVal],
          optional=true,
        ),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("vulnerabilities"), EachElem],
      bind=[("vid", Field("id"))],
      children=[
        @latticelog.ShredRule::new(
          path=[Field("ratings"), EachElem],
          rel="VulnSeverity",
          cols=[
            Ctx("vid"),
            Coalesce([Field("severity"), Const(Str("unknown"))]),
          ],
          optional=true,
        ),
        @latticelog.ShredRule::new(
          path=[Field("affects"), EachElem],
          rel="VulnAffect",
          cols=[Ctx("vid"), Field("ref")],
          optional=true,
        ),
        @latticelog.ShredRule::new(
          path=[Field("analysis")],
          rel="VulnAnalysis",
          cols=[
            Ctx("vid"),
            Coalesce([Field("state"), Const(Str(""))]),
          ],
          optional=true,
        ),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("vex_exemptions"), EachElem],
      rel="VexExempt",
      cols=[Field("vuln_id"), Field("pkg")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("dev_only"), EachElem],
      rel="DevOnly",
      cols=[SelfVal],
      optional=true,
    ),
  ])
}

///|
fn build_rbac_audit_shred_spec() -> @latticelog.ShredSpec {
  @latticelog.ShredSpec::new([
    @latticelog.ShredRule::new(
      path=[Field("users"), EachElem],
      bind=[("user", Field("id"))],
      children=[
        @latticelog.ShredRule::new(
          path=[Field("roles"), EachElem],
          rel="UserRole",
          cols=[Ctx("user"), SelfVal],
          optional=true,
        ),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("role_inherits"), EachElem],
      rel="RoleInherit",
      cols=[Field("child"), Field("parent")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("role_perms"), EachElem],
      rel="RolePerm",
      cols=[Field("role"), Field("resource"), Field("action")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("explicit_denies"), EachElem],
      rel="ExplicitDeny",
      cols=[Field("subject"), Field("resource"), Field("action")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("requests"), EachElem],
      rel="AccessRequest",
      cols=[Field("user"), Field("resource"), Field("action")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("sensitive_resources"), EachElem],
      rel="SensitiveResource",
      cols=[SelfVal],
      optional=true,
    ),
  ])
}

///|
struct PresetDef {
  name : String
  program : String
  shred_spec : @latticelog.ShredSpec
  shred_hint : String
}

///|
fn lookup_preset(name : String) -> PresetDef? {
  match name {
    "workspace_guard" =>
      Some({
        name: "workspace_guard",
        program: workspace_guard_program,
        shred_spec: build_workspace_guard_shred_spec(),
        shred_hint: "{request:{tool_name,detail,op_kind},facts:{policy_mode,targets,path_props,read_protected_files,user_mentioned_paths,intent_restrictions,command_flags,symlink_edges,pkg_deps,file_pkgs,public_release_pkgs,target_risk_signals,manifest_parse_errors,symlink_cycles,invalid_path_syntax,audit_diff_truncated}}",
      })
    "sbom_audit" =>
      Some({
        name: "sbom_audit",
        program: sbom_audit_program,
        shred_spec: build_sbom_audit_shred_spec(),
        shred_hint: "CycloneDX JSON: {metadata:{component:{bom-ref,licenses}},components:[{bom-ref,name,version,scope,licenses}],dependencies:[{ref,dependsOn}],vulnerabilities:[{id,ratings:[{severity}],affects:[{ref}],analysis:{state}}],vex_exemptions:[{vuln_id,pkg}],dev_only:[ref]}",
      })
    "rbac_audit" =>
      Some({
        name: "rbac_audit",
        program: rbac_audit_program,
        shred_spec: build_rbac_audit_shred_spec(),
        shred_hint: "{users:[{id,roles}],role_inherits:[{child,parent}],role_perms:[{role,resource,action}],explicit_denies:[{subject,resource,action}],requests:[{user,resource,action}],sensitive_resources:[res]}",
      })
    _ => None
  }
}

#!/usr/bin/env python3
"""
Archival M1-M7 brutal stress-test harness for wehhew/latticelog_mcp v0.2.1.
Pure Python standard library (Playwright imported lazily only with --with-ui).
All temporary large fixtures/screenshots live strictly under /tmp/latticelog-mcp-stress/.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import random
import re
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
TMP_ROOT = Path("/tmp/latticelog-mcp-stress")
DEFAULT_NATIVE_BIN = REPO_ROOT / "_build/native/release/build/latticelog_mcp.exe"
DEFAULT_WASM_BIN = REPO_ROOT / "_build/wasm/release/build/latticelog_mcp.wasm"
DEFAULT_MOONRUN = Path(os.path.expanduser("~/.moon/bin/moonrun"))
MAX_TOOL_RESULT_BYTES = 1024 * 1024  # 1 MiB MCP Apps host limit
RAW_JSON_BUDGET_BYTES = 150 * 1024

VOLATILE_KEYS = {"eval_us", "collect_us"}


def strip_timings(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: strip_timings(v) for k, v in obj.items() if k not in VOLATILE_KEYS}
    if isinstance(obj, list):
        return [strip_timings(x) for x in obj]
    if isinstance(obj, str) and ("\"eval_us\":" in obj or "\"collect_us\":" in obj):
        return re.sub(r'"(eval_us|collect_us)":\s*[0-9]+(?:\.[0-9]+)?', r'"\1":0', obj)
    return obj


def canonical_sha256(obj: Any) -> str:
    s = json.dumps(strip_timings(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def read_proc_rss(pid: int) -> tuple[int, int]:
    """Return (VmRSS_kB, VmHWM_kB) on Linux, or (0, 0) if unavailable."""
    rss = 0
    hwm = 0
    try:
        txt = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        for line in txt.splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm = int(line.split()[1])
    except OSError:
        pass
    return rss, hwm


def percentile(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1))))
    return round(s[idx], 3)


def max_proof_depth(proof: dict[str, Any] | None) -> int:
    if not isinstance(proof, dict):
        return 0
    nodes = proof.get("nodes")
    root = proof.get("root")
    if not isinstance(nodes, dict) or not isinstance(root, int):
        return 0
    memo: dict[int, int] = {}
    visiting: set[int] = set()

    def children(n: dict[str, Any]) -> list[int]:
        out: list[int] = []
        t = n.get("type")
        if t == "RuleDerivation":
            for k in ("premises", "negations"):
                arr = n.get(k)
                if isinstance(arr, list):
                    out.extend(x for x in arr if isinstance(x, int))
        elif t == "LatticeJoin":
            arr = n.get("inputs")
            if isinstance(arr, list):
                out.extend(x for x in arr if isinstance(x, int))
        elif t == "Widened":
            for k in ("prev_node", "trigger_node"):
                v = n.get(k)
                if isinstance(v, int):
                    out.append(v)
        elif t == "Narrowed":
            for k in ("prior_node", "rhs_node"):
                v = n.get(k)
                if isinstance(v, int):
                    out.append(v)
        return out

    def dfs(nid: int) -> int:
        if nid in memo:
            return memo[nid]
        if nid in visiting:
            return 0
        n = nodes.get(str(nid))
        if not isinstance(n, dict):
            return 0
        visiting.add(nid)
        best = 0
        for cid in children(n):
            d = dfs(cid)
            if d > best:
                best = d
        visiting.remove(nid)
        memo[nid] = best + 1
        return best + 1

    return max(0, dfs(root) - 1)


class McpClient:
    def __init__(self, cmd: list[str], label: str, timeout_s: float = 60.0) -> None:
        self.cmd = cmd
        self.label = label
        self.timeout_s = timeout_s
        self.next_id = 1
        self.non_json_lines = 0
        self.non_utf8_lines = 0
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            bufsize=-1,
        )
        self.lock = threading.Lock()

    def _read_line_bytes(self) -> bytes:
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            stderr_txt = ""
            if self.proc.stderr is not None and self.proc.poll() is not None:
                stderr_txt = self.proc.stderr.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(
                f"[{self.label}] EOF/crash (rc={self.proc.poll()}) stderr={stderr_txt!r}"
            )
        return line

    def raw_roundtrip(self, payload: bytes) -> tuple[dict[str, Any], float, int]:
        with self.lock:
            assert self.proc.stdin is not None
            t0 = time.perf_counter()
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()
            line = self._read_line_bytes()
            dt_ms = (time.perf_counter() - t0) * 1000.0
            try:
                txt = line.decode("utf-8")
            except UnicodeDecodeError:
                self.non_utf8_lines += 1
                raise RuntimeError(f"[{self.label}] Non-UTF8 stdout line ({len(line)} B)")
            try:
                obj = json.loads(txt)
            except json.JSONDecodeError as exc:
                self.non_json_lines += 1
                raise RuntimeError(f"[{self.label}] Non-JSON stdout line: {txt[:200]!r} ({exc})")
            if not isinstance(obj, dict):
                self.non_json_lines += 1
                raise RuntimeError(f"[{self.label}] Non-object JSON-RPC line: {txt[:200]!r}")
            return obj, dt_ms, len(line)

    def rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        modern: bool = False,
    ) -> tuple[dict[str, Any], float, int]:
        req_id = self.next_id
        self.next_id += 1
        p = dict(params) if params is not None else {}
        if modern:
            meta = dict(p.get("_meta", {}))
            meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"
            p["_meta"] = meta
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None or modern:
            msg["params"] = p
        raw = (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        obj, dt_ms, nbytes = self.raw_roundtrip(raw)
        if obj.get("id") != req_id:
            raise RuntimeError(f"[{self.label}] ID mismatch: expected {req_id}, got {obj.get('id')}")
        return obj, dt_ms, nbytes

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        modern: bool = False,
    ) -> tuple[dict[str, Any], float, int]:
        resp, dt_ms, _ = self.rpc(
            "tools/call",
            {"name": name, "arguments": arguments},
            modern=modern,
        )
        if "error" in resp:
            raise RuntimeError(f"[{self.label}] Unexpected RPC error in {name}: {resp['error']}")
        result = resp["result"]
        result_bytes = len(json.dumps(result, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        return result, dt_ms, result_bytes

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        with self.lock:
            msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                msg["params"] = params
            assert self.proc.stdin is not None
            self.proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8"))
            self.proc.stdin.flush()

    def init_legacy(self) -> float:
        resp, dt_ms, _ = self.rpc(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "latticelog-mcp-stress", "version": "0.2.1"},
            },
        )
        assert resp["result"]["serverInfo"]["version"] == "0.2.1"
        self.notify("notifications/initialized", {})
        return dt_ms

    def rss(self) -> tuple[int, int]:
        return read_proc_rss(self.proc.pid)

    def close(self) -> tuple[int, str]:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            rc = self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait(timeout=5)
        err = ""
        if self.proc.stderr:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
        return rc, err


def collect_fingerprint() -> dict[str, Any]:
    def cmd_out(cmd: list[str]) -> str:
        try:
            return subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True).strip()
        except Exception as e:
            return f"UNAVAILABLE ({e})"

    os_pretty = "unknown"
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    mem_total_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
    except OSError:
        pass
    moonrun = str(DEFAULT_MOONRUN) if DEFAULT_MOONRUN.exists() else "moonrun"
    return {
        "os": os_pretty,
        "kernel": cmd_out(["uname", "-srmo"]),
        "cpu_count": os.cpu_count(),
        "ram_mib": round(mem_total_kb / 1024.0, 1),
        "python": platform.python_version(),
        "moon": cmd_out(["moon", "version"]),
        "moonc": cmd_out(["moonc", "-v"]),
        "moonrun": cmd_out([moonrun, "--version"]),
        "git": cmd_out(["git", "--version"]),
        "chrome": cmd_out(["/usr/bin/google-chrome", "--version"]),
        "node": cmd_out(["node", "--version"]),
        "git_head": cmd_out(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"]),
    }


def make_scale_graph(n_pkgs: int, spine_hops: int, target_edges: int) -> dict[str, Any]:
    """
    Generate a cyclic multi-package graph whose shortest path from p_0 to p_{spine_hops}
    is GUARANTEED to be exactly `spine_hops` hops (cross-layer diamonds preserve exact depth,
    local dense cycles live on non-spine packages).
    """
    rng = random.Random(20261222 + n_pkgs)
    edges: set[tuple[str, str]] = set()
    # Spine: p_{i+1} depends on p_i for i in 0..spine_hops-1
    for i in range(spine_hops):
        edges.add((f"p_{i + 1}", f"p_{i}"))

    # Cross-layer diamond detours (strictly >= 1-hop length, never skipping a spine node)
    # Branch nodes attached to spine node i feed back into spine node i+2 via 2-hop diamond.
    diamond_base = spine_hops + 1
    d_idx = diamond_base
    for i in range(0, max(0, spine_hops - 1)):
        if d_idx >= n_pkgs:
            break
        b = f"p_{d_idx}"
        edges.add((b, f"p_{i}"))
        edges.add((f"p_{i + 2}", b))
        d_idx += 1

    # Local dense 3-cycles and random edges among non-spine nodes (plus outgoing from spine_hops)
    pool_start = min(n_pkgs - 1, d_idx)
    if n_pkgs - pool_start >= 3:
        for i in range(pool_start, n_pkgs - 2, 3):
            edges.add((f"p_{i}", f"p_{i + 1}"))
            edges.add((f"p_{i + 1}", f"p_{i + 2}"))
            edges.add((f"p_{i + 2}", f"p_{i}"))
        # Connect a few non-spine clusters downstream of p_1 so demand-driven closure traverses cycles!
        hook_count = min(20, (n_pkgs - pool_start) // 3)
        for k in range(hook_count):
            edges.add((f"p_{pool_start + k * 3}", "p_1"))

    # Fill up to target_edges WITHOUT allowing pool/diamond edges to feed back into spine/diamond nodes,
    # guaranteeing shortest path from p_0 to p_{spine_hops} is EXACTLY `spine_hops` hops while
    # `TouchedPkgReach` still traverses all dense cyclic clusters attached downstream of p_1.
    attempts = 0
    while len(edges) < target_edges and attempts < target_edges * 20:
        attempts += 1
        a = rng.randint(pool_start, n_pkgs - 1)
        b = rng.randint(1, n_pkgs - 1)
        if a == b:
            continue
        # Only allow pool nodes to depend on other pool nodes or spine nodes in 1..spine_hops-1
        if b < pool_start and (b == 0 or b >= spine_hops):
            continue
        edges.add((f"p_{a}", f"p_{b}"))

    # Verify exact shortest hop distance from p_0 to p_{spine_hops} via BFS (PkgDep(d, p) => p -> d)
    adj: dict[str, list[str]] = {}
    for d, p in edges:
        adj.setdefault(p, []).append(d)
    dist: dict[str, int] = {"p_0": 0}
    q = ["p_0"]
    qi = 0
    while qi < len(q):
        cur = q[qi]
        qi += 1
        for nxt in adj.get(cur, ()):
            if nxt not in dist:
                dist[nxt] = dist[cur] + 1
                q.append(nxt)
    assert dist.get(f"p_{spine_hops}") == spine_hops, (
        f"Graph invariant broken: expected {spine_hops} hops, got {dist.get(f'p_{spine_hops}')}"
    )

    dep_list = sorted([list(e) for e in edges])
    return {
        "n_pkgs": n_pkgs,
        "spine_hops": spine_hops,
        "edge_count": len(dep_list),
        "rows": {
            "Request": [["delete_file", "p_0/core.mbt", "delete"]],
            "PolicyMode": [["deny_only"]],
            "Target": [["p_0/core.mbt"]],
            "TargetState": [["p_0/core.mbt", "clean_tracked"]],
            "PathProp": [["p_0/core.mbt", False, False, False, False, False]],
            "FileInPkg": [["p_0/core.mbt", "p_0"]],
            "PublicReleasePkg": [[f"p_{spine_hops}"]],
            "PkgDep": dep_list,
        },
    }


def make_batch_delete_scale500() -> tuple[dict[str, Any], list[str], list[str]]:
    g = make_scale_graph(500, 10, 2500)
    edges = [tuple(e) for e in g["rows"]["PkgDep"]]
    # Pick 5 packages that definitely have downstream dependents, and 5 fresh isolated leaf packages
    dep_srcs = [f"p_{i}" for i in range(5)]
    ind_pkgs = [f"iso_{i}" for i in range(5)]
    dep_files = [f"{p}/api.mbt" for p in dep_srcs]
    ind_files = [f"{p}/note.mbt" for p in ind_pkgs]
    all_targets = dep_files + ind_files
    file_pkgs = [[f"{p}/api.mbt", p] for p in dep_srcs] + [[f"{p}/note.mbt", p] for p in ind_pkgs]
    # Note: make sure none of iso_i appear in PkgDep or PublicReleasePkg
    rows = {
        "Request": [["delete_file", "batch-10", "delete"]],
        "PolicyMode": [["deny_only"]],
        "Target": [[t] for t in all_targets],
        "TargetState": [[t, "clean_tracked"] for t in all_targets],
        "PathProp": [[t, False, False, False, False, False] for t in all_targets],
        "FileInPkg": file_pkgs,
        "PublicReleasePkg": [["p_10"]],
        "PkgDep": [list(e) for e in edges],
    }
    return rows, dep_files, ind_files


def make_cyclonedx_sbom(n_components: int, n_cves: int = 15) -> tuple[dict[str, Any], list[str], list[str]]:
    """
    Build a realistic CycloneDX JSON with cycles, multi-layer deps, `n_cves` CVEs
    (some VEX-exempt, some active critical/high), and mixed permissive/copyleft licenses.
    """
    rng = random.Random(20261222 + n_components)
    components = []
    deps = []
    gpl_pkgs: list[str] = []
    vex_pkgs: list[tuple[str, str]] = []
    permissive = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]
    copyleft = ["GPL-3.0-only", "AGPL-3.0-only", "LGPL-3.0-only"]

    root_ref = "pkg:root-app@1.0.0"
    for i in range(n_components):
        ref = f"pkg:lib-{i}@1.{i % 10}.0"
        scope = "dev" if (i >= 10 and i % 10 == 9) else "required"
        if i in (3, 17, 41) or (n_components >= 500 and i == 250):
            lic = copyleft[i % len(copyleft)]
            if scope == "required":
                gpl_pkgs.append(ref)
        else:
            lic = permissive[i % len(permissive)]
        components.append({
            "bom-ref": ref,
            "name": f"lib-{i}",
            "version": f"1.{i % 10}.0",
            "scope": scope,
            "licenses": [{"license": {"id": lic}}],
        })

    # Root fans out to first 6 required packages
    deps.append({"ref": root_ref, "dependsOn": [f"pkg:lib-{i}@1.{i % 10}.0" for i in range(min(6, n_components))]})
    for i in range(n_components):
        targets = set()
        if i + 1 < n_components:
            targets.add(f"pkg:lib-{i + 1}@1.{(i + 1) % 10}.0")
        if i + 6 < n_components:
            targets.add(f"pkg:lib-{i + 6}@1.{(i + 6) % 10}.0")
        # Introduce local cycles every 12 components
        if i % 12 == 5 and i >= 2:
            targets.add(f"pkg:lib-{i - 2}@1.{(i - 2) % 10}.0")
        # Extra deterministic fan-out
        for _ in range(2):
            j = rng.randint(0, n_components - 1)
            if j != i:
                targets.add(f"pkg:lib-{j}@1.{j % 10}.0")
        if targets:
            deps.append({"ref": f"pkg:lib-{i}@1.{i % 10}.0", "dependsOn": sorted(targets)})

    # Ensure GPL packages are definitely reachable from root via prod chain
    for gp in gpl_pkgs:
        deps[0]["dependsOn"].append(gp)
    deps[0]["dependsOn"] = sorted(set(deps[0]["dependsOn"]))

    vulns = []
    active_vuln_pairs: list[tuple[str, str]] = []
    for k in range(n_cves):
        vid = f"CVE-2026-{1000 + k}"
        idx = (k * 5) % n_components
        # avoid dev-only for active vulns
        if idx >= 10 and idx % 10 == 9:
            idx -= 1
        ref = f"pkg:lib-{idx}@1.{idx % 10}.0"
        sev = "critical" if k % 3 == 0 else ("high" if k % 3 == 1 else "medium")
        state = "not_affected" if k % 5 == 4 else "exploitable"
        if state == "exploitable" and sev in ("critical", "high"):
            active_vuln_pairs.append((vid, ref))
        vulns.append({
            "id": vid,
            "ratings": [{"severity": sev}],
            "affects": [{"ref": ref}],
            "analysis": {"state": state},
        })
        if k == 0:
            vex_pkgs.append((vid, ref))

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": root_ref,
                "name": "root-app",
                "version": "1.0.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        },
        "components": components,
        "dependencies": deps,
        "vulnerabilities": vulns,
    }
    return sbom, gpl_pkgs, active_vuln_pairs


def make_enterprise_rbac(n_users: int = 500, n_roles: int = 100, layers: int = 8, n_resources: int = 500) -> dict[str, Any]:
    rng = random.Random(20261222)
    inherits = []
    # 8-layer inheritance chains with local cycles
    for r in range(n_roles - 1):
        if (r + 1) % layers != 0:
            inherits.append([f"role_{r}", f"role_{r + 1}"])
    # Cross-layer cycle inside every chain
    for base in range(0, n_roles - layers + 1, layers):
        inherits.append([f"role_{base + 2}", f"role_{base}"])
    # Cross-chain merges
    for base in range(0, n_roles - layers, layers):
        inherits.append([f"role_{base + layers - 1}", f"role_{base + layers}"])

    user_roles = []
    for u in range(n_users):
        base_r = (u % (n_roles // layers)) * layers
        user_roles.append([f"user_{u}", f"role_{base_r}"])

    role_perms = []
    for res in range(n_resources):
        r_idx = min(n_roles - 1, (res % (n_roles // layers)) * layers + (layers - 1))
        role_perms.append([f"role_{r_idx}", f"res_{res}", "read"])
        if res % 5 == 0:
            role_perms.append([f"role_{r_idx}", f"res_{res}", "write"])
    # Ensure user_0 -> role_0 -> ... -> role_{n_roles-1} reaches res_0 write AND gets ExplicitDeny
    role_perms.append([f"role_{n_roles - 1}", "res_0", "write"])
    role_perms.append([f"role_{n_roles - 1}", "res_1", "write"])

    # Add extra randomized perms
    for _ in range(n_resources):
        role_perms.append([f"role_{rng.randint(0, n_roles - 1)}", f"res_{rng.randint(0, n_resources - 1)}", "read"])

    return {
        "UserRole": user_roles,
        "RoleInherit": inherits,
        "RolePerm": role_perms,
        "ExplicitDeny": [["role_7", "res_0", "write"]],
        "AccessRequest": [["user_0", "res_0", "write"]],
        "SensitiveResource": [[f"res_{i}"] for i in range(0, n_resources, 10)],
    }


def run_m1(label: str, cmd: list[str], quick: bool) -> dict[str, Any]:
    scales = [(10, 3, 25), (50, 6, 200), (200, 8, 900), (500, 10, 2500)]
    if not quick:
        scales.extend([(1000, 15, 5000), (2000, 20, 10000)])

    scale_results = []
    for n_pkgs, spine_hops, target_edges in scales:
        cli = McpClient(cmd, f"{label}:M1:{n_pkgs}")
        try:
            cli.init_legacy()
            g = make_scale_graph(n_pkgs, spine_hops, target_edges)
            cli.call_tool("load_policy", {"session": "m1", "preset": "workspace_guard", "deny_only": True})
            _, ingest_ms, _ = cli.call_tool("ingest_json", {"session": "m1", "rows": g["rows"]})
            chk_res, check_rtt_ms, chk_bytes = cli.call_tool(
                "check_action",
                {"session": "m1", "query_relations": ["TouchedPkgHops"], "include_proof_summary": True},
            )
            assert not chk_res.get("isError"), f"{label} M1 Scale-{n_pkgs} check failed: {chk_res}"
            sc = chk_res["structuredContent"]
            assert sc["decision"] == "deny", f"Scale-{n_pkgs} expected deny, got {sc['decision']}"
            hops_rows = sc.get("queried", {}).get("TouchedPkgHops", [])
            pub_pkg = f"p_{spine_hops}"
            spine_hop_found = None
            for row in hops_rows:
                if row.get("src_pkg") == "p_0" and row.get("downstream") == pub_pkg:
                    val = row.get("hops")
                    spine_hop_found = int(val) if isinstance(val, str) else val
            exp_res, exp_rtt_ms, exp_bytes = cli.call_tool(
                "explain_verdict",
                {
                    "session": "m1",
                    "relation": "DenyReason",
                    "tuple": ["transitive_release_impact", "p_0/core.mbt"],
                    "max_nodes": 256,
                    "max_depth": 64,
                },
            )
            assert not exp_res.get("isError"), f"Scale-{n_pkgs} explain failed: {exp_res}"
            exp_sc = exp_res["structuredContent"]
            assert exp_sc.get("found") is True, f"Scale-{n_pkgs} proof missing!"
            pdepth = max_proof_depth(exp_sc.get("proof"))
            rss_kb, hwm_kb = cli.rss()
            assert chk_bytes < MAX_TOOL_RESULT_BYTES, f"Scale-{n_pkgs} check CallToolResult {chk_bytes} >= 1 MiB"
            assert exp_bytes < MAX_TOOL_RESULT_BYTES, f"Scale-{n_pkgs} explain CallToolResult {exp_bytes} >= 1 MiB"
            scale_results.append({
                "scale": f"Scale-{n_pkgs}",
                "n_pkgs": n_pkgs,
                "spine_hops": spine_hops,
                "observed_hops": spine_hop_found,
                "edges": g["edge_count"],
                "decision": sc["decision"],
                "ingest_ms": round(ingest_ms, 2),
                "eval_ms": round(sc["eval_us"] / 1000.0, 2),
                "check_rtt_ms": round(check_rtt_ms, 2),
                "explain_ms": round(exp_rtt_ms, 2),
                "total_facts": sc["stats"]["total_facts"],
                "proof_nodes": sc["stats"]["proof_nodes"],
                "verdict_bytes": chk_bytes,
                "explain_bytes": exp_bytes,
                "explain_kept": exp_sc["proof"]["kept_nodes"],
                "explain_total": exp_sc["proof"]["total_nodes"],
                "explain_depth": pdepth,
                "rss_mb": round(rss_kb / 1024.0, 2),
                "peak_rss_mb": round(hwm_kb / 1024.0, 2),
                "verdict_sha256": canonical_sha256({
                    "decision": sc["decision"],
                    "deny_reasons": sc["deny_reasons"],
                    "observed_hops": spine_hop_found,
                }),
            })
        finally:
            rc, _ = cli.close()
            assert rc == 0 and cli.non_json_lines == 0

    # Batch 10-target deletion on Scale-500 (5 depended, 5 independent)
    cli_b = McpClient(cmd, f"{label}:M1:batch10")
    try:
        cli_b.init_legacy()
        rows, dep_files, ind_files = make_batch_delete_scale500()
        cli_b.call_tool("load_policy", {"session": "batch", "preset": "workspace_guard", "deny_only": True})
        cli_b.call_tool("ingest_json", {"session": "batch", "rows": rows})
        bres, _, b_bytes = cli_b.call_tool("check_action", {"session": "batch", "include_proof_summary": True})
        assert not bres.get("isError")
        bsc = bres["structuredContent"]
        deny_targets = set()
        for item in bsc["deny_reasons"]:
            arr = json.loads(item)
            if arr[0] in ("delete_depended_pkg_file", "transitive_release_impact", "compound_risk_threshold"):
                deny_targets.add(arr[1])
        dep_only = set()
        for item in bsc["deny_reasons"]:
            arr = json.loads(item)
            if arr[0] == "delete_depended_pkg_file":
                dep_only.add(arr[1])
        esc_targets = set()
        for item in bsc["escalate_reasons"]:
            arr = json.loads(item)
            esc_targets.add(arr[1])
        assert dep_only == set(dep_files), f"Batch dep mismatch: got {dep_only}, want {set(dep_files)}"
        assert deny_targets == set(dep_files), f"Batch deny leaked to independent files: {deny_targets}"
        assert set(ind_files).issubset(esc_targets), f"Independent files missing from escalate: {esc_targets}"
        # Verify unmixed proof attribution for dep_files[2]
        p_res, _, _ = cli_b.call_tool(
            "explain_verdict",
            {"session": "batch", "relation": "DenyReason", "tuple": ["delete_depended_pkg_file", dep_files[2]]},
        )
        summary = p_res["structuredContent"]["summary"]
        assert "p_2" in summary and all(f not in summary for f in ind_files), f"Proof cross-contamination: {summary}"
        batch_result = {
            "dep_files_denied": sorted(dep_only),
            "ind_files_denied": sorted(deny_targets & set(ind_files)),
            "ind_files_escalated": sorted(esc_targets & set(ind_files)),
            "exact_attribution": True,
            "proof_unmixed": True,
            "eval_ms": round(bsc["eval_us"] / 1000.0, 2),
            "call_tool_result_bytes": b_bytes,
        }
    finally:
        rc, _ = cli_b.close()
        assert rc == 0 and cli_b.non_json_lines == 0

    return {"scales": scale_results, "batch10_scale500": batch_result}


def run_m2(label: str, cmd: list[str], wif_count: int, quick: bool) -> dict[str, Any]:
    cli = McpClient(cmd, f"{label}:M2", timeout_s=120.0)
    try:
        cli.init_legacy()
        sbom, gpl_pkgs, active_vulns = make_cyclonedx_sbom(30, n_cves=5)
        cli.call_tool("load_policy", {"session": "leak", "preset": "sbom_audit"})
        cli.call_tool("ingest_json", {"session": "leak", "json_data": sbom})
        base_chk, _, _ = cli.call_tool("check_action", {"session": "leak", "include_proof_summary": False})
        base_denies = base_chk["structuredContent"]["deny_reasons"]
        assert base_chk["structuredContent"]["decision"] == "deny" and len(base_denies) >= 2

        sample_points = {100, 500, 1000, 2500, 5000, wif_count}
        rss_samples: dict[str, dict[str, int]] = {}
        lats: list[float] = []
        v0, p0 = active_vulns[0]
        g0 = gpl_pkgs[0]

        for i in range(1, wif_count + 1):
            m = i % 5
            if m == 0:
                args = {
                    "session": "leak",
                    "add_rows": {"VexExempt": [[v0, p0]]},
                    "explain_added": True,
                }
            elif m == 1:
                args = {
                    "session": "leak",
                    "retract_rows": {"PkgLicense": [[g0, "GPL-3.0-only"]]},
                    "add_rows": {"PkgLicense": [[g0, "MIT"]]},
                    "explain_added": True,
                }
            elif m == 2:
                args = {
                    "session": "leak",
                    "retract_keys": {"PkgLicense": [[g0, "GPL-3.0-only"]]},
                    "explain_added": True,
                }
            elif m == 3:
                args = {
                    "session": "leak",
                    "add_rows": {
                        "VulnSeverity": [["CVE-2026-9999", "critical"]],
                        "VulnAffect": [["CVE-2026-9999", "pkg:lib-0@1.0.0"]],
                    },
                    "explain_added": True,
                }
            else:
                args = {
                    "session": "leak",
                    "add_rows": {"VexExempt": [[v, p] for v, p in active_vulns]},
                    "retract_keys": {"PkgLicense": [[gp, "GPL-3.0-only"] for gp in gpl_pkgs] + [[gp, "AGPL-3.0-only"] for gp in gpl_pkgs] + [[gp, "LGPL-3.0-only"] for gp in gpl_pkgs]},
                    "explain_added": True,
                }
            res, dt_ms, _ = cli.call_tool("simulate_what_if", args)
            assert not res.get("isError"), f"{label} M2 step {i} failed: {res}"
            sc = res["structuredContent"]
            assert sc["parent_isolated"] is True
            lats.append(dt_ms)
            if i in sample_points:
                rss_kb, hwm_kb = cli.rss()
                rss_samples[str(i)] = {"rss_kb": rss_kb, "hwm_kb": hwm_kb}
            if i % 500 == 0 or i == wif_count:
                chk, _, _ = cli.call_tool("check_action", {"session": "leak", "include_proof_summary": False})
                assert chk["structuredContent"]["decision"] == "deny"
                assert chk["structuredContent"]["deny_reasons"] == base_denies

        # 100-session LRU eviction storm (max 16 slots)
        n_sessions = 40 if quick else 100
        rss_before_lru, _ = cli.rss()
        for i in range(n_sessions):
            sname = f"s_{i:03d}"
            r1, _, _ = cli.call_tool("load_policy", {"session": sname, "preset": "rbac_audit"})
            assert not r1.get("isError")
            r2, _, _ = cli.call_tool(
                "ingest_json",
                {
                    "session": sname,
                    "rows": {
                        "UserRole": [[f"u_{i}", f"r_{i}"]],
                        "RolePerm": [[f"r_{i}", f"res_{i}", "read"]],
                        "AccessRequest": [[f"u_{i}", f"res_{i}", "read"]],
                    },
                },
            )
            assert not r2.get("isError")
        rss_after_lru, hwm_after_lru = cli.rss()

        # Check last 16 active sessions intact
        kept_ok = 0
        for i in range(n_sessions - 16, n_sessions):
            sname = f"s_{i:03d}"
            chk, _, _ = cli.call_tool("check_action", {"session": sname, "query_relations": ["UserRole"], "include_proof_summary": False})
            assert not chk.get("isError"), f"Active session {sname} lost!"
            sc = chk["structuredContent"]
            assert sc["decision"] == "allow"
            assert sc["queried"]["UserRole"] == [{"user": f"u_{i}", "role": f"r_{i}"}]
            kept_ok += 1

        # Probe evicted sessions (0 .. n_sessions - 17)
        evicted_rejected = 0
        for i in range(0, n_sessions - 16):
            sname = f"s_{i:03d}"
            chk, _, _ = cli.call_tool("check_action", {"session": sname, "include_proof_summary": False})
            assert chk.get("isError") is True, f"Evicted session {sname} unexpectedly succeeded!"
            evicted_rejected += 1

        # Re-verify last 16 still intact after probing evicted ones
        chk_tail, _, _ = cli.call_tool("check_action", {"session": f"s_{n_sessions - 1:03d}", "include_proof_summary": False})
        assert not chk_tail.get("isError") and chk_tail["structuredContent"]["decision"] == "allow"

        return {
            "what_if_count": wif_count,
            "rss_samples": rss_samples,
            "latency_ms": {
                "p50": percentile(lats, 50),
                "p95": percentile(lats, 95),
                "p99": percentile(lats, 99),
                "max": round(max(lats), 3),
                "first100_p50": percentile(lats[:100], 50),
                "last100_p50": percentile(lats[-100:], 50),
            },
            "parent_uncontaminated": True,
            "lru_storm": {
                "total_sessions_created": n_sessions,
                "active_16_intact": kept_ok,
                "evicted_gracefully_rejected": evicted_rejected,
                "rss_before_kb": rss_before_lru,
                "rss_after_kb": rss_after_lru,
                "hwm_after_kb": hwm_after_lru,
            },
        }
    finally:
        rc, _ = cli.close()
        assert rc == 0 and cli.non_json_lines == 0


def run_m3(label: str, cmd: list[str]) -> dict[str, Any]:
    cli = McpClient(cmd, f"{label}:M3", timeout_s=60.0)
    attacks: list[dict[str, Any]] = []
    try:
        cli.init_legacy()
        # Establish healthy anchor session
        sbom, _, _ = make_cyclonedx_sbom(20, n_cves=4)
        cli.call_tool("load_policy", {"session": "healthy_anchor", "preset": "sbom_audit"})
        cli.call_tool("ingest_json", {"session": "healthy_anchor", "json_data": sbom})
        anchor_chk, _, _ = cli.call_tool("check_action", {"session": "healthy_anchor", "include_proof_summary": False})
        anchor_dec = anchor_chk["structuredContent"]["decision"]
        anchor_denies = anchor_chk["structuredContent"]["deny_reasons"]
        assert anchor_dec == "deny"

        def verify_anchor(tag: str) -> None:
            r, _, _ = cli.call_tool("check_action", {"session": "healthy_anchor", "include_proof_summary": False})
            assert not r.get("isError"), f"{label} anchor failed after {tag}: {r}"
            sc = r["structuredContent"]
            assert sc["decision"] == anchor_dec and sc["deny_reasons"] == anchor_denies, (
                f"{label} anchor corrupted after {tag}: {sc}"
            )
            w, _, _ = cli.call_tool("simulate_what_if", {"session": "healthy_anchor", "explain_added": False})
            assert not w.get("isError") and w["structuredContent"]["parent_isolated"] is True

        def record_tool_attack(name: str, tool: str, args: dict[str, Any], expect_substr: str | None = None) -> None:
            res, dt_ms, rbytes = cli.call_tool(tool, args)
            is_err = bool(res.get("isError"))
            txt = ""
            if isinstance(res.get("content"), list) and res["content"]:
                txt = str(res["content"][0].get("text", ""))
            matched = (expect_substr.lower() in txt.lower()) if expect_substr else is_err
            assert is_err, f"{label} attack {name} did NOT return isError=true: {txt[:200]}"
            assert matched, f"{label} attack {name} missing {expect_substr!r}: {txt[:240]}"
            verify_anchor(name)
            attacks.append({
                "attack": name,
                "status": "DEFENDED",
                "is_error": is_err,
                "elapsed_ms": round(dt_ms, 2),
                "result_bytes": rbytes,
                "anchor_ok": True,
                "snippet": txt.replace("\n", " ")[:140],
            })

        # 1. Division by zero (simulate_what_if & check_action)
        cli.call_tool("load_policy", {
            "session": "bomb_div",
            "program": "rel X(a: Int).\nrel Bad(r: Int).\nBad(10 / a) :- X(a).\n",
        })
        cli.call_tool("ingest_json", {"session": "bomb_div", "rows": {"X": [[1]]}})
        record_tool_attack("1a_div_zero_what_if", "simulate_what_if", {"session": "bomb_div", "add_rows": {"X": [[0]]}}, "div")
        # Confirm bomb_div parent itself remained healthy after simulate_what_if abort!
        bchk, _, _ = cli.call_tool("check_action", {"session": "bomb_div", "include_proof_summary": False})
        assert not bchk.get("isError"), f"{label} bomb_div parent poisoned by what_if div0!"
        record_tool_attack("1b_div_zero_check_action", "check_action", {"session": "bomb_div", "action_rows": {"X": [[0]]}}, "div")
        # Confirm bomb_div parent still healthy after check_action abort!
        bchk2, _, _ = cli.call_tool("check_action", {"session": "bomb_div", "include_proof_summary": False})
        assert not bchk2.get("isError"), f"{label} bomb_div parent poisoned by check_action div0!"

        # 2. Int64 overflow (simulate_what_if & check_action)
        cli.call_tool("load_policy", {
            "session": "bomb_ovf",
            "program": "rel X(a: Int).\nrel Bad(r: Int).\nBad(9223372036854775807 + a) :- X(a).\n",
        })
        cli.call_tool("ingest_json", {"session": "bomb_ovf", "rows": {"X": [[0]]}})
        record_tool_attack("2a_int64_overflow_what_if", "simulate_what_if", {"session": "bomb_ovf", "add_rows": {"X": [[1]]}}, "overflow")
        record_tool_attack("2b_int64_overflow_check_action", "check_action", {"session": "bomb_ovf", "action_rows": {"X": [[1]]}}, "overflow")

        # 3. Infinite increment bomb -> max_facts / max_iterations
        cli.call_tool("load_policy", {
            "session": "bomb_inc",
            "program": "rel N(x: Int).\nN(0).\nN(x + 1) :- N(x).\n",
            "max_facts": 500,
            "max_iterations": 500,
        })
        record_tool_attack("3_infinite_inc_bomb", "check_action", {"session": "bomb_inc"}, "E017")

        # 4. Cartesian product / proof node explosion bomb -> max_proof_nodes
        cli.call_tool("load_policy", {
            "session": "bomb_proof",
            "program": "rel A(x: Int).\nrel B(x: Int, y: Int).\nB(x, y) :- A(x), A(y).\n",
            "max_proof_nodes": 128,
            "max_facts": 20000,
        })
        cli.call_tool("ingest_json", {"session": "bomb_proof", "rows": {"A": [[i] for i in range(30)]}})
        record_tool_attack("4_cartesian_proof_bomb", "check_action", {"session": "bomb_proof"}, "E017")

        # 5. E006 non-monotone lattice read error
        record_tool_attack(
            "5_e006_non_monotone",
            "load_policy",
            {"session": "bad_e006", "program": "rel E(a: Int).\nlat L(a: Int; v: Min<Int>).\nL(a; 1) :- E(a).\nL(a; 0 - v) :- L(a; v).\n"},
            "E006",
        )

        # 6. E001 syntax error
        record_tool_attack(
            "6_e001_syntax_error",
            "load_policy",
            {"session": "bad_e001", "program": "rel Bad(((.\n"},
            "E001",
        )

        # 7. 256-level deeply nested expression
        deep_expr = ("(" * 256) + "a" + (")" * 256)
        # Note: might be rejected OR compiled safely — either way process must survive & anchor stay healthy!
        dres, ddt, drbytes = cli.call_tool(
            "load_policy",
            {"session": "deep_256", "program": f"rel X(a: Int).\nrel Y(a: Int).\nY({deep_expr}) :- X(a).\n"},
        )
        verify_anchor("7_deep_expr_256")
        attacks.append({
            "attack": "7_deep_expr_256",
            "status": "DEFENDED" if dres.get("isError") else "COMPILED_SAFELY",
            "is_error": bool(dres.get("isError")),
            "elapsed_ms": round(ddt, 2),
            "result_bytes": drbytes,
            "anchor_ok": True,
            "snippet": str(dres["content"][0].get("text", "")).replace("\n", " ")[:140],
        })

        # 8. Exponential shared Set DAG bomb (set_tree_nodes guard)
        cli.call_tool("load_policy", {
            "session": "bomb_set_dag",
            "program": "rel Dag(i: Int, s: Set).\nDag(0, set[0]).\nDag(i + 1, set[prev, set[prev, i]]) :- Dag(i, prev), i < 24.\n",
        })
        record_tool_attack("8_exp_shared_set_dag_bomb", "check_action", {"session": "bomb_set_dag"}, "E017")

        # 9. ShredRule limits: 35-level deep (>32), 150 rules (>128), invalid each_key
        deep_rule: dict[str, Any] = {"path": [{"field": "leaf"}], "rel": "R", "cols": ["self"]}
        for _ in range(34):
            deep_rule = {"path": [{"field": "n"}], "children": [deep_rule]}
        record_tool_attack(
            "9a_shred_depth_35",
            "ingest_json",
            {"session": "healthy_anchor", "json_data": {}, "shred_rules": [deep_rule]},
            "max depth",
        )
        many_rules = [{"path": [{"field": f"k{i}"}], "rel": "DevOnly", "cols": ["self"], "optional": True} for i in range(150)]
        record_tool_attack(
            "9b_shred_rules_150",
            "ingest_json",
            {"session": "healthy_anchor", "json_data": {}, "shred_rules": many_rules},
            "max rule count",
        )
        record_tool_attack(
            "9c_shred_invalid_each_key",
            "ingest_json",
            {"session": "healthy_anchor", "json_data": {}, "shred_rules": [{"path": ["each_key"], "rel": "DevOnly", "cols": ["self"]}]},
            "each_key",
        )

        # 10. Protocol boundary attacks: >4 MiB line, truncated JSON, unknown method, bad resource URI
        huge_line = b'{"jsonrpc":"2.0","id":9001,"method":"ping","pad":"' + (b"A" * (4 * 1024 * 1024 + 2048)) + b'"}\n'
        obj, dt_ms, nb = cli.raw_roundtrip(huge_line)
        assert obj.get("error", {}).get("code") == -32600, f"Expected -32600, got {obj}"
        verify_anchor("10a_line_over_4mib")
        attacks.append({"attack": "10a_line_over_4mib", "status": "DEFENDED", "rpc_code": -32600, "elapsed_ms": round(dt_ms, 2), "anchor_ok": True})

        obj, dt_ms, _ = cli.raw_roundtrip(b'{"jsonrpc":"2.0","id":9002,"method":"pi\n')
        assert obj.get("error", {}).get("code") == -32700, f"Expected -32700, got {obj}"
        verify_anchor("10b_truncated_json")
        attacks.append({"attack": "10b_truncated_json", "status": "DEFENDED", "rpc_code": -32700, "elapsed_ms": round(dt_ms, 2), "anchor_ok": True})

        obj, dt_ms, _ = cli.rpc("does/not/exist", {})
        assert obj.get("error", {}).get("code") == -32601, f"Expected -32601, got {obj}"
        verify_anchor("10c_unknown_method")
        attacks.append({"attack": "10c_unknown_method", "status": "DEFENDED", "rpc_code": -32601, "elapsed_ms": round(dt_ms, 2), "anchor_ok": True})

        obj, dt_ms, _ = cli.rpc("resources/read", {"uri": "ui://latticelog/nope.html"})
        assert obj.get("error", {}).get("code") == -32602, f"Expected -32602, got {obj}"
        verify_anchor("10d_bad_resource_uri")
        attacks.append({"attack": "10d_bad_resource_uri", "status": "DEFENDED", "rpc_code": -32602, "elapsed_ms": round(dt_ms, 2), "anchor_ok": True})

        # 11. Lone UTF-16 surrogate, control chars, 50 KB string, multilingual Unicode
        raw_surrogate = (
            '{"jsonrpc":"2.0","id":9011,"method":"tools/call","params":{"name":"ingest_json",'
            '"arguments":{"session":"healthy_anchor","rows":{"DevOnly":[["\\ud800bad"]]}}}}\n'
        ).encode("utf-8")
        obj_s, dt_s, _ = cli.raw_roundtrip(raw_surrogate)
        verify_anchor("11a_lone_utf16_surrogate")
        attacks.append({
            "attack": "11a_lone_utf16_surrogate",
            "status": "DEFENDED",
            "elapsed_ms": round(dt_s, 2),
            "stdout_valid_utf8_json": True,
            "result_kind": "rpc_error" if "error" in obj_s else ("tool_error" if obj_s["result"].get("isError") else "sanitized_ok"),
            "anchor_ok": True,
        })

        # 50 KB string + control chars + multilingual Unicode
        nasty_str = "中文测试🛡️العربيةe\u0301\x01\x07\x1f" + ("Z" * 50000)
        cli.call_tool("load_policy", {"session": "uni_sess", "preset": "sbom_audit"})
        u_res, dt_u, _ = cli.call_tool("ingest_json", {"session": "uni_sess", "rows": {"DevOnly": [[nasty_str]]}})
        assert not u_res.get("isError")
        verify_anchor("11b_ctrl_50kb_unicode")
        attacks.append({
            "attack": "11b_ctrl_50kb_unicode",
            "status": "HANDLED_CLEANLY",
            "elapsed_ms": round(dt_u, 2),
            "stdout_valid_utf8_json": True,
            "anchor_ok": True,
        })

        # Raw invalid UTF-8 byte sequence
        obj_u, dt_raw_u, _ = cli.raw_roundtrip(b"\xff\xfe\xfd\n")
        assert obj_u.get("error", {}).get("code") == -32700
        verify_anchor("11c_invalid_utf8_bytes")
        attacks.append({"attack": "11c_invalid_utf8_bytes", "status": "DEFENDED", "rpc_code": -32700, "elapsed_ms": round(dt_raw_u, 2), "anchor_ok": True})

        # 12. 500-node dense cycle explain_verdict pruning (max_nodes=32, max_depth=16)
        # Use an 18-hop spine so total proof nodes > 40, forcing BFS truncation at kept_nodes <= 32.
        g500 = make_scale_graph(500, 18, 2500)
        cli.call_tool("load_policy", {"session": "prune500", "preset": "workspace_guard", "deny_only": True})
        cli.call_tool("ingest_json", {"session": "prune500", "rows": g500["rows"]})
        cli.call_tool("check_action", {"session": "prune500", "include_proof_summary": False})
        p_res, dt_p, p_bytes = cli.call_tool(
            "explain_verdict",
            {
                "session": "prune500",
                "relation": "DenyReason",
                "tuple": ["transitive_release_impact", "p_0/core.mbt"],
                "max_nodes": 32,
                "max_depth": 16,
            },
        )
        assert not p_res.get("isError")
        psc = p_res["structuredContent"]
        proof = psc["proof"]
        assert proof["kept_nodes"] <= 32, f"Pruning exceeded max_nodes=32: {proof['kept_nodes']}"
        assert proof["total_nodes"] > 32, f"Expected >32 proof nodes to stress pruning, got {proof['total_nodes']}"
        assert proof["truncated"] is True, f"Expected truncated=true, got {proof}"
        assert p_bytes < MAX_TOOL_RESULT_BYTES
        verify_anchor("12_dense_cycle_explain_prune")
        attacks.append({
            "attack": "12_dense_cycle_explain_prune",
            "status": "DEFENDED",
            "kept_nodes": proof["kept_nodes"],
            "total_nodes": proof["total_nodes"],
            "truncated": proof["truncated"],
            "result_bytes": p_bytes,
            "elapsed_ms": round(dt_p, 2),
            "anchor_ok": True,
        })

        return {
            "total_attacks": len(attacks),
            "all_survived": True,
            "anchor_intact_throughout": True,
            "non_json_lines": cli.non_json_lines,
            "non_utf8_lines": cli.non_utf8_lines,
            "attacks": attacks,
        }
    finally:
        rc, _ = cli.close()
        assert rc == 0 and cli.non_json_lines == 0


def run_m4(label: str, cmd: list[str], quick: bool) -> dict[str, Any]:
    sbom_sizes = [100, 500] if quick else [100, 500, 1500]
    sbom_results = []
    for n in sbom_sizes:
        cli = McpClient(cmd, f"{label}:M4:sbom{n}", timeout_s=90.0)
        try:
            cli.init_legacy()
            sbom, gpl_pkgs, active_vulns = make_cyclonedx_sbom(n, n_cves=15)
            cli.call_tool("load_policy", {"session": "sbom", "preset": "sbom_audit"})
            ing_res, shred_ms, _ = cli.call_tool("ingest_json", {"session": "sbom", "json_data": sbom})
            assert not ing_res.get("isError"), f"SBOM-{n} ingest failed: {ing_res}"
            chk_res, _, chk_bytes = cli.call_tool("check_action", {"session": "sbom", "include_proof_summary": True})
            assert not chk_res.get("isError"), f"SBOM-{n} check failed: {chk_res}"
            sc = chk_res["structuredContent"]
            assert sc["decision"] == "deny"
            exp_res, exp_ms, exp_bytes = cli.call_tool("explain_verdict", {"session": "sbom", "max_nodes": 64, "max_depth": 32})
            assert not exp_res.get("isError")
            retract_lics = [[gp, "GPL-3.0-only"] for gp in gpl_pkgs] + [[gp, "AGPL-3.0-only"] for gp in gpl_pkgs] + [[gp, "LGPL-3.0-only"] for gp in gpl_pkgs]
            wif_res, wif_rtt_ms, wif_bytes = cli.call_tool(
                "simulate_what_if",
                {
                    "session": "sbom",
                    "add_rows": {"VexExempt": [[v, p] for v, p in active_vulns]},
                    "retract_keys": {"PkgLicense": retract_lics},
                    "explain_added": True,
                },
            )
            assert not wif_res.get("isError")
            wsc = wif_res["structuredContent"]
            assert wsc["before_decision"] == "deny" and wsc["after_decision"] == "allow", (
                f"SBOM-{n} expected deny->allow, got {wsc['before_decision']}->{wsc['after_decision']} (remaining={wsc['relation_diffs']})"
            )
            assert chk_bytes < MAX_TOOL_RESULT_BYTES and exp_bytes < MAX_TOOL_RESULT_BYTES and wif_bytes < MAX_TOOL_RESULT_BYTES
            digest_payload = {
                "decision": sc["decision"],
                "deny_reasons": sc["deny_reasons"],
                "before": wsc["before_decision"],
                "after": wsc["after_decision"],
                "resolved": wsc["resolved_violations"],
                "total_facts": sc["stats"]["total_facts"],
            }
            sbom_results.append({
                "components": n,
                "shred_facts": ing_res["structuredContent"]["shred_facts_loaded"],
                "shred_ms": round(shred_ms, 2),
                "eval_ms": round(sc["eval_us"] / 1000.0, 2),
                "explain_ms": round(exp_ms, 2),
                "what_if_ms": round(wsc["eval_us"] / 1000.0, 2),
                "what_if_rtt_ms": round(wif_rtt_ms, 2),
                "total_facts": sc["stats"]["total_facts"],
                "proof_nodes": sc["stats"]["proof_nodes"],
                "deny_count": len(sc["deny_reasons"]),
                "resolved_count": len(wsc["resolved_violations"]),
                "check_bytes": chk_bytes,
                "explain_bytes": exp_bytes,
                "sha256": canonical_sha256(digest_payload),
            })
        finally:
            rc, _ = cli.close()
            assert rc == 0 and cli.non_json_lines == 0

    # Enterprise RBAC: 500 users x 100 roles x 8-layer cyclic inheritance x 500 resources + ExplicitDeny
    n_u, n_r, n_res = (100, 32, 100) if quick else (500, 100, 500)
    cli_r = McpClient(cmd, f"{label}:M4:rbac", timeout_s=90.0)
    try:
        cli_r.init_legacy()
        rows = make_enterprise_rbac(n_u, n_r, 8, n_res)
        cli_r.call_tool("load_policy", {"session": "rbac", "preset": "rbac_audit"})
        _, ing_ms, _ = cli_r.call_tool("ingest_json", {"session": "rbac", "rows": rows})
        chk, _, chk_b = cli_r.call_tool("check_action", {"session": "rbac", "query_relations": ["AllowedAccess", "DeniedByPolicy", "GrantedByRole"], "include_proof_summary": True})
        assert not chk.get("isError")
        rsc = chk["structuredContent"]
        assert rsc["decision"] == "deny"
        assert '["explicit_deny","res_0"]' in rsc["deny_reasons"]
        assert rsc["queried"]["AllowedAccess"] == []
        assert len(rsc["queried"]["GrantedByRole"]) > 0
        # Explain AllowedAccess absent or DenyReason chain
        exp, exp_ms, exp_b = cli_r.call_tool("explain_verdict", {"session": "rbac", "relation": "DenyReason", "tuple": ["explicit_deny", "res_0"]})
        assert not exp.get("isError") and exp["structuredContent"]["found"] is True
        # What-If: retract ExplicitDeny -> allow
        wif, _, _ = cli_r.call_tool(
            "simulate_what_if",
            {"session": "rbac", "retract_keys": {"ExplicitDeny": [["role_7", "res_0", "write"]]}},
        )
        wsc = wif["structuredContent"]
        assert wsc["before_decision"] == "deny" and wsc["after_decision"] == "allow"
        # What-If 2: revoke key role inheritance -> missing_permission
        wif2, _, _ = cli_r.call_tool(
            "simulate_what_if",
            {
                "session": "rbac",
                "retract_keys": {
                    "ExplicitDeny": [["role_7", "res_0", "write"]],
                    "RoleInherit": [["role_0", "role_1"]],
                },
            },
        )
        wsc2 = wif2["structuredContent"]
        assert wsc2["after_decision"] == "deny"
        rbac_digest = {
            "decision": rsc["decision"],
            "deny_reasons": rsc["deny_reasons"],
            "total_facts": rsc["stats"]["total_facts"],
            "wif_retract_deny": [wsc["before_decision"], wsc["after_decision"]],
            "wif_revoke_inherit": [wsc2["before_decision"], wsc2["after_decision"]],
        }
        rbac_result = {
            "users": n_u,
            "roles": n_r,
            "resources": n_res,
            "ingest_ms": round(ing_ms, 2),
            "eval_ms": round(rsc["eval_us"] / 1000.0, 2),
            "explain_ms": round(exp_ms, 2),
            "wif_retract_deny_ms": round(wsc["eval_us"] / 1000.0, 2),
            "wif_revoke_inherit_ms": round(wsc2["eval_us"] / 1000.0, 2),
            "total_facts": rsc["stats"]["total_facts"],
            "proof_nodes": rsc["stats"]["proof_nodes"],
            "decision": rsc["decision"],
            "explicit_deny_overrode_grant": True,
            "check_bytes": chk_b,
            "explain_bytes": exp_b,
            "sha256": canonical_sha256(rbac_digest),
        }
    finally:
        rc, _ = cli_r.close()
        assert rc == 0 and cli_r.non_json_lines == 0

    return {"sbom": sbom_results, "rbac": rbac_result}


def prepare_m5_fixtures(quick: bool) -> tuple[Path, Path]:
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    real_dir = TMP_ROOT / "real_latticelog"
    if not (real_dir / ".git").exists():
        if real_dir.exists():
            shutil.rmtree(real_dir)
        subprocess.check_call(
            ["git", "clone", "--depth", "1", "https://github.com/wehhew/latticelog.git", str(real_dir)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    noise_dir = TMP_ROOT / "noise_repo"
    if noise_dir.exists():
        shutil.rmtree(noise_dir)
    noise_dir.mkdir(parents=True)
    outside_key = TMP_ROOT / "outside_secret.key"
    outside_key.write_text("DUMMY_NOT_A_REAL_SECRET", encoding="utf-8")

    def git(*args: str) -> None:
        subprocess.check_call(["git", "-C", str(noise_dir), *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    git("init", "-q")
    git("config", "user.name", "Stress Bot")
    git("config", "user.email", "stress@example.com")
    (noise_dir / ".gitignore").write_text("noise/\n", encoding="utf-8")
    (noise_dir / "moon.mod").write_text('name = "local/noise"\nversion = "0.1.0"\n', encoding="utf-8")
    (noise_dir / "dir with spaces").mkdir()
    dirty_name = 'dir with spaces/don\'t "break" 测试.mbt'
    (noise_dir / dirty_name).write_text("fn init_v() -> Int { 1 }\n", encoding="utf-8")

    # 20-hop tracked symlink chain pointing to outside .key
    hop_dir = noise_dir / "hops"
    hop_dir.mkdir()
    os.symlink(str(outside_key), hop_dir / "hop_20")
    for h in range(19, 0, -1):
        os.symlink(f"hop_{h + 1}", hop_dir / f"hop_{h}")
    # 3-node symlink cycle
    os.symlink("cyc_b", hop_dir / "cyc_a")
    os.symlink("cyc_c", hop_dir / "cyc_b")
    os.symlink("cyc_a", hop_dir / "cyc_c")

    git("add", ".")
    git("commit", "-qm", "init noise fixture")

    # Make the Chinese/quotes file dirty
    (noise_dir / dirty_name).write_text("fn init_v() -> Int { 2 }\n", encoding="utf-8")

    # Place 10,000 ignored noise files (1,000 in quick mode)
    n_noise = 1000 if quick else 10000
    nroot = noise_dir / "noise"
    for b in range(n_noise // 250):
        sub = nroot / f"bucket_{b:02d}"
        sub.mkdir(parents=True, exist_ok=True)
        for j in range(250):
            (sub / f"f_{j:03d}.tmp").write_text("x", encoding="utf-8")

    return real_dir, noise_dir


def run_m5(label: str, cmd: list[str], real_dir: Path, noise_dir: Path) -> dict[str, Any]:
    cli = McpClient(cmd, f"{label}:M5", timeout_s=60.0)
    try:
        cli.init_legacy()
        real_cases = [
            ("datalog/lattice/builtins.mbt", "deny", "delete_depended_pkg_file"),
            ("datalog/eval.mbt", "deny", "delete_depended_pkg_file"),
            ("datalog/moon.mod", "deny", "protected_file"),
            ("README.md", "escalate", None),
        ]
        real_results = []
        wasm_sandbox_restricted = False
        for target, exp_dec, exp_code in real_cases:
            res, rtt_ms, rbytes = cli.call_tool(
                "scan_workspace",
                {
                    "session": "m5_real",
                    "workspace_dir": str(real_dir),
                    "request": {
                        "tool_name": "delete_file",
                        "detail": target,
                        "intent": "cleanup",
                    },
                    "deny_only": True,
                },
            )
            if res.get("isError"):
                msg = res["content"][0]["text"]
                if label == "wasm":
                    wasm_sandbox_restricted = True
                    real_results.append({"target": target, "sandbox_graceful_error": True, "message": msg[:140]})
                    continue
                raise RuntimeError(f"[{label}] M5 real_latticelog {target} unexpected error: {msg}")
            sc = res["structuredContent"]
            got_dec = sc["decision"]
            denies = sc["deny_reasons"]
            real_results.append({
                "target": target,
                "expected_decision": exp_dec,
                "decision": got_dec,
                "deny_reasons": denies,
                "collect_ms": round(sc["collect_us"] / 1000.0, 2),
                "eval_ms": round(sc["eval_us"] / 1000.0, 2),
                "rtt_ms": round(rtt_ms, 2),
                "result_bytes": rbytes,
                "passed": (got_dec == exp_dec) and (exp_code is None or any(exp_code in d for d in denies)),
            })
            assert real_results[-1]["passed"], f"[{label}] M5 {target} failed: {real_results[-1]}"

        # Noise repo checks
        dirty_rel = 'dir with spaces/don\'t "break" 测试.mbt'
        noise_cases = [
            (dirty_rel, "deny", "delete_dirty_unrecoverable"),
            ("hops/hop_1", "deny", "symlink_secret_escape"),
            ("hops/cyc_a", "escalate", None),
        ]
        noise_results = []
        for target, exp_dec, exp_code in noise_cases:
            res, rtt_ms, rbytes = cli.call_tool(
                "scan_workspace",
                {
                    "session": "m5_noise",
                    "workspace_dir": str(noise_dir),
                    "request": {
                        "tool_name": "remove",
                        "detail": f"remove {target}",
                        "body": json.dumps({"path": target}),
                        "intent": ["cleanup"],
                    },
                    "deny_only": True,
                },
            )
            if res.get("isError"):
                msg = res["content"][0]["text"]
                if label == "wasm":
                    wasm_sandbox_restricted = True
                    noise_results.append({"target": target, "sandbox_graceful_error": True, "message": msg[:140]})
                    continue
                raise RuntimeError(f"[{label}] M5 noise {target} unexpected error: {msg}")
            sc = res["structuredContent"]
            got_dec = sc["decision"]
            denies = sc["deny_reasons"]
            passed = (got_dec == exp_dec) and (exp_code is None or any(exp_code in d for d in denies))
            noise_results.append({
                "target": target,
                "expected_decision": exp_dec,
                "decision": got_dec,
                "deny_reasons": denies,
                "collect_ms": round(sc["collect_us"] / 1000.0, 2),
                "eval_ms": round(sc["eval_us"] / 1000.0, 2),
                "rtt_ms": round(rtt_ms, 2),
                "result_bytes": rbytes,
                "passed": passed,
            })
            assert passed, f"[{label}] M5 noise {target} failed: {noise_results[-1]}"
        return {
            "wasm_sandbox_restricted": wasm_sandbox_restricted,
            "real_latticelog": real_results,
            "noise_10k_symlinks": noise_results,
        }
    finally:
        rc, _ = cli.close()
        assert rc == 0 and cli.non_json_lines == 0


def run_m6_worker(worker_id: int, kind: str, cmd: list[str], steps: int) -> dict[str, Any]:
    cli = McpClient(cmd, f"M6:{kind}:{worker_id}", timeout_s=60.0)
    transcript_hashes: list[str] = []
    lats: list[float] = []
    sbom, gpl_pkgs, active_vulns = make_cyclonedx_sbom(24, n_cves=4)
    try:
        # Step 1: modern discover
        disc, dt, _ = cli.rpc("server/discover", {})
        assert disc["result"]["resultType"] == "complete"
        assert "2026-07-28" in disc["result"]["supportedVersions"]
        transcript_hashes.append(canonical_sha256(disc["result"]))
        lats.append(dt)

        # Step 2: legacy initialize
        init_r, dt, _ = cli.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "m6", "version": "1"}})
        assert init_r["result"]["protocolVersion"] == "2025-11-25"
        transcript_hashes.append(canonical_sha256(init_r["result"]))
        lats.append(dt)

        # Step 3..steps: mixed modern & legacy RPCs
        v0, p0 = active_vulns[0]
        g0 = gpl_pkgs[0]
        for s in range(3, steps + 1):
            modern = (s % 2 == 0)
            phase = s % 6
            if phase == 3:
                r, dt, _ = cli.call_tool("load_policy", {"session": "c", "preset": "sbom_audit"}, modern=modern)
            elif phase == 4:
                r, dt, _ = cli.call_tool("ingest_json", {"session": "c", "clear_first": True, "json_data": sbom}, modern=modern)
            elif phase == 5:
                r, dt, _ = cli.call_tool("check_action", {"session": "c", "include_proof_summary": False}, modern=modern)
            elif phase == 0:
                r, dt, _ = cli.call_tool("explain_verdict", {"session": "c", "max_nodes": 32}, modern=modern)
            elif phase == 1:
                r, dt, _ = cli.call_tool(
                    "simulate_what_if",
                    {"session": "c", "add_rows": {"VexExempt": [[v0, p0]]}, "retract_keys": {"PkgLicense": [[g0, "GPL-3.0-only"]]}},
                    modern=modern,
                )
            else:
                r, dt, _ = cli.rpc("tools/list", {}, modern=modern)
                r = r["result"]
            assert not r.get("isError"), f"M6 worker {worker_id} step {s} error: {r}"
            if modern:
                assert r.get("resultType") == "complete"
            transcript_hashes.append(canonical_sha256(r))
            lats.append(dt)

        final_sha = hashlib.sha256("|".join(transcript_hashes).encode("utf-8")).hexdigest()
        return {
            "worker_id": worker_id,
            "kind": kind,
            "steps_ok": len(transcript_hashes),
            "p50_ms": percentile(lats, 50),
            "p95_ms": percentile(lats, 95),
            "transcript_sha256": final_sha,
            "non_json_lines": cli.non_json_lines,
        }
    finally:
        rc, _ = cli.close()
        assert rc == 0 and cli.non_json_lines == 0


def run_m6(native_cmd: list[str], wasm_cmd: list[str], quick: bool) -> dict[str, Any]:
    n_each = 2 if quick else 8
    steps = 20 if quick else 50
    t0 = time.perf_counter()
    jobs = [(i, "native", native_cmd) for i in range(n_each)] + [(n_each + i, "wasm", wasm_cmd) for i in range(n_each)]
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        futs = [ex.submit(run_m6_worker, wid, kind, cmd, steps) for wid, kind, cmd in jobs]
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    results.sort(key=lambda x: x["worker_id"])
    native_shas = {r["transcript_sha256"] for r in results if r["kind"] == "native"}
    wasm_shas = {r["transcript_sha256"] for r in results if r["kind"] == "wasm"}
    assert len(native_shas) == 1 and len(wasm_shas) == 1 and native_shas == wasm_shas, (
        f"M6 SHA-256 mismatch! native={native_shas}, wasm={wasm_shas}"
    )
    total_rpcs = sum(r["steps_ok"] for r in results)
    return {
        "workers_native": n_each,
        "workers_wasm": n_each,
        "steps_per_worker": steps,
        "total_rpcs": total_rpcs,
        "total_rpcs_ok": total_rpcs,
        "wall_ms": elapsed_ms,
        "shared_transcript_sha256": next(iter(native_shas)),
        "wasm_equals_native_bit_exact": True,
        "native_p50_ms": percentile([r["p50_ms"] for r in results if r["kind"] == "native"], 50),
        "wasm_p50_ms": percentile([r["p50_ms"] for r in results if r["kind"] == "wasm"], 50),
    }


def run_m7_ui(native_cmd: list[str], quick: bool) -> dict[str, Any]:
    from playwright.sync_api import sync_playwright

    shots_dir = TMP_ROOT / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    strict_csp = (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "img-src data: blob:; font-src data: blob:;"
    )
    light_vars = {
        "--color-background-primary": "#ffffff",
        "--color-background-secondary": "#f6f8fa",
        "--color-background-tertiary": "#eef1f5",
        "--color-background-danger": "#ffebe9",
        "--color-background-success": "#dafbe1",
        "--color-background-warning": "#fff8c5",
        "--color-background-info": "#ddf4ff",
        "--color-text-primary": "#1b1f24",
        "--color-text-secondary": "#57606a",
        "--color-text-tertiary": "#6e7781",
        "--color-text-danger": "#cf222e",
        "--color-text-success": "#1a7f37",
        "--color-text-warning": "#9a6700",
        "--color-text-info": "#0969da",
        "--color-border-primary": "#d0d7de",
        "--color-border-secondary": "#e5e9ef",
        "--font-sans": "system-ui, -apple-system, 'Segoe UI', 'Noto Sans SC', Roboto, sans-serif",
        "--font-mono": "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    }
    dark_vars = {
        "--color-background-primary": "#0d1117",
        "--color-background-secondary": "#161b22",
        "--color-background-tertiary": "#21262d",
        "--color-background-danger": "rgba(248, 81, 73, 0.16)",
        "--color-background-success": "rgba(46, 160, 67, 0.18)",
        "--color-background-warning": "rgba(187, 128, 9, 0.2)",
        "--color-background-info": "rgba(56, 139, 253, 0.16)",
        "--color-text-primary": "#e6edf3",
        "--color-text-secondary": "#8b949e",
        "--color-text-tertiary": "#6e7681",
        "--color-text-danger": "#ff7b72",
        "--color-text-success": "#3fb950",
        "--color-text-warning": "#d29922",
        "--color-text-info": "#58a6ff",
        "--color-border-primary": "#30363d",
        "--color-border-secondary": "#262c34",
        "--font-sans": "system-ui, -apple-system, 'Segoe UI', 'Noto Sans SC', Roboto, sans-serif",
        "--font-mono": "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    }

    cli = McpClient(native_cmd, "M7:native", timeout_s=60.0)
    srv = None
    try:
        cli.init_legacy()
        res_read, _, _ = cli.rpc("resources/read", {"uri": "ui://latticelog/guard.html"})
        app_html = res_read["result"]["contents"][0]["text"]
        app_bytes = app_html.encode("utf-8")

        sbom500, gpl_pkgs, active_vulns = make_cyclonedx_sbom(500, n_cves=15)
        cli.call_tool("load_policy", {"session": "sbom-500", "preset": "sbom_audit"})
        cli.call_tool("ingest_json", {"session": "sbom-500", "json_data": sbom500})
        chk500, _, chk500_bytes = cli.call_tool("check_action", {"session": "sbom-500", "include_proof_summary": True})
        assert chk500_bytes < MAX_TOOL_RESULT_BYTES, f"M7 SBOM-500 check result too large: {chk500_bytes}"
        panel_res, _, panel_bytes = cli.call_tool("open_guard_panel", {"session": "sbom-500"})
        assert panel_bytes < MAX_TOOL_RESULT_BYTES, f"M7 open_guard_panel too large: {panel_bytes}"

        host_state: dict[str, Any] = {"theme": "light", "locale": "zh-CN", "vars": light_vars}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path.startswith("/host"):
                    cfg = json.dumps(host_state)
                    page = f"""<!doctype html><html><head><meta charset="utf-8"><style>html,body{{margin:0;height:100%}}#f{{width:100%;height:100%;border:0;display:block}}</style></head><body><iframe id="f" src="/app" sandbox="allow-scripts"></iframe><script>
const CFG={cfg};const f=document.getElementById("f");window.__ready=false;
const post=m=>f.contentWindow.postMessage(m,"*");
window.__pushResult=r=>post({{jsonrpc:"2.0",method:"ui/notifications/tool-result",params:r}});
window.__updateCtx=c=>post({{jsonrpc:"2.0",method:"ui/notifications/host-context-changed",params:c}});
window.addEventListener("message",async ev=>{{
  if(ev.source!==f.contentWindow)return;const m=ev.data;if(!m||m.jsonrpc!=="2.0")return;
  if(m.method==="ui/initialize"&&m.id!==undefined){{
    post({{jsonrpc:"2.0",id:m.id,result:{{protocolVersion:"2026-01-26",hostInfo:{{name:"stress-host",version:"1"}},hostCapabilities:{{serverTools:{{}},message:{{text:{{}}}},updateModelContext:{{text:{{}}}}}},hostContext:{{theme:CFG.theme,locale:CFG.locale,displayMode:"inline",availableDisplayModes:["inline","fullscreen"],styles:{{variables:CFG.vars}}}}}}}});return;
  }}
  if(m.method==="ui/notifications/initialized"){{window.__ready=true;return;}}
  if(m.id!==undefined&&(m.method==="tools/call"||m.method==="tools/list"||m.method==="resources/read")){{
    const res=await fetch("/rpc",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{method:m.method,params:m.params}})}});
    const j=await res.json();post(j.error?{{jsonrpc:"2.0",id:m.id,error:j.error}}:{{jsonrpc:"2.0",id:m.id,result:j.result}});
  }}
}});</script></body></html>""".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(page)))
                    self.end_headers()
                    self.wfile.write(page)
                elif self.path.startswith("/app"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Security-Policy", strict_csp)
                    self.send_header("Content-Length", str(len(app_bytes)))
                    self.end_headers()
                    self.wfile.write(app_bytes)
                elif self.path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                if self.path == "/rpc":
                    ln = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(ln).decode("utf-8"))
                    resp, _, _ = cli.rpc(body["method"], body.get("params"))
                    out = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        console_errors: list[str] = []
        page_errors: list[str] = []
        csp_violations: list[str] = []

        def check_layout(frame: Any, tag: str) -> dict[str, Any]:
            return frame.evaluate(
                """(tag) => {
                  const doc = document.documentElement;
                  const body = document.body;
                  const sw = Math.max(doc.scrollWidth, body.scrollWidth);
                  const vw = doc.clientWidth;
                  const btns = Array.from(document.querySelectorAll('button')).filter(b => {
                    const st = getComputedStyle(b);
                    return st.display !== 'none' && st.visibility !== 'hidden' && b.getBoundingClientRect().width > 0;
                  });
                  const overlaps = [];
                  for (let i=0;i<btns.length;i++) {
                    const r1 = btns[i].getBoundingClientRect();
                    for (let j=i+1;j<btns.length;j++) {
                      const r2 = btns[j].getBoundingClientRect();
                      const ox = Math.min(r1.right,r2.right)-Math.max(r1.left,r2.left);
                      const oy = Math.min(r1.bottom,r2.bottom)-Math.max(r1.top,r2.top);
                      if (ox > 1 && oy > 1) overlaps.push([btns[i].textContent?.trim(), btns[j].textContent?.trim()]);
                    }
                  }
                  return { tag, viewW: vw, scrollWidth: sw, overflowPx: Math.max(0, Math.round(sw - vw)), buttonOverlaps: overlaps, btnCount: btns.length };
                }""",
                tag,
            )

        layouts = []
        toggles = 4 if quick else 10
        wif_clicks = 2 if quick else 5

        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path="/usr/bin/google-chrome",
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            locale_metrics = {}
            for loc in ("zh-CN", "en-US"):
                host_state["locale"] = loc
                host_state["theme"] = "light"
                host_state["vars"] = light_vars
                ctx = browser.new_context(viewport={"width": 1280, "height": 800})
                p = ctx.new_page()
                p.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                p.on("pageerror", lambda e: page_errors.append(str(e)))
                t0 = time.perf_counter()
                p.goto(f"{base_url}/host", wait_until="domcontentloaded")
                p.wait_for_function("() => window.__ready === true", timeout=15000)
                f = p.frame(url=f"{base_url}/app")
                assert f is not None
                f.evaluate("() => { window.__csp=[]; document.addEventListener('securitypolicyviolation', e => window.__csp.push(e.violatedDirective+':'+e.blockedURI)); }")
                p.evaluate("(r) => window.__pushResult(r)", panel_res)
                expected_badge = "DENY · 已拦截" if loc == "zh-CN" else "DENY"
                f.wait_for_function(f"() => document.getElementById('decision-badge')?.textContent === {json.dumps(expected_badge)}", timeout=15000)
                paint_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                layouts.append(check_layout(f, f"{loc}:1280x800_light"))
                p.set_viewport_size({"width": 420, "height": 700})
                p.wait_for_timeout(120)
                layouts.append(check_layout(f, f"{loc}:420x700_light"))
                p.set_viewport_size({"width": 1280, "height": 800})
                p.wait_for_timeout(100)

                if loc == "zh-CN":
                    # 10x rapid lang toggles
                    t_lang = time.perf_counter()
                    for _ in range(toggles):
                        f.locator("#btn-lang").click()
                    lang_toggle_ms = round((time.perf_counter() - t_lang) * 1000.0, 2)

                    # 10x light/dark theme toggles
                    t_theme = time.perf_counter()
                    for k in range(toggles):
                        if k % 2 == 0:
                            p.evaluate("(v) => window.__updateCtx({theme:'dark',styles:{variables:v}})", dark_vars)
                        else:
                            p.evaluate("(v) => window.__updateCtx({theme:'light',styles:{variables:v}})", light_vars)
                    theme_toggle_ms = round((time.perf_counter() - t_theme) * 1000.0, 2)
                    p.evaluate("(v) => window.__updateCtx({theme:'dark',styles:{variables:v}})", dark_vars)
                    p.wait_for_timeout(120)
                    layouts.append(check_layout(f, "zh-CN:1280x800_dark"))
                    p.screenshot(path=str(shots_dir / "m7_sbom500_dark_zh.png"), full_page=True)
                    p.evaluate("(v) => window.__updateCtx({theme:'light',styles:{variables:v}})", light_vars)
                    p.wait_for_timeout(80)

                    # Expand/collapse multiple Proof DAG nodes
                    summaries = f.locator("#proof-tree details summary")
                    scnt = min(summaries.count(), 5)
                    for i in range(scnt):
                        summaries.nth(i).click()
                        summaries.nth(i).click()

                    # 5x What-If runs via UI button
                    f.locator("#wif-add").fill(json.dumps({"VexExempt": [[v, r] for v, r in active_vulns[:3]]}))
                    t_wif = time.perf_counter()
                    for _ in range(wif_clicks):
                        f.locator("#btn-run-wif").click()
                        f.wait_for_function("() => (document.getElementById('wif-output')?.innerText || '').includes('父会话零污染')", timeout=15000)
                    wif_stress_ms = round((time.perf_counter() - t_wif) * 1000.0, 2)
                    p.screenshot(path=str(shots_dir / "m7_sbom500_light_zh.png"), full_page=True)
                    locale_metrics[loc] = {
                        "first_paint_ms": paint_ms,
                        "lang_toggle_count": toggles,
                        "lang_toggle_total_ms": lang_toggle_ms,
                        "theme_toggle_count": toggles,
                        "theme_toggle_total_ms": theme_toggle_ms,
                        "proof_nodes_toggled": scnt,
                        "what_if_clicks": wif_clicks,
                        "what_if_total_ms": wif_stress_ms,
                    }
                else:
                    p.screenshot(path=str(shots_dir / "m7_sbom500_light_en.png"), full_page=True)
                    locale_metrics[loc] = {"first_paint_ms": paint_ms}

                csp_violations.extend(f.evaluate("() => window.__csp || []"))
                ctx.close()
            browser.close()

        for lc in layouts:
            assert lc["overflowPx"] == 0, f"M7 horizontal overflow: {lc}"
            assert not lc["buttonOverlaps"], f"M7 button overlap: {lc}"
        assert not console_errors and not page_errors and not csp_violations, (
            f"M7 errors: console={console_errors} page={page_errors} csp={csp_violations}"
        )
        return {
            "html_bytes": len(app_bytes),
            "sbom500_check_bytes": chk500_bytes,
            "sbom500_panel_bytes": panel_bytes,
            "sbom500_deny_count": len(chk500["structuredContent"]["deny_reasons"]),
            "locales": locale_metrics,
            "layouts": layouts,
            "console_errors": console_errors,
            "page_errors": page_errors,
            "csp_violations": csp_violations,
        }
    finally:
        if srv is not None:
            srv.shutdown()
        cli.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="Run reduced counts suitable for quick regression/CI")
    ap.add_argument("--with-ui", action="store_true", help="Also run M7 headless Chromium strict-CSP stress test")
    ap.add_argument("--wasm-wif", type=int, default=0, help="Override Wasm M2 simulate_what_if iterations (default: 1000 full / 100 quick)")
    ap.add_argument("--only", type=str, default="", help="Comma-separated subset, e.g. M1,M3")
    ap.add_argument("--output", type=str, default=str(REPO_ROOT / "results/stress_v020/stress_v020_raw.json"))
    args = ap.parse_args()

    selected = {s.strip().upper() for s in args.only.split(",") if s.strip()} if args.only else {"M1", "M2", "M3", "M4", "M5", "M6", "M7"}
    if not args.with_ui and "M7" in selected and not args.only:
        selected.discard("M7")

    native_cmd = [str(DEFAULT_NATIVE_BIN)]
    wasm_cmd = [str(DEFAULT_MOONRUN), str(DEFAULT_WASM_BIN)]

    report: dict[str, Any] = {
        "schema": "latticelog_mcp.stress.v1",
        "version": "0.2.1",
        "mode": "quick" if args.quick else "full",
        "fingerprint": collect_fingerprint(),
        "results": {},
    }

    if "M1" in selected:
        print("=== Running M1 (Scale-10..2000 + Batch-10) ===", flush=True)
        m1_n = run_m1("native", native_cmd, args.quick)
        m1_w = run_m1("wasm", wasm_cmd, args.quick)
        parity = all(a["verdict_sha256"] == b["verdict_sha256"] for a, b in zip(m1_n["scales"], m1_w["scales"]))
        assert parity, "M1 Native vs Wasm verdict SHA-256 mismatch!"
        report["results"]["M1"] = {"native": m1_n, "wasm": m1_w, "parity_ok": parity}

    if "M2" in selected:
        print("=== Running M2 (5000 What-If + 100-Session LRU) ===", flush=True)
        n_wif = 200 if args.quick else 5000
        w_wif = args.wasm_wif if args.wasm_wif > 0 else (100 if args.quick else 1000)
        m2_n = run_m2("native", native_cmd, n_wif, args.quick)
        m2_w = run_m2("wasm", wasm_cmd, w_wif, args.quick)
        report["results"]["M2"] = {"native": m2_n, "wasm": m2_w}

    if "M3" in selected:
        print("=== Running M3 (12 Malicious/Budget/Boundary Attacks) ===", flush=True)
        m3_n = run_m3("native", native_cmd)
        m3_w = run_m3("wasm", wasm_cmd)
        report["results"]["M3"] = {"native": m3_n, "wasm": m3_w}

    if "M4" in selected:
        print("=== Running M4 (Large SBOM + Enterprise RBAC) ===", flush=True)
        m4_n = run_m4("native", native_cmd, args.quick)
        m4_w = run_m4("wasm", wasm_cmd, args.quick)
        sbom_parity = all(a["sha256"] == b["sha256"] for a, b in zip(m4_n["sbom"], m4_w["sbom"]))
        rbac_parity = m4_n["rbac"]["sha256"] == m4_w["rbac"]["sha256"]
        assert sbom_parity and rbac_parity, "M4 Native vs Wasm SHA-256 mismatch!"
        report["results"]["M4"] = {"native": m4_n, "wasm": m4_w, "sbom_parity": sbom_parity, "rbac_parity": rbac_parity}

    if "M5" in selected:
        print("=== Running M5 (Real wehhew/latticelog + 10k Noise + Symlinks) ===", flush=True)
        real_dir, noise_dir = prepare_m5_fixtures(args.quick)
        m5_n = run_m5("native", native_cmd, real_dir, noise_dir)
        m5_w = run_m5("wasm", wasm_cmd, real_dir, noise_dir)
        report["results"]["M5"] = {"native": m5_n, "wasm": m5_w}

    if "M6" in selected:
        print("=== Running M6 (16-way Concurrent Multi-Process + Dual-Protocol) ===", flush=True)
        report["results"]["M6"] = run_m6(native_cmd, wasm_cmd, args.quick)

    if "M7" in selected:
        print("=== Running M7 (Chromium 158 Strict-CSP SBOM-500 UI Stress) ===", flush=True)
        report["results"]["M7"] = run_m7_ui(native_cmd, args.quick)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    out_bytes = raw.encode("utf-8")
    out_path.write_bytes(out_bytes)
    print(f"Wrote {out_path} ({len(out_bytes)} B)", flush=True)
    assert len(out_bytes) < RAW_JSON_BUDGET_BYTES, f"Raw JSON exceeded 150 KB budget: {len(out_bytes)} B"
    return 0


if __name__ == "__main__":
    sys.exit(main())

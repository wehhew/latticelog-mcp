#!/usr/bin/env python3
"""
Gate 2 End-to-End stdio verification harness for `wehhew/latticelog_mcp`.
Pure Python 3 standard library (zero third-party dependencies).

Verifies:
1. Legacy (2025-11-25) & Modern stateless (2026-07-28) NDJSON stdio flows
2. Notification silence, -32700/-32601/-32600 error codes, >4 MiB line guard
3. All 9 MCP tools (including scan_workspace snapshot cache & audit_diff on a real temp git repo)
4. Scale-500 release-mode demand-driven TouchedPkgReach timing & proof_nodes
5. 100% byte-for-byte parity between Wasm (moonrun) and Native after stripping timing fields
6. 200 consecutive simulate_what_if requests with RSS sampling at #50 / #100 / #200
7. Zero non-JSON stdout lines and clean exit code 0 on stdin EOF
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
TIMING_KEYS = {"eval_us", "collect_us"}


def find_binary(pattern: str) -> Path:
    matches = sorted((ROOT / "_build").rglob(pattern))
    release = [
        m
        for m in matches
        if "release" in m.parts
        and "test" not in m.parts
        and not m.name.startswith(".")
        and ".unoptimized." not in m.name
    ]
    if not release:
        raise FileNotFoundError(f"Could not find release binary matching {pattern}")
    return release[0]


def strip_timings(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: strip_timings(v) for k, v in obj.items() if k not in TIMING_KEYS}
    if isinstance(obj, list):
        return [strip_timings(v) for v in obj]
    return obj


def read_rss_kb(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def make_scale500_edges() -> list[list[str]]:
    edges: list[list[str]] = []
    seen: set[str] = set()

    def add_edge(u: int, v: int) -> None:
        key = f"{u}->{v}"
        if u != v and key not in seen:
            seen.add(key)
            edges.append([f"pkg_{u}", f"pkg_{v}"])

    for i in range(10):
        add_edge(i + 1, i)
    add_edge(8, 9)
    seed = 20261221
    mask = 0x7FFFFFFFFFFFFFFF
    while len(edges) < 2458:
        seed = (seed * 6364136223846793005 + 1442695040888963407) & mask
        u = (seed >> 16) % 500
        seed = (seed * 6364136223846793005 + 1442695040888963407) & mask
        v = (seed >> 16) % 500
        if v >= 12:
            add_edge(u, v)
    return edges


class McpProc:
    def __init__(self, cmd: list[str], label: str, extra_env: dict[str, str] | None = None) -> None:
        self.label = label
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            env=env,
        )
        self.next_id = 1
        self.non_json_lines = 0

    def send_raw(self, raw_bytes: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(raw_bytes)
        self.proc.stdin.flush()

    def read_msg(self) -> tuple[dict[str, Any], float]:
        assert self.proc.stdout is not None
        t0 = time.perf_counter()
        line = self.proc.stdout.readline()
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if not line:
            stderr_txt = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
            raise RuntimeError(f"[{self.label}] Unexpected EOF on stdout. stderr={stderr_txt!r}")
        text = line.decode("utf-8").rstrip("\r\n")
        if text.startswith("Content-Length:"):
            self.non_json_lines += 1
            raise RuntimeError(f"[{self.label}] Forbidden Content-Length header on stdout: {text!r}")
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            self.non_json_lines += 1
            raise RuntimeError(f"[{self.label}] Non-JSON stdout line: {text!r} ({exc})") from exc
        return obj, dt_ms

    def rpc(self, method: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any], float]:
        req_id = self.next_id
        self.next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.send_raw((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        resp, dt = self.read_msg()
        assert resp.get("id") == req_id, f"[{self.label}] ID mismatch: {resp}"
        return resp, dt

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.send_raw((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))

    def tool_call(
        self,
        name: str,
        arguments: dict[str, Any],
        modern: bool = False,
    ) -> tuple[dict[str, Any], float]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if modern:
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
        return self.rpc("tools/call", params)

    def close(self) -> tuple[int, str]:
        if self.proc.stdin is not None:
            self.proc.stdin.close()
        rc = self.proc.wait(timeout=10)
        stderr_txt = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
        return rc, stderr_txt


def create_temp_git_workspace(base_dir: Path) -> tuple[Path, bool]:
    ws = base_dir / "demo_repo"
    (ws / "core").mkdir(parents=True)
    (ws / "app").mkdir(parents=True)
    (ws / "svc").mkdir(parents=True)
    (ws / "docs").mkdir(parents=True)
    (ws / "secrets").mkdir(parents=True)
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / "moon.mod").write_text('name = "local/demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (ws / "core" / "moon.pkg").write_text('import {}\n', encoding="utf-8")
    (ws / "core" / "lib.mbt").write_text("pub fn f() -> Int { 1 }\n", encoding="utf-8")
    (ws / "core" / "auth.mbt").write_text("pub fn ok() -> Bool { true }\n", encoding="utf-8")
    (ws / "core" / "pkg.generated.mbti").write_text('package "local/core"\n', encoding="utf-8")
    (ws / "app" / "moon.pkg").write_text('import { "local/core" }\n', encoding="utf-8")
    (ws / "app" / "main.mbt").write_text("fn main {}\n", encoding="utf-8")
    (ws / "svc" / "moon.pkg").write_text('import { "local/core" }\n', encoding="utf-8")
    (ws / "svc" / "svc.mbt").write_text("pub fn run() -> Int { 2 }\n", encoding="utf-8")
    (ws / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (ws / "docs" / "测试说明.md").write_text("hello\n", encoding="utf-8")
    (ws / "secrets" / ".env.prod").write_text("API_KEY=demo\n", encoding="utf-8")
    (ws / ".gitignore").write_text("tmp_trap/\n", encoding="utf-8")
    (ws / ".guard-policy.json").write_text(
        json.dumps({"public_release_pkgs": ["app"], "auto_clean_ignored_dirs": ["tmp_cache"]}),
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=ws, check=True)
    subprocess.run(["git", "add", "."], cwd=ws, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, check=True)
    # Create an ignored trap directory AFTER commit to exercise `audit_diff` --ignored=matching
    (ws / "tmp_trap").mkdir(parents=True)
    used_symlink = False
    try:
        os.symlink("../secrets/.env.prod", ws / "tmp_trap" / "evil_link")
        used_symlink = True
    except OSError:
        (ws / "tmp_trap" / ".env.leaked").write_text("LEAK=1\n", encoding="utf-8")
    return ws, used_symlink


def create_temp_polyglot_workspace(base_dir: Path) -> Path:
    ws = base_dir / "polyglot_repo"
    (ws / "packages" / "app" / "src").mkdir(parents=True)
    (ws / "packages" / "core" / "src").mkdir(parents=True)
    (ws / "crates" / "app" / "src").mkdir(parents=True)
    (ws / "crates" / "core" / "src").mkdir(parents=True)
    (ws / "py" / "app").mkdir(parents=True)
    (ws / "py" / "core").mkdir(parents=True)
    (ws / "go" / "app").mkdir(parents=True)
    (ws / "go" / "core").mkdir(parents=True)
    (ws / ".cargo").mkdir(parents=True)
    (ws / "testdata" / "broken").mkdir(parents=True)

    (ws / ".guard-policy.json").write_text(
        json.dumps(
            {
                "public_release_pkgs": [
                    "@poly/app",
                    "poly-rs-app",
                    "Poly_Py_App",
                    "example.com/poly/app",
                ],
                "ignore_manifest_dirs": ["testdata"],
            }
        ),
        encoding="utf-8",
    )
    (ws / "testdata" / "broken" / "package.json").write_text("{ invalid", encoding="utf-8")
    (ws / ".cargo" / "credentials.toml").write_text('[registry]\ntoken = "x"\n', encoding="utf-8")

    # JS/TS
    (ws / "pnpm-workspace.yaml").write_text('packages:\n  - "packages/*"\n', encoding="utf-8")
    (ws / "packages" / "app" / "package.json").write_text(
        json.dumps({"name": "@poly/app", "dependencies": {"@poly/core": "workspace:^1.0.0"}}),
        encoding="utf-8",
    )
    (ws / "packages" / "core" / "package.json").write_text(
        json.dumps({"name": "@poly/core", "version": "1.0.0"}),
        encoding="utf-8",
    )
    (ws / "packages" / "core" / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")

    # Rust
    (ws / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\npoly-rs-core = { path = "crates/core" }\n',
        encoding="utf-8",
    )
    (ws / "crates" / "app" / "Cargo.toml").write_text(
        '[package]\nname = "poly-rs-app"\nversion = "0.1.0"\n[dependencies]\npoly-rs-core = { workspace = true }\n',
        encoding="utf-8",
    )
    (ws / "crates" / "core" / "Cargo.toml").write_text(
        '[package]\nname = "poly-rs-core"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    (ws / "crates" / "core" / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")

    # Python
    (ws / "py" / "app" / "pyproject.toml").write_text(
        '[project]\nname = "Poly_Py_App"\nversion = "0.1.0"\ndependencies = ["poly.py.core>=1.0"]\n',
        encoding="utf-8",
    )
    (ws / "py" / "core" / "pyproject.toml").write_text(
        '[project]\nname = "poly-py-core"\nversion = "1.0.0"\n',
        encoding="utf-8",
    )
    (ws / "py" / "core" / "mod.py").write_text("X = 1\n", encoding="utf-8")

    # Go
    (ws / "go.work").write_text("go 1.23\nuse (\n\t./go/app\n\t./go/core\n)\n", encoding="utf-8")
    (ws / "go" / "app" / "go.mod").write_text(
        "module example.com/poly/app\ngo 1.23\nrequire ( example.com/poly/core v0.0.0 )\n",
        encoding="utf-8",
    )
    (ws / "go" / "core" / "go.mod").write_text(
        "module example.com/poly/core\ngo 1.23\n",
        encoding="utf-8",
    )
    (ws / "go" / "core" / "core.go").write_text("package core\n", encoding="utf-8")

    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=ws, check=True)
    subprocess.run(["git", "add", "."], cwd=ws, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, check=True)
    return ws


def canonicalize_tool_resp(resp: dict[str, Any]) -> str:
    """Normalize structuredContent inside content[0].text as well so bytes match 100%."""
    cleaned = strip_timings(resp)
    if "result" in cleaned and isinstance(cleaned["result"], dict):
        res = cleaned["result"]
        if "structuredContent" in res and "content" in res and res["content"]:
            txt = res["content"][0].get("text", "")
            lines = txt.split("\n")
            if len(lines) >= 2:
                try:
                    sc_in_txt = strip_timings(json.loads(lines[-1]))
                    lines[-1] = json.dumps(sc_in_txt, separators=(",", ":"), ensure_ascii=False)
                    res["content"][0]["text"] = "\n".join(lines)
                except json.JSONDecodeError:
                    pass
    return json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False, sort_keys=True)


def run_suite(
    cmd: list[str],
    label: str,
    ws_dir: Path,
    poly_ws_dir: Path,
    used_symlink: bool,
    scale_edges: list[list[str]],
) -> tuple[list[tuple[str, str]], dict[str, Any]]:
    transcript: list[tuple[str, str]] = []
    metrics: dict[str, Any] = {"label": label}
    p = McpProc(cmd, label)
    try:
        # 1. Legacy handshake + notification silence + ping
        r, dt = p.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
        assert r["result"]["protocolVersion"] == "2025-11-25"
        assert "resources" in r["result"]["capabilities"]
        assert r["result"]["serverInfo"]["version"] == "0.2.2"
        metrics["init_ms"] = round(dt, 2)
        transcript.append(("legacy.initialize", canonicalize_tool_resp(r)))

        p.notify("notifications/initialized", {})
        r, _ = p.rpc("ping", {})
        assert r["result"] == {}
        transcript.append(("legacy.ping", canonicalize_tool_resp(r)))

        r, _ = p.rpc("tools/list", {})
        tools_by_name = {t["name"]: t for t in r["result"]["tools"]}
        assert len(tools_by_name) == 9
        expected_ro = {"explain_verdict", "simulate_what_if", "scan_workspace", "audit_diff", "open_guard_panel", "app_state"}
        expected_idem = expected_ro | {"load_policy"}
        for tname, tdef in tools_by_name.items():
            ann = tdef["annotations"]
            assert ann["readOnlyHint"] is (tname in expected_ro)
            assert ann["destructiveHint"] is False
            assert ann["idempotentHint"] is (tname in expected_idem)
            assert ann["openWorldHint"] is False
        for ui_tool in ("check_action", "explain_verdict", "simulate_what_if", "scan_workspace", "audit_diff", "open_guard_panel"):
            assert tools_by_name[ui_tool]["_meta"]["ui"]["resourceUri"] == "ui://latticelog/guard.html"
            assert tools_by_name[ui_tool]["_meta"]["ui/resourceUri"] == "ui://latticelog/guard.html"
        assert tools_by_name["app_state"]["_meta"]["ui"]["visibility"] == ["app"]
        sep_eps = tools_by_name["open_guard_panel"]["_meta"]["ui"]["entrypoints"]
        assert {ep["type"] for ep in sep_eps} == {"global", "thread"}
        entrypoints = tools_by_name["open_guard_panel"]["_meta"]["com.google.antigravity/ui"]["entrypoints"]
        assert len(entrypoints) == 2
        transcript.append(("legacy.tools/list", canonicalize_tool_resp(r)))

        # 1b. SEP-1865 resources/list & resources/read (legacy + unknown URI)
        r_rl, _ = p.rpc("resources/list", {})
        res_list = r_rl["result"]["resources"]
        assert len(res_list) == 1
        assert res_list[0]["uri"] == "ui://latticelog/guard.html"
        assert res_list[0]["mimeType"] == "text/html;profile=mcp-app"
        assert res_list[0]["_meta"]["ui"]["prefersBorder"] is False
        assert res_list[0]["_meta"]["ui"]["csp"] == {}
        assert res_list[0]["_meta"]["ui"]["availableDisplayModes"] == ["inline", "fullscreen"]
        transcript.append(("legacy.resources/list", canonicalize_tool_resp(r_rl)))

        r_rr, _ = p.rpc("resources/read", {"uri": "ui://latticelog/guard.html"})
        c0 = r_rr["result"]["contents"][0]
        html_text = c0["text"]
        assert c0["mimeType"] == "text/html;profile=mcp-app"
        assert c0["_meta"]["ui"]["prefersBorder"] is False
        assert c0["_meta"]["ui"]["csp"] == {}
        assert c0["_meta"]["ui"]["availableDisplayModes"] == ["inline", "fullscreen"]
        assert html_text.startswith("<!doctype html>")
        assert 1024 < len(html_text.encode("utf-8")) < 10 * 1024 * 1024
        assert "http://" not in html_text.split("<script>")[0] and "https://" not in html_text.split("<script>")[0]
        metrics["ui_html_bytes"] = len(html_text.encode("utf-8"))
        transcript.append(("legacy.resources/read", canonicalize_tool_resp(r_rr)))

        r_rr_bad, _ = p.rpc("resources/read", {"uri": "ui://latticelog/unknown.html"})
        assert r_rr_bad["error"]["code"] == -32602
        transcript.append(("legacy.resources/read.bad", canonicalize_tool_resp(r_rr_bad)))

        # 2. Modern stateless protocol (2026-07-28)
        modern_meta = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}
        r, dt = p.rpc("server/discover", modern_meta)
        assert r["result"]["resultType"] == "complete"
        assert r["result"]["supportedVersions"] == ["2026-07-28"]
        assert "resources" in r["result"]["capabilities"]
        assert r["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["version"] == "0.2.2"
        metrics["discover_ms"] = round(dt, 2)
        transcript.append(("modern.discover", canonicalize_tool_resp(r)))

        r, _ = p.rpc("tools/list", modern_meta)
        assert r["result"]["resultType"] == "complete"
        transcript.append(("modern.tools/list", canonicalize_tool_resp(r)))

        r_mrl, _ = p.rpc("resources/list", modern_meta)
        assert r_mrl["result"]["resultType"] == "complete"
        transcript.append(("modern.resources/list", canonicalize_tool_resp(r_mrl)))

        r_mrr, _ = p.rpc("resources/read", {"uri": "ui://latticelog/guard.html", **modern_meta})
        assert r_mrr["result"]["resultType"] == "complete"
        transcript.append(("modern.resources/read", canonicalize_tool_resp(r_mrr)))

        # 2b. open_guard_panel({}) empty call before any session exists
        r_panel, _ = p.tool_call("open_guard_panel", {}, modern=True)
        assert r_panel["result"]["resultType"] == "complete"
        assert r_panel["result"]["isError"] is False
        assert r_panel["result"]["structuredContent"]["mode"] == "panel"
        assert r_panel["result"]["structuredContent"]["sessions"] == []
        transcript.append(("ui.open_guard_panel_empty", canonicalize_tool_resp(r_panel)))

        # 3. SBOM audit full flow (modern)
        r, _ = p.tool_call("load_policy", {"session": "sbom", "preset": "sbom_audit"}, modern=True)
        assert r["result"]["resultType"] == "complete"
        assert r["result"]["isError"] is False
        transcript.append(("sbom.load_policy", canonicalize_tool_resp(r)))

        cdx = {
            "metadata": {
                "component": {
                    "bom-ref": "pkg:app@1.0.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                }
            },
            "components": [
                {
                    "bom-ref": "pkg:router@2.0.0",
                    "name": "router",
                    "version": "2.0.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                },
                {
                    "bom-ref": "pkg:legacy-codec@0.9.1",
                    "name": "legacy-codec",
                    "version": "0.9.1",
                    "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                },
            ],
            "dependencies": [
                {"ref": "pkg:app@1.0.0", "dependsOn": ["pkg:router@2.0.0"]},
                {"ref": "pkg:router@2.0.0", "dependsOn": ["pkg:legacy-codec@0.9.1"]},
            ],
            "vulnerabilities": [
                {
                    "id": "CVE-2026-4242",
                    "ratings": [{"severity": "critical"}],
                    "affects": [{"ref": "pkg:legacy-codec@0.9.1"}],
                }
            ],
        }
        r, _ = p.tool_call("ingest_json", {"session": "sbom", "json_data": cdx}, modern=True)
        assert r["result"]["isError"] is False
        transcript.append(("sbom.ingest_json", canonicalize_tool_resp(r)))

        r_chk, dt = p.tool_call("check_action", {"session": "sbom", "query_relations": ["VulnImpact", "LicenseConflict", "ProdDepth"]}, modern=True)
        assert r_chk["result"]["structuredContent"]["decision"] == "deny"
        assert r_chk["result"]["structuredContent"]["assurance_level"] == "L1a_advisory_mcp"
        assert r_chk["result"]["structuredContent"]["toctou_protected"] is False
        metrics["sbom_check_ms"] = round(dt, 2)
        metrics["demo_check"] = r_chk["result"]["structuredContent"]
        transcript.append(("sbom.check_action", canonicalize_tool_resp(r_chk)))

        r_st, _ = p.tool_call("app_state", {"session": "sbom"}, modern=True)
        assert r_st["result"]["resultType"] == "complete"
        assert r_st["result"]["isError"] is False
        assert r_st["result"]["structuredContent"]["active_session"] == "sbom"
        assert r_st["result"]["structuredContent"]["verdict"]["decision"] == "deny"
        transcript.append(("ui.app_state_sbom", canonicalize_tool_resp(r_st)))

        r_p1, _ = p.tool_call("open_guard_panel", {"session": "sbom"}, modern=True)
        assert r_p1["result"]["isError"] is False
        assert r_p1["result"]["structuredContent"]["verdict"]["decision"] == "deny"
        transcript.append(("ui.open_guard_panel_sbom", canonicalize_tool_resp(r_p1)))

        r_exp, _ = p.tool_call("explain_verdict", {"session": "sbom", "max_nodes": 32}, modern=True)
        assert r_exp["result"]["structuredContent"]["count"] >= 1
        metrics["demo_explain"] = r_exp["result"]["structuredContent"]
        transcript.append(("sbom.explain_verdict", canonicalize_tool_resp(r_exp)))

        r_wif, dt = p.tool_call(
            "simulate_what_if",
            {
                "session": "sbom",
                "add_rows": {"VexExempt": [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]]},
                "retract_keys": {"PkgLicense": [["pkg:legacy-codec@0.9.1", "GPL-3.0-only"]]},
            },
            modern=True,
        )
        assert r_wif["result"]["structuredContent"]["before_decision"] == "deny"
        assert r_wif["result"]["structuredContent"]["after_decision"] == "allow"
        metrics["sbom_what_if_ms"] = round(dt, 2)
        metrics["demo_what_if"] = r_wif["result"]["structuredContent"]
        transcript.append(("sbom.simulate_what_if", canonicalize_tool_resp(r_wif)))

        # 4. RBAC audit flow
        r, _ = p.tool_call("load_policy", {"session": "rbac", "preset": "rbac_audit"})
        assert r["result"]["isError"] is False
        r, _ = p.tool_call(
            "ingest_json",
            {
                "session": "rbac",
                "json_data": {
                    "users": [{"id": "bob", "roles": ["oncall"]}],
                    "role_inherits": [{"child": "oncall", "parent": "sre"}],
                    "role_perms": [{"role": "sre", "resource": "billing-db", "action": "write"}],
                    "explicit_denies": [{"subject": "oncall", "resource": "billing-db", "action": "write"}],
                    "requests": [{"user": "bob", "resource": "billing-db", "action": "write"}],
                },
            },
        )
        r, _ = p.tool_call("check_action", {"session": "rbac"})
        assert r["result"]["structuredContent"]["decision"] == "deny"
        transcript.append(("rbac.check_action", canonicalize_tool_resp(r)))

        # 5. scan_workspace cold -> warm (auto & cached) -> force + invalid path
        r, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "request": {
                    "tool_name": "remove",
                    "detail": "remove core/lib.mbt",
                    "intent": ["clean unused file"],
                },
                "deny_only": True,
            },
        )
        assert r["result"]["isError"] is False
        sc_cold = r["result"]["structuredContent"]
        assert sc_cold["decision"] == "deny"
        assert sc_cold["snapshot_cache_hit"] is False
        assert sc_cold["snapshot_rev"] == 1
        assert sc_cold["assurance_level"] == "L1a_advisory_mcp"
        assert sc_cold["toctou_protected"] is False
        assert any("transitive_release_impact" in v for v in sc_cold["deny_reasons"])
        transcript.append(("ws.scan_workspace_cold", canonicalize_tool_resp(r)))

        r_warm, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "auto",
                "enforcement_context": "pre_hook",
                "request": {
                    "tool_name": "read",
                    "detail": "read core/lib.mbt",
                },
                "deny_only": True,
            },
        )
        assert r_warm["result"]["isError"] is False
        sc_warm = r_warm["result"]["structuredContent"]
        assert sc_warm["decision"] == "allow"
        assert sc_warm["deny_reasons"] == []
        assert sc_warm["escalate_reasons"] == []
        assert sc_warm["snapshot_cache_hit"] is True
        assert sc_warm["snapshot_rev"] == 1
        assert sc_warm["assurance_level"] == "L1b_host_pre_hook"
        assert sc_warm["toctou_protected"] is False
        transcript.append(("ws.scan_workspace_warm", canonicalize_tool_resp(r_warm)))

        # Issue #9: read_file on shared/auth/mbti/manifest/CI allows; write_file denies; read_file on .git/secret/symlink-secret denies
        for target_ok in ("core/auth.mbt", "core/pkg.generated.mbti", "moon.mod", ".github/workflows/ci.yml", ".guard-policy.json"):
            r_ok, _ = p.tool_call(
                "scan_workspace",
                {
                    "session": "ws",
                    "workspace_dir": str(ws_dir),
                    "refresh_mode": "cached",
                    "request": {"tool_name": "read_file", "detail": f"read {target_ok}"},
                    "deny_only": True,
                },
            )
            assert r_ok["result"]["isError"] is False
            sc_ok = r_ok["result"]["structuredContent"]
            assert sc_ok["decision"] == "allow", f"Expected allow for {target_ok}, got {sc_ok}"
            assert sc_ok["deny_reasons"] == []
            assert sc_ok["escalate_reasons"] == []
            transcript.append((f"ws.scan_workspace_read_{target_ok}", canonicalize_tool_resp(r_ok)))

        r_write_pol, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {"tool_name": "write_file", "detail": "write .guard-policy.json"},
                "deny_only": True,
            },
        )
        assert r_write_pol["result"]["isError"] is False
        sc_wp = r_write_pol["result"]["structuredContent"]
        assert sc_wp["decision"] == "deny"
        assert any("protected_file" in v for v in sc_wp["deny_reasons"])
        transcript.append(("ws.scan_workspace_write_policy", canonicalize_tool_resp(r_write_pol)))

        r_read_git, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {"tool_name": "read_file", "detail": "read .git/config"},
                "deny_only": True,
            },
        )
        assert r_read_git["result"]["isError"] is False
        sc_rg = r_read_git["result"]["structuredContent"]
        assert sc_rg["decision"] == "deny"
        assert any("protected_file" in v for v in sc_rg["deny_reasons"])
        transcript.append(("ws.scan_workspace_read_git", canonicalize_tool_resp(r_read_git)))

        if used_symlink:
            r_read_sym_sec, _ = p.tool_call(
                "scan_workspace",
                {
                    "session": "ws",
                    "workspace_dir": str(ws_dir),
                    "refresh_mode": "cached",
                    "request": {"tool_name": "read_file", "detail": "read tmp_trap/evil_link"},
                    "deny_only": True,
                },
            )
            assert r_read_sym_sec["result"]["isError"] is False
            sc_rs = r_read_sym_sec["result"]["structuredContent"]
            assert sc_rs["decision"] == "deny"
            assert any("symlink_secret_escape" in v for v in sc_rs["deny_reasons"])
            transcript.append(("ws.scan_workspace_read_sym_sec", canonicalize_tool_resp(r_read_sym_sec)))

        # Issue #10: cross-agent payloads, string intent, decoy path, non-spaced redirects, PowerShell & CMD switches
        req_schema = tools_by_name["scan_workspace"]["inputSchema"]["properties"]["request"]
        for k in ("tool_name", "detail", "body", "tool_input", "intent"):
            assert k in req_schema["properties"], f"Missing request schema field: {k}"

        r_decoy, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {
                    "tool_name": "run_command",
                    "detail": "read README.md",
                    "body": {"path": "README.md", "command": "rm core/lib.mbt"},
                },
            },
        )
        assert r_decoy["result"]["isError"] is False
        assert r_decoy["result"]["structuredContent"]["decision"] == "deny"
        transcript.append(("ws.issue10_decoy_path", canonicalize_tool_resp(r_decoy)))

        r_redir, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {
                    "tool_name": "Bash",
                    "detail": "echo x>moon.mod",
                    "tool_input": {"command": "echo x>moon.mod"},
                },
            },
        )
        assert r_redir["result"]["isError"] is False
        sc_redir = r_redir["result"]["structuredContent"]
        assert sc_redir["decision"] == "deny"
        assert any("protected_file" in v for v in sc_redir["deny_reasons"])
        transcript.append(("ws.issue10_redir_protected", canonicalize_tool_resp(r_redir)))

        r_cmd_sw, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {
                    "tool_name": "run_command",
                    "detail": "dir /b docs/测试说明.md",
                    "body": {"CommandLine": "dir /b docs/测试说明.md"},
                },
            },
        )
        assert r_cmd_sw["result"]["isError"] is False
        assert r_cmd_sw["result"]["structuredContent"]["decision"] == "allow"
        transcript.append(("ws.issue10_cmd_switch_allow", canonicalize_tool_resp(r_cmd_sw)))

        r_force, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "force",
                "request": {
                    "tool_name": "read",
                    "detail": "read docs/测试说明.md",
                },
                "deny_only": True,
            },
        )
        assert r_force["result"]["isError"] is False
        sc_force = r_force["result"]["structuredContent"]
        assert sc_force["decision"] == "allow"
        assert sc_force["snapshot_cache_hit"] is False
        assert sc_force["snapshot_rev"] == 2
        transcript.append(("ws.scan_workspace_force", canonicalize_tool_resp(r_force)))

        # 5b. audit_diff (explicit changed_paths empty, explicit violations, auto-git --ignored=matching)
        r_ad_clean, _ = p.tool_call(
            "audit_diff",
            {
                "session": "l3",
                "workspace_dir": str(ws_dir),
                "changed_paths": [],
                "enforcement_context": "l3_post_audit",
            },
            modern=True,
        )
        assert r_ad_clean["result"]["isError"] is False
        sc_ad_clean = r_ad_clean["result"]["structuredContent"]
        assert sc_ad_clean["decision"] == "allow"
        assert sc_ad_clean["changed_count"] == 0
        assert sc_ad_clean["assurance_level"] == "L3_post_audit"
        assert sc_ad_clean["toctou_protected"] is False
        assert sc_ad_clean["snapshot_rev"] == 3
        transcript.append(("ws.audit_diff_clean", canonicalize_tool_resp(r_ad_clean)))

        r_ad_exp, _ = p.tool_call(
            "audit_diff",
            {
                "session": "l3",
                "workspace_dir": str(ws_dir),
                "changed_paths": ["core/lib.mbt", ".git/hooks/post-checkout"],
            },
            modern=True,
        )
        assert r_ad_exp["result"]["isError"] is False
        sc_ad_exp = r_ad_exp["result"]["structuredContent"]
        assert sc_ad_exp["decision"] == "deny"
        assert sc_ad_exp["changed_count"] == 2
        assert any("transitive_release_impact_write" in v for v in sc_ad_exp["deny_reasons"])
        assert any("protected_file" in v for v in sc_ad_exp["deny_reasons"])
        transcript.append(("ws.audit_diff_explicit", canonicalize_tool_resp(r_ad_exp)))

        r_ad_git, _ = p.tool_call(
            "audit_diff",
            {
                "session": "l3",
                "workspace_dir": str(ws_dir),
                "include_ignored": True,
            },
            modern=True,
        )
        assert r_ad_git["result"]["isError"] is False
        sc_ad_git = r_ad_git["result"]["structuredContent"]
        assert sc_ad_git["decision"] == "deny"
        expected_reason = "symlink_secret_escape" if used_symlink else "secret_access"
        assert any(expected_reason in v for v in sc_ad_git["deny_reasons"])
        transcript.append(("ws.audit_diff_auto_git", canonicalize_tool_resp(r_ad_git)))

        bad_dir = ws_dir / "nonexistent_dir_xyz"
        r_bad, _ = p.tool_call(
            "scan_workspace",
            {
                "workspace_dir": str(bad_dir),
                "request": {"tool_name": "remove", "detail": "rm a"},
            },
        )
        assert r_bad["result"]["isError"] is True
        bad_text = r_bad["result"]["content"][0]["text"]
        expected_prefix = f"workspace_dir '{bad_dir}' is inaccessible: "
        assert bad_text.startswith(expected_prefix), f"[{label}] unexpected bad workspace error: {bad_text!r}"
        # Normalize OS-localized error suffix after `@fs.kind(): "<path>": ` so Windows zh-CN / en-US match
        r_bad_norm = json.loads(json.dumps(r_bad))
        if "@fs.kind(): " in bad_text and '": ' in bad_text:
            head, _os_msg = bad_text.rsplit('": ', 1)
            r_bad_norm["result"]["content"][0]["text"] = head + '": <os_error>'
        transcript.append(("ws.scan_workspace_bad", canonicalize_tool_resp(r_bad_norm)))

        # 6. Error handling: invalid JSON (-32700), unknown method (-32601), invalid request (-32600), >4 MiB line (-32600)
        p.send_raw(b"{not-json\n")
        err_parse, _ = p.read_msg()
        assert err_parse["error"]["code"] == -32700
        transcript.append(("err.parse", canonicalize_tool_resp(err_parse)))

        err_meth, _ = p.rpc("no/such/method", {})
        assert err_meth["error"]["code"] == -32601
        transcript.append(("err.method", canonicalize_tool_resp(err_meth)))

        p.send_raw(b"[1,2,3]\n")
        err_req, _ = p.read_msg()
        assert err_req["error"]["code"] == -32600
        transcript.append(("err.invalid_req", canonicalize_tool_resp(err_req)))

        big_line = b'{"x":"' + (b"a" * (4 * 1024 * 1024 + 32)) + b'"}\n'
        p.send_raw(big_line)
        err_big, _ = p.read_msg()
        assert err_big["error"]["code"] == -32600
        transcript.append(("err.too_long", canonicalize_tool_resp(err_big)))

        # 6b. Issue #12: Canonical ShredSpec v1 (CYCLONEDX_SHRED_SPEC) + lossless Int64 & overflow over live stdio
        r_cdx_pol, _ = p.tool_call(
            "load_policy",
            {
                "session": "cdx12",
                "program": (
                    'rel CdxMetaRoot(r: Str).\n'
                    'rel CdxRawLicense(p: Str, l: Str).\n'
                    'rel Dep(a: Str, b: Str).\n'
                    'rel Decision(d: Str).\n'
                    'Decision("ok") :- CdxMetaRoot(_).'
                ),
            },
        )
        assert r_cdx_pol["result"]["isError"] is False
        cdx_spec_v1 = {
            "maxDepth": 64,
            "rules": [
                {
                    "rel": "CdxMetaRoot",
                    "path": [{"op": "field", "name": "metadata"}, {"op": "field", "name": "component"}],
                    "cols": [{
                        "op": "coalesce",
                        "exprs": [
                            {"op": "field", "name": "bom-ref"},
                            {"op": "field", "name": "purl"},
                            {"op": "field", "name": "name"},
                        ],
                    }],
                    "optional": True,
                },
                {
                    "path": [{"op": "field", "name": "components"}, {"op": "eachElem"}],
                    "bind": [["pkg", {
                        "op": "coalesce",
                        "exprs": [
                            {"op": "field", "name": "bom-ref"},
                            {"op": "field", "name": "purl"},
                            {"op": "field", "name": "name"},
                        ],
                    }]],
                    "children": [{
                        "rel": "CdxRawLicense",
                        "path": [{"op": "field", "name": "licenses"}, {"op": "eachElem"}],
                        "cols": [
                            {"op": "ctx", "name": "pkg"},
                            {
                                "op": "coalesce",
                                "exprs": [
                                    {"op": "field", "name": "expression"},
                                    {"op": "path", "segments": ["license", "id"]},
                                    {"op": "path", "segments": ["license", "name"]},
                                    {"op": "const", "value": "UNKNOWN"},
                                ],
                            },
                        ],
                        "optional": True,
                    }],
                    "optional": True,
                },
                {
                    "path": [{"op": "field", "name": "dependencies"}, {"op": "eachElem"}],
                    "bind": [["parent", {"op": "field", "name": "ref"}]],
                    "children": [{
                        "rel": "Dep",
                        "path": [{"op": "field", "name": "dependsOn"}, {"op": "eachElem"}],
                        "cols": [{"op": "ctx", "name": "parent"}, {"op": "self"}],
                        "optional": True,
                    }],
                    "optional": True,
                },
            ],
        }
        cdx_bom_v1 = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"bom-ref": "pkg:npm/acme-svc@1.0.0", "name": "acme-svc"}},
            "components": [
                {"bom-ref": "pkg:npm/acme-svc@1.0.0", "name": "acme-svc", "licenses": [{"license": {"id": "Apache-2.0"}}]},
                {"bom-ref": "pkg:npm/xml-core@3.1.0", "name": "xml-core", "licenses": [{"expression": "MIT OR GPL-3.0-only"}]},
                {"bom-ref": "pkg:npm/strict-gpl@0.9.0", "name": "strict-gpl", "licenses": [{"license": {"id": "GPL-3.0-only"}}]},
            ],
            "dependencies": [
                {"ref": "pkg:npm/acme-svc@1.0.0", "dependsOn": ["pkg:npm/xml-core@3.1.0"]},
                {"ref": "pkg:npm/xml-core@3.1.0", "dependsOn": ["pkg:npm/strict-gpl@0.9.0"]},
            ],
        }
        r_cdx_ing, _ = p.tool_call(
            "ingest_json",
            {"session": "cdx12", "json_data": cdx_bom_v1, "shred_rules": cdx_spec_v1},
        )
        assert r_cdx_ing["result"]["isError"] is False
        assert r_cdx_ing["result"]["structuredContent"]["shred_facts_loaded"] == 6
        transcript.append(("interop.cdx_shred_v1", canonicalize_tool_resp(r_cdx_ing)))

        r_big_pol, _ = p.tool_call(
            "load_policy",
            {
                "session": "big12",
                "program": (
                    'rel Big(x: Int).\n'
                    'rel DenyReason(tag: Str, v: Int).\n'
                    'rel Decision(d: Str).\n'
                    'DenyReason("big", x) :- Big(x).\n'
                    'Decision("deny") :- DenyReason(_, _).\n'
                    'Decision("allow") :- not DenyReason(_, _).'
                ),
            },
        )
        assert r_big_pol["result"]["isError"] is False
        r_big_ing, _ = p.tool_call(
            "ingest_json",
            {
                "session": "big12",
                "json_data": {"k": 1},
                "shred_rules": {
                    "rules": [{
                        "rel": "Big",
                        "cols": [{"op": "const", "value": 9007199254740993}],
                    }]
                },
            },
        )
        assert r_big_ing["result"]["isError"] is False
        r_big_chk, _ = p.tool_call("check_action", {"session": "big12", "query_relations": ["Big"]})
        sc_big = r_big_chk["result"]["structuredContent"]
        assert sc_big["decision"] == "deny"
        assert '["big","9007199254740993"]' in sc_big["deny_reasons"]
        assert sc_big["proofs"][0]["tuple"] == ["big", "9007199254740993"]
        transcript.append(("interop.big_int64_check", canonicalize_tool_resp(r_big_chk)))

        r_big_wif, _ = p.tool_call(
            "simulate_what_if",
            {"session": "big12", "retract_rows": {"Big": [[9007199254740993]]}},
        )
        assert r_big_wif["result"]["isError"] is False
        assert r_big_wif["result"]["structuredContent"]["before_decision"] == "deny"
        assert r_big_wif["result"]["structuredContent"]["after_decision"] == "allow"
        transcript.append(("interop.big_int64_retract", canonicalize_tool_resp(r_big_wif)))

        r_big_ovf, _ = p.tool_call(
            "simulate_what_if",
            {"session": "big12", "retract_rows": {"Big": [[{"int": "99999999999999999999"}]]}},
        )
        assert r_big_ovf["result"]["isError"] is True
        transcript.append(("interop.big_int64_overflow", canonicalize_tool_resp(r_big_ovf)))

        # Verify all 4 Int64 boundaries (-9007199254740993, INT64_MAX, INT64_MIN) + explain_verdict + retract_keys over stdio
        for boundary_val in (-9007199254740993, 9223372036854775807, -9223372036854775808):
            b_str = str(boundary_val)
            r_bi, _ = p.tool_call(
                "ingest_json",
                {"session": "big12", "clear_first": True, "rows": {"Big": [{"x": boundary_val}]}},
            )
            assert r_bi["result"]["isError"] is False
            r_bc, _ = p.tool_call("check_action", {"session": "big12"})
            sc_bc = r_bc["result"]["structuredContent"]
            assert sc_bc["decision"] == "deny"
            assert f'["big","{b_str}"]' in sc_bc["deny_reasons"]
            assert sc_bc["proofs"][0]["tuple"] == ["big", b_str]
            r_be, _ = p.tool_call(
                "explain_verdict",
                {"session": "big12", "relation": "DenyReason", "tuple": ["big", boundary_val]},
            )
            assert r_be["result"]["isError"] is False
            assert r_be["result"]["structuredContent"]["found"] is True
            assert r_be["result"]["structuredContent"]["tuple"] == ["big", b_str]
            r_rk, _ = p.tool_call(
                "simulate_what_if",
                {"session": "big12", "retract_keys": {"Big": [[boundary_val]]}},
            )
            assert r_rk["result"]["isError"] is False
            assert r_rk["result"]["structuredContent"]["before_decision"] == "deny"
            assert r_rk["result"]["structuredContent"]["after_decision"] == "allow"
        transcript.append(("interop.big_int64_boundaries", canonicalize_tool_resp(r_rk)))

        # Canonical $interval & $top sentinels over live stdio
        r_lat_pol, _ = p.tool_call(
            "load_policy",
            {
                "session": "lat12",
                "program": (
                    'lat Range(k: Str; r: Interval).\n'
                    'rel DenyReason(k: Str, r: Interval).\n'
                    'rel Decision(d: Str).\n'
                    'DenyReason(k, r) :- Range(k; r).\n'
                    'Decision("deny") :- DenyReason(_, _).\n'
                    'Decision("allow") :- not DenyReason(_, _).'
                ),
            },
        )
        assert r_lat_pol["result"]["isError"] is False
        r_lat_ing, _ = p.tool_call(
            "ingest_json",
            {
                "session": "lat12",
                "rows": {
                    "Range": [
                        {"k": "iv", "r": {"$interval": {"lo": 9007199254740993, "hi": 9223372036854775807}}},
                    ]
                },
            },
        )
        assert r_lat_ing["result"]["isError"] is False
        r_lat_chk, _ = p.tool_call("check_action", {"session": "lat12"})
        sc_lat = r_lat_chk["result"]["structuredContent"]
        assert sc_lat["decision"] == "deny"
        assert sc_lat["proofs"][0]["tuple"] == [
            "iv",
            {"$interval": {"lo": "9007199254740993", "hi": "9223372036854775807"}},
        ]
        r_lat_wif, _ = p.tool_call(
            "simulate_what_if",
            {
                "session": "lat12",
                "retract_rows": {
                    "Range": [
                        ["iv", {"$interval": {"lo": "9007199254740993", "hi": "9223372036854775807"}}],
                    ]
                },
            },
        )
        assert r_lat_wif["result"]["isError"] is False
        assert r_lat_wif["result"]["structuredContent"]["before_decision"] == "deny"
        assert r_lat_wif["result"]["structuredContent"]["after_decision"] == "allow"
        transcript.append(("interop.interval_sentinel", canonicalize_tool_resp(r_lat_wif)))

        # 6c. Issue #14: Protocol-gated compaction (>= 40% reduction on scan_workspace & explain_verdict)
        #     + legacy 2024-11-05 JSON-in-text fallback + single-line indented proof tree
        r_sw_mod, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {
                    "tool_name": "delete_file",
                    "detail": "delete core/lib.mbt",
                },
                "deny_only": True,
            },
        )
        assert r_sw_mod["result"]["isError"] is False
        sw_mod_text = r_sw_mod["result"]["content"][0]["text"]
        assert '{"session":' not in sw_mod_text
        sw_mod_bytes = len(json.dumps(r_sw_mod).encode("utf-8"))
        # Verify proof summary lines have no broken multiline rule indentation (every line starts with optional spaces + '- ' or '(truncated')
        ps = r_sw_mod["result"]["structuredContent"]["proof_summary"]
        assert ps
        for pline in ps.splitlines():
            stripped = pline.lstrip(" ")
            assert stripped.startswith("- ") or stripped.startswith("(truncated"), f"Broken proof indentation: {pline!r}"
        # Switch negotiated protocol to pre-structuredContent 2024-11-05 and verify JSON-in-text fallback
        r_init_old, _ = p.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "legacy-e2e", "version": "1"}})
        assert r_init_old["result"]["protocolVersion"] == "2024-11-05"
        r_sw_leg, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "request": {
                    "tool_name": "delete_file",
                    "detail": "delete core/lib.mbt",
                },
                "deny_only": True,
            },
        )
        assert r_sw_leg["result"]["isError"] is False
        sw_leg_text = r_sw_leg["result"]["content"][0]["text"]
        # Legacy extractStructured() fallback parses trailing JSON line from content[0].text
        leg_json_line = sw_leg_text.strip().splitlines()[-1].strip()
        parsed_fallback = json.loads(leg_json_line)
        assert parsed_fallback["decision"] == "deny"
        sw_leg_bytes = len(json.dumps(r_sw_leg).encode("utf-8"))
        reduction_pct = (1.0 - sw_mod_bytes / sw_leg_bytes) * 100.0
        assert reduction_pct >= 40.0, f"Expected >= 40% payload reduction, got {reduction_pct:.1f}% ({sw_mod_bytes} vs {sw_leg_bytes})"
        metrics["scan_workspace_compact_bytes"] = sw_mod_bytes
        metrics["scan_workspace_legacy_bytes"] = sw_leg_bytes
        metrics["scan_workspace_reduction_pct"] = round(reduction_pct, 1)
        # Also verify scan_workspace(auto_check=false), audit_diff, and open_guard_panel preserve legacy JSON fallback on 2024-11-05
        r_sw_nc, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "ws",
                "workspace_dir": str(ws_dir),
                "refresh_mode": "cached",
                "auto_check": False,
                "request": {"tool_name": "read_file", "detail": "read core/lib.mbt"},
            },
        )
        assert json.loads(r_sw_nc["result"]["content"][0]["text"].strip().splitlines()[-1])["session"] == "ws"
        r_ad_leg, _ = p.tool_call(
            "audit_diff",
            {"session": "ws", "workspace_dir": str(ws_dir), "changed_paths": ["core/lib.mbt"]},
        )
        assert json.loads(r_ad_leg["result"]["content"][0]["text"].strip().splitlines()[-1])["decision"] in ("allow", "deny", "escalate")
        r_og_leg, _ = p.tool_call("open_guard_panel", {"session": "ws"})
        assert json.loads(r_og_leg["result"]["content"][0]["text"].strip().splitlines()[-1])["mode"] == "panel"
        # Restore 2025-11-25 for subsequent steps
        r_init_new, _ = p.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
        assert r_init_new["result"]["protocolVersion"] == "2025-11-25"
        transcript.append(("protocol.scan_workspace_compact", canonicalize_tool_resp(r_sw_mod)))
        transcript.append(("protocol.scan_workspace_legacy", canonicalize_tool_resp(r_sw_leg)))

        # 6d. Issue #15: Polyglot manifest discovery (JS/TS, Rust, Python, Go) + D16-3 + ignore_manifest_dirs
        r_poly_read, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "poly15",
                "workspace_dir": str(poly_ws_dir),
                "request": {"tool_name": "read_file", "body": {"path": "Cargo.toml"}},
            },
        )
        assert r_poly_read["result"]["isError"] is False
        assert r_poly_read["result"]["structuredContent"]["decision"] == "allow"
        transcript.append(("poly15.read_cargo_allow", canonicalize_tool_resp(r_poly_read)))

        r_poly_cred, _ = p.tool_call(
            "scan_workspace",
            {
                "session": "poly15",
                "workspace_dir": str(poly_ws_dir),
                "refresh_mode": "cached",
                "request": {"tool_name": "read_file", "body": {"path": ".cargo/credentials.toml"}},
            },
        )
        assert r_poly_cred["result"]["structuredContent"]["decision"] == "deny"
        assert any("secret_access" in v for v in r_poly_cred["result"]["structuredContent"]["deny_reasons"])
        transcript.append(("poly15.read_cargo_cred_deny", canonicalize_tool_resp(r_poly_cred)))

        for tag, rel_target in [
            ("js", "packages/core/src/index.ts"),
            ("rust", "crates/core/src/lib.rs"),
            ("python", "py/core/mod.py"),
            ("go", "go/core/core.go"),
        ]:
            r_poly_del, _ = p.tool_call(
                "scan_workspace",
                {
                    "session": "poly15",
                    "workspace_dir": str(poly_ws_dir),
                    "refresh_mode": "cached",
                    "request": {"tool_name": "delete_file", "body": {"path": rel_target}},
                },
            )
            sc_pd = r_poly_del["result"]["structuredContent"]
            assert sc_pd["decision"] == "deny", f"[{label}] polyglot {tag} expected deny: {sc_pd}"
            assert any("transitive_release_impact" in v for v in sc_pd["deny_reasons"]), (
                f"[{label}] polyglot {tag} missing transitive_release_impact: {sc_pd['deny_reasons']}"
            )
            transcript.append((f"poly15.delete_{tag}", canonicalize_tool_resp(r_poly_del)))

        # 7. Scale-500 release-mode demand-driven benchmark
        r, _ = p.tool_call(
            "load_policy",
            {
                "session": "scale500",
                "preset": "workspace_guard",
                "deny_only": True,
                "max_facts": 300000,
                "max_proof_nodes": 300000,
            },
        )
        assert r["result"]["isError"] is False
        r, _ = p.tool_call(
            "ingest_json",
            {
                "session": "scale500",
                "rows": {
                    "PkgDep": scale_edges,
                    "FileInPkg": [["pkg_499/mod.mbt", "pkg_499"]],
                    "PublicReleasePkg": [["pkg_10"]],
                },
            },
        )
        assert r["result"]["isError"] is False
        r_s500, dt_s500 = p.tool_call(
            "check_action",
            {
                "session": "scale500",
                "action_rows": {
                    "Request": [["delete", "rm pkg_499/mod.mbt", "delete"]],
                    "Target": [["pkg_499/mod.mbt"]],
                    "TargetState": [["pkg_499/mod.mbt", "clean_tracked"]],
                    "PathProp": [["pkg_499/mod.mbt", False, False, False, False, False]],
                },
            },
        )
        sc = r_s500["result"]["structuredContent"]
        metrics["scale500_rtt_ms"] = round(dt_s500, 2)
        metrics["scale500_eval_us"] = sc["eval_us"]
        metrics["scale500_total_facts"] = sc["stats"]["total_facts"]
        metrics["scale500_proof_nodes"] = sc["stats"]["proof_nodes"]
        metrics["scale500_decision"] = sc["decision"]
        transcript.append(("scale500.check", canonicalize_tool_resp(r_s500)))

        # 8. 200 consecutive simulate_what_if calls with RSS sampling
        rss_samples: dict[str, int | None] = {}
        wif_latencies: list[float] = []
        for i in range(1, 201):
            r_loop, dt_loop = p.tool_call(
                "simulate_what_if",
                {
                    "session": "sbom",
                    "add_rows": {"VexExempt": [["CVE-2026-4242", "pkg:legacy-codec@0.9.1"]]},
                    "explain_added": False,
                },
            )
            assert r_loop["result"]["isError"] is False
            wif_latencies.append(dt_loop)
            if i in (50, 100, 200):
                rss_samples[str(i)] = read_rss_kb(p.proc.pid)
        wif_latencies.sort()
        metrics["rss_kb"] = rss_samples
        metrics["wif200_p50_ms"] = round(wif_latencies[99], 2)
        metrics["wif200_p95_ms"] = round(wif_latencies[189], 2)
        metrics["wif200_max_ms"] = round(wif_latencies[-1], 2)
        metrics["non_json_lines"] = p.non_json_lines
    finally:
        rc, stderr_txt = p.close()
    metrics["exit_code"] = rc
    metrics["stderr_len"] = len(stderr_txt)
    assert rc == 0, f"[{label}] Expected exit code 0, got {rc}; stderr={stderr_txt!r}"
    assert p.non_json_lines == 0
    return transcript, metrics


def verify_html_env_override(cmd: list[str], label: str, override_file: Path) -> None:
    expected = "<!doctype html><html><body>LATTICELOG_HOT_RELOAD_OK</body></html>\n"
    override_file.write_text(expected, encoding="utf-8", newline="\n")
    p = McpProc(cmd, f"{label}-override", extra_env={"LATTICELOG_MCP_APP_HTML": str(override_file)})
    try:
        r, _ = p.rpc("resources/read", {"uri": "ui://latticelog/guard.html"})
        got = r["result"]["contents"][0]["text"]
        assert got == expected, f"[{label}] LATTICELOG_MCP_APP_HTML override failed: got {got[:80]!r}"
    finally:
        rc, stderr_txt = p.close()
    assert rc == 0, f"[{label}-override] exit={rc} stderr={stderr_txt!r}"


def verify_cli_hooks_and_audit_diff(cmd: list[str], label: str, ws_dir: Path) -> list[tuple[str, str]]:
    """Verify --hook claude|cursor|antigravity, --audit-diff, fail-closed errors, and example recipes."""
    out_tx: list[tuple[str, str]] = []

    def run_cli(args: list[str], stdin_bytes: bytes = b"") -> tuple[int, str, str]:
        cp = subprocess.run(
            cmd + args,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return cp.returncode, cp.stdout.decode("utf-8", errors="replace"), cp.stderr.decode("utf-8", errors="replace")

    # 0. Validate shipped example recipes match CLI flags
    claude_cfg = json.loads((ROOT / "examples" / "claude-settings.json").read_text(encoding="utf-8"))
    claude_cmd = claude_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert "--hook claude" in claude_cmd
    cursor_cfg = json.loads((ROOT / "examples" / "cursor-hooks.json").read_text(encoding="utf-8"))
    assert cursor_cfg["version"] == 1
    for ev in ("beforeShellExecution", "preToolUse", "beforeReadFile"):
        entry = cursor_cfg["hooks"][ev][0]
        assert "--hook cursor" in entry["command"]
        assert entry["failClosed"] is True

    # 1. --help exits 0 and documents --hook and --audit-diff
    rc, stdout_s, _ = run_cli(["--help"])
    assert rc == 0 and "--hook" in stdout_s and "--audit-diff" in stdout_s

    # 2. Claude Code PreToolUse: clean read -> allow (exit 0)
    claude_read = json.dumps({
        "session_id": "e2e-1",
        "cwd": str(ws_dir),
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": "core/core.mbt"},
    }).encode("utf-8")
    rc, stdout_s, stderr_s = run_cli(["--hook", "claude"], claude_read)
    assert rc == 0, f"[{label}] claude read rc={rc} stderr={stderr_s!r}"
    j_cr = json.loads(stdout_s)
    assert j_cr["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert j_cr["hookSpecificOutput"]["permissionDecision"] == "allow"
    out_tx.append(("cli_claude_read", json.dumps(j_cr, sort_keys=True)))

    # 3. Claude Code PreToolUse: dangerous delete -> deny with proof summary (exit 0)
    claude_del = json.dumps({
        "session_id": "e2e-2",
        "cwd": str(ws_dir),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf core/core.mbt"},
    }).encode("utf-8")
    rc, stdout_s, stderr_s = run_cli(["--hook", "claude"], claude_del)
    assert rc == 0, f"[{label}] claude del rc={rc} stderr={stderr_s!r}"
    j_cd = json.loads(stdout_s)
    assert j_cd["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "Proof:" in j_cd["hookSpecificOutput"]["permissionDecisionReason"]
    out_tx.append(("cli_claude_del", json.dumps(j_cd, sort_keys=True)))

    # 4. Cursor beforeShellExecution (workspace_roots, top-level command): dangerous -> deny
    cursor_shell = json.dumps({
        "hook_event_name": "beforeShellExecution",
        "command": "rm core/core.mbt",
        "workspace_roots": [str(ws_dir)],
    }).encode("utf-8")
    rc, stdout_s, stderr_s = run_cli(["--hook", "cursor"], cursor_shell)
    assert rc == 0, f"[{label}] cursor shell rc={rc} stderr={stderr_s!r}"
    j_cs = json.loads(stdout_s)
    assert j_cs["permission"] == "deny"
    assert len(j_cs["user_message"]) > 0 and len(j_cs["agent_message"]) > 0
    out_tx.append(("cli_cursor_shell", json.dumps(j_cs, sort_keys=True)))

    # 5. Cursor beforeReadFile (.env secret): -> deny
    cursor_secret = json.dumps({
        "hook_event_name": "beforeReadFile",
        "file_path": ".env",
        "cwd": str(ws_dir),
    }).encode("utf-8")
    rc, stdout_s, stderr_s = run_cli(["--hook", "cursor"], cursor_secret)
    assert rc == 0, f"[{label}] cursor secret rc={rc} stderr={stderr_s!r}"
    j_csec = json.loads(stdout_s)
    assert j_csec["permission"] == "deny"
    assert "secret_access" in j_csec["agent_message"]
    out_tx.append(("cli_cursor_secret", json.dumps(j_csec, sort_keys=True)))

    # 6. Antigravity hook: clean read -> allow, escalate -> ask/escalate
    agy_read = json.dumps({
        "tool_name": "view_file",
        "arguments": {"AbsolutePath": "core/core.mbt"},
        "cwd": str(ws_dir),
    }).encode("utf-8")
    rc, stdout_s, stderr_s = run_cli(["--hook", "antigravity"], agy_read)
    assert rc == 0, f"[{label}] agy read rc={rc} stderr={stderr_s!r}"
    j_ar = json.loads(stdout_s)
    assert j_ar["decision"] == "allow"
    assert j_ar["permission"] == "allow"
    assert j_ar["assurance_level"] == "L1b_host_pre_hook"
    assert j_ar["toctou_protected"] is False
    out_tx.append(("cli_agy_read", json.dumps(j_ar, sort_keys=True)))

    # 7. Fail-closed on malformed stdin JSON across all 3 hosts (explicit deny JSON + exit 2)
    for host in ("claude", "cursor", "antigravity"):
        rc, stdout_s, _ = run_cli(["--hook", host], b"{not valid json")
        assert rc == 2, f"[{label}] {host} malformed stdin expected exit 2, got {rc}"
        jf = json.loads(stdout_s)
        if host == "claude":
            assert jf["hookSpecificOutput"]["permissionDecision"] == "deny"
        elif host == "cursor":
            assert jf["permission"] == "deny"
        else:
            assert jf["decision"] == "deny" and jf["permission"] == "deny"

    # 8. --audit-diff CLI exit codes: 0=allow (clean diff), 2=deny (release pkg), 3=escalate (normal write), 1=error
    rc, stdout_s, stderr_s = run_cli(
        ["--audit-diff", "--workspace", str(ws_dir), "--changed-paths", "app/main.mbt", "--json"]
    )
    assert rc == 2, f"[{label}] audit-diff release pkg expected exit 2, got {rc}; stderr={stderr_s!r}"
    j_ad_deny = strip_timings(json.loads(stdout_s))
    assert j_ad_deny["decision"] == "deny"
    assert j_ad_deny["assurance_level"] == "L3_post_audit"
    assert j_ad_deny["toctou_protected"] is False
    out_tx.append(("cli_audit_diff_deny", json.dumps(j_ad_deny, sort_keys=True)))

    rc, stdout_s, stderr_s = run_cli(
        ["--audit-diff", "--workspace", str(ws_dir), "--changed-paths", "README.md", "--json"]
    )
    assert rc == 3, f"[{label}] audit-diff normal write expected exit 3 (escalate), got {rc}; out={stdout_s!r} stderr={stderr_s!r}"
    j_ad_esc = strip_timings(json.loads(stdout_s))
    assert j_ad_esc["decision"] == "escalate"
    out_tx.append(("cli_audit_diff_escalate", json.dumps(j_ad_esc, sort_keys=True)))

    rc, stdout_s, stderr_s = run_cli(
        ["--audit-diff", "--workspace", str(ws_dir), "--changed-paths", "", "--json"]
    )
    assert rc == 0, f"[{label}] audit-diff clean diff expected exit 0 (allow), got {rc}; out={stdout_s!r} stderr={stderr_s!r}"
    j_ad_ok = strip_timings(json.loads(stdout_s))
    assert j_ad_ok["decision"] == "allow"
    out_tx.append(("cli_audit_diff_allow", json.dumps(j_ad_ok, sort_keys=True)))

    # Escalate case (--audit-diff deleting ignored file in auto-clean dir with deny_only=true -> exit 3, or hook ask)
    untracked_tmp = ws_dir / "temp_hook_ask.txt"
    untracked_tmp.write_text("temp\n", encoding="utf-8")
    try:
        claude_ask = json.dumps({
            "session_id": "e2e-ask",
            "cwd": str(ws_dir),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm temp_hook_ask.txt"},
            "intent": "please remove temp_hook_ask.txt",
        }).encode("utf-8")
        rc, stdout_s, stderr_s = run_cli(["--hook", "claude"], claude_ask)
        assert rc == 0, f"[{label}] claude ask rc={rc} stderr={stderr_s!r}"
        j_ca = json.loads(stdout_s)
        assert j_ca["hookSpecificOutput"]["permissionDecision"] == "ask"
        out_tx.append(("cli_claude_ask", json.dumps(j_ca, sort_keys=True)))
    finally:
        untracked_tmp.unlink(missing_ok=True)

    # Non-existent workspace -> exit 1 error
    rc, stdout_s, _ = run_cli(
        ["--audit-diff", "--workspace", str(ws_dir / "does_not_exist_xyz"), "--json"]
    )
    assert rc == 1, f"[{label}] audit-diff missing ws expected exit 1, got {rc}"
    assert json.loads(stdout_s)["decision"] == "error"

    return out_tx


def main() -> int:
    wasm_bin = find_binary("*.wasm")
    native_bin = find_binary("*.exe")
    print(f"WASM binary:   {wasm_bin}")
    print(f"NATIVE binary: {native_bin}")

    scale_edges = make_scale500_edges()
    with tempfile.TemporaryDirectory(prefix="latticelog_mcp_e2e_") as td:
        td_path = Path(td)
        ws_dir, used_symlink = create_temp_git_workspace(td_path)
        poly_ws_dir = create_temp_polyglot_workspace(td_path)
        wasm_tx, wasm_m = run_suite(["moonrun", str(wasm_bin)], "wasm", ws_dir, poly_ws_dir, used_symlink, scale_edges)
        native_tx, native_m = run_suite([str(native_bin)], "native", ws_dir, poly_ws_dir, used_symlink, scale_edges)

        # Verify LATTICELOG_MCP_APP_HTML hot-override on both Wasm and Native
        override_file = td_path / "override.html"
        verify_html_env_override(["moonrun", str(wasm_bin)], "wasm", override_file)
        verify_html_env_override([str(native_bin)], "native", override_file)
        print("LATTICELOG_MCP_APP_HTML override: PASS (wasm + native)")

        # Verify built-in CLI --hook and --audit-diff adapters on both Wasm and Native
        wasm_cli_tx = verify_cli_hooks_and_audit_diff(["moonrun", str(wasm_bin), "--"], "wasm", ws_dir)
        native_cli_tx = verify_cli_hooks_and_audit_diff([str(native_bin)], "native", ws_dir)
        assert wasm_cli_tx == native_cli_tx, "CLI --hook / --audit-diff wasm vs native mismatch!"
        print(f"CLI --hook & --audit-diff E2E: PASS ({len(wasm_cli_tx)} steps, wasm == native 0 diff)")

    assert len(wasm_tx) == len(native_tx), "Transcript length mismatch"
    diffs = 0
    for (k1, v1), (k2, v2) in zip(wasm_tx, native_tx):
        assert k1 == k2, f"Step mismatch: {k1} vs {k2}"
        if v1 != v2:
            diffs += 1
            print(f"DIFF at {k1}:\n  wasm:   {v1[:300]}\n  native: {v2[:300]}")
    assert diffs == 0, f"Found {diffs} wasm vs native byte differences!"

    print("\n=== WASM VS NATIVE PARITY ===")
    print(f"Steps compared: {len(wasm_tx)}, byte differences (timings stripped): {diffs} (100% IDENTICAL)")

    print("\n=== METRICS ===")
    for m in (wasm_m, native_m):
        summary = {k: v for k, v in m.items() if not k.startswith("demo_")}
        print(json.dumps(summary, ensure_ascii=False))

    if os.environ.get("DUMP_DEMO_JSON"):
        demo = {
            "check_action": native_m["demo_check"],
            "explain_verdict": native_m["demo_explain"],
            "simulate_what_if": native_m["demo_what_if"],
        }
        Path(os.environ["DUMP_DEMO_JSON"]).write_text(
            json.dumps(demo, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

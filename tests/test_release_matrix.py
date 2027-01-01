#!/usr/bin/env python3
"""Contract tests for the 4-platform native release matrix and @latticelog/mcp packaging."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_PLATFORMS = [
    "darwin-arm64",
    "linux-arm64",
    "linux-x64",
    "win32-x64",
]
EXPECTED_NPM_PKGS = [f"@latticelog/mcp-{p}" for p in EXPECTED_PLATFORMS]


class ReleaseMatrixTests(unittest.TestCase):
    def test_release_workflow_4_platforms_and_fail_fast_false(self) -> None:
        text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("darwin-x64", text)
        self.assertNotIn("macos-15-intel", text)
        self.assertIn("fail-fast: false", text)
        self.assertNotIn("fail-fast: true", text)
        self.assertIn('test "$(wc -l < SHA256SUMS.txt)" -eq 4', text)
        self.assertIn(
            "for pkg_base in mcp-linux-x64 mcp-linux-arm64 mcp-darwin-arm64 mcp-win32-x64 mcp;",
            text,
        )
        # Both POSIX and Windows archive steps must fail-closed if THIRD_PARTY_NOTICES.md is missing
        self.assertIn("test -f THIRD_PARTY_NOTICES.md ||", text)
        self.assertIn('if (-not (Test-Path "THIRD_PARTY_NOTICES.md")) { throw', text)

    def test_ci_workflow_4_platforms_and_exact_count(self) -> None:
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("darwin-x64", text)
        self.assertNotIn("macos-15-intel", text)
        for pkg in EXPECTED_NPM_PKGS:
            self.assertIn(f'"{pkg}"', text)
        self.assertIn("Object.keys(opt).length !== expected.length", text)
        self.assertIn('echo "$PKG_OUT" | grep -qx "THIRD_PARTY_NOTICES.md"', text)

    def test_npm_meta_package_and_launcher_4_platforms(self) -> None:
        mod_text = (REPO_ROOT / "moon.mod").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', mod_text, re.M)
        self.assertIsNotNone(m)
        mod_ver = m.group(1)

        pkg = json.loads(
            (REPO_ROOT / "npm" / "mcp" / "package.json").read_text(encoding="utf-8")
        )
        self.assertEqual(pkg["version"], mod_ver)
        opt = pkg.get("optionalDependencies", {})
        self.assertEqual(sorted(opt.keys()), EXPECTED_NPM_PKGS)
        for name, ver in opt.items():
            self.assertEqual(ver, mod_ver, f"version mismatch for {name}")

        launcher = (
            REPO_ROOT / "npm" / "mcp" / "bin" / "latticelog-mcp.mjs"
        ).read_text(encoding="utf-8")
        self.assertNotIn("darwin:x64", launcher)
        self.assertNotIn("darwin-x64", launcher)
        for pkg_name in EXPECTED_NPM_PKGS:
            self.assertIn(f'"{pkg_name}"', launcher)

    def test_docs_do_not_advertise_darwin_x64(self) -> None:
        for rel in ["README.md", "README.zh-CN.md", "npm/mcp/README.md"]:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("darwin-x64", text, f"stale darwin-x64 in {rel}")

    def test_package_script_rejects_darwin_x64(self) -> None:
        res = subprocess.run(
            [
                "node",
                str(REPO_ROOT / "scripts" / "package_npm_mcp.mjs"),
                "--binary",
                "darwin-x64=/tmp/nonexistent",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        combined = res.stdout + res.stderr
        self.assertIn("Unknown platform 'darwin-x64'", combined)

    def test_workflows_parse_as_valid_yaml(self) -> None:
        rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        found_plats = sorted(
            re.findall(r"^\s*-\s*platform:\s*([a-z0-9-]+)\s*$", rel_text, re.M)
        )
        self.assertEqual(found_plats, EXPECTED_PLATFORMS)
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            return
        for wf in ["ci.yml", "release.yml"]:
            data = yaml.safe_load(
                (REPO_ROOT / ".github" / "workflows" / wf).read_text(encoding="utf-8")
            )
            self.assertIsInstance(data, dict)
            if wf == "release.yml":
                bn = data["jobs"]["build-native"]
                self.assertIs(bn["strategy"]["fail-fast"], False)
                plats = sorted(x["platform"] for x in bn["strategy"]["matrix"]["include"])
                self.assertEqual(plats, EXPECTED_PLATFORMS)

    def test_package_script_stages_exact_4_platforms(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy = td_path / "dummy-bin"
            dummy.write_bytes(b"#!/bin/sh\nexit 0\n")
            out_dir = td_path / "out"
            res = subprocess.run(
                [
                    "node",
                    str(REPO_ROOT / "scripts" / "package_npm_mcp.mjs"),
                    "--out-dir",
                    str(out_dir),
                    "--require-all-platforms",
                    "--binary",
                    f"linux-x64={dummy}",
                    "--binary",
                    f"linux-arm64={dummy}",
                    "--binary",
                    f"darwin-arm64={dummy}",
                    "--binary",
                    f"win32-x64={dummy}",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"staging failed:\n{res.stdout}\n{res.stderr}")
            pkg_dirs = sorted(p.name for p in (out_dir / "packages").iterdir() if p.is_dir())
            self.assertEqual(
                pkg_dirs,
                [
                    "mcp",
                    "mcp-darwin-arm64",
                    "mcp-linux-arm64",
                    "mcp-linux-x64",
                    "mcp-win32-x64",
                ],
            )
            staged_meta = json.loads(
                (out_dir / "packages" / "mcp" / "package.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                sorted(staged_meta["optionalDependencies"].keys()),
                EXPECTED_NPM_PKGS,
            )
            for pkg_name in pkg_dirs:
                notices = out_dir / "packages" / pkg_name / "THIRD_PARTY_NOTICES.md"
                self.assertTrue(
                    notices.is_file(),
                    f"THIRD_PARTY_NOTICES.md missing from staged npm package {pkg_name}",
                )

    def test_third_party_notices_attribution_and_zero_extra_deps(self) -> None:
        notices_path = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
        self.assertTrue(notices_path.is_file(), "THIRD_PARTY_NOTICES.md must exist at repo root")
        notices = notices_path.read_text(encoding="utf-8")
        self.assertIn("yuxuan-fan/moonmark", notices)
        self.assertIn("MIT License", notices)
        toml_src = (REPO_ROOT / "toml.mbt").read_text(encoding="utf-8")
        self.assertIn("yuxuan-fan/moonmark", toml_src)
        self.assertIn("MIT", toml_src)
        mod_text = (REPO_ROOT / "moon.mod").read_text(encoding="utf-8")
        self.assertIn('"wehhew/latticelog@0.3.0"', mod_text)
        self.assertNotIn("moonmark", mod_text)


if __name__ == "__main__":
    unittest.main()

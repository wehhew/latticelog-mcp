#!/usr/bin/env node
/**
 * Builds, stages, packs, and smoke-tests the `@latticelog/mcp` npm meta-package
 * and its 4 platform binary packages (`optionalDependencies`), plus standalone
 * stripped native binary smoke verification.
 *
 * Pure Node.js standard library (zero external dependencies).
 *
 * Usage examples:
 *   # Standalone stripped binary stdio smoke test (used by CI & Release workflows):
 *   node scripts/package_npm_mcp.mjs --smoke-binary path/to/latticelog-mcp
 *
 *   # Local/CI single-platform npm pack + isolated zero-MoonBit install & stdio smoke:
 *   node scripts/package_npm_mcp.mjs --current-binary _build/native/release/build/latticelog_mcp.exe --pack --smoke
 *
 *   # Release workflow staging & packing all 4 platforms strictly:
 *   node scripts/package_npm_mcp.mjs --version 0.3.0 --require-all-platforms \
 *     --binary linux-x64=... --binary linux-arm64=... --binary darwin-arm64=... \
 *     --binary win32-x64=... --pack --smoke
 */

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");
const DEFAULT_OUT_DIR = path.join(REPO_ROOT, "_build", "npm-mcp");
const SMOKE_TIMEOUT_MS = 15_000;

const PLATFORMS = {
  "linux-x64": {
    pkgName: "@latticelog/mcp-linux-x64",
    dirName: "mcp-linux-x64",
    os: ["linux"],
    cpu: ["x64"],
    libc: ["glibc"],
    binName: "latticelog-mcp",
    nodePlatform: "linux",
    nodeArch: "x64",
  },
  "linux-arm64": {
    pkgName: "@latticelog/mcp-linux-arm64",
    dirName: "mcp-linux-arm64",
    os: ["linux"],
    cpu: ["arm64"],
    libc: ["glibc"],
    binName: "latticelog-mcp",
    nodePlatform: "linux",
    nodeArch: "arm64",
  },
  "darwin-arm64": {
    pkgName: "@latticelog/mcp-darwin-arm64",
    dirName: "mcp-darwin-arm64",
    os: ["darwin"],
    cpu: ["arm64"],
    binName: "latticelog-mcp",
    nodePlatform: "darwin",
    nodeArch: "arm64",
  },
  "win32-x64": {
    pkgName: "@latticelog/mcp-win32-x64",
    dirName: "mcp-win32-x64",
    os: ["win32"],
    cpu: ["x64"],
    binName: "latticelog-mcp.exe",
    nodePlatform: "win32",
    nodeArch: "x64",
  },
};

function currentPlatformKey() {
  for (const [key, cfg] of Object.entries(PLATFORMS)) {
    if (cfg.nodePlatform === process.platform && cfg.nodeArch === process.arch) {
      return key;
    }
  }
  return null;
}

function readMoonModVersion() {
  const moonModPath = path.join(REPO_ROOT, "moon.mod");
  const text = fs.readFileSync(moonModPath, "utf8");
  const m = text.match(/^version\s*=\s*"([^"]+)"/m);
  if (!m) {
    throw new Error(`Could not read version from ${moonModPath}`);
  }
  return m[1];
}

function requireOptionValue(argv, idx, flag) {
  if (idx >= argv.length || !argv[idx] || argv[idx].startsWith("--")) {
    throw new Error(`Missing required value for ${flag}`);
  }
  return argv[idx];
}

function parseArgs(argv) {
  const opts = {
    version: null,
    outDir: DEFAULT_OUT_DIR,
    binaries: {},
    requireAllPlatforms: false,
    pack: false,
    smoke: false,
    smokeBinary: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--version") {
      opts.version = requireOptionValue(argv, ++i, "--version");
    } else if (a === "--out-dir") {
      opts.outDir = path.resolve(requireOptionValue(argv, ++i, "--out-dir"));
    } else if (a === "--binary") {
      const pair = requireOptionValue(argv, ++i, "--binary");
      const eq = pair.indexOf("=");
      if (eq <= 0 || eq === pair.length - 1) {
        throw new Error(`Invalid --binary argument '${pair}'; expected <platform>=<non-empty-path>`);
      }
      const plat = pair.slice(0, eq);
      const rawBinPath = pair.slice(eq + 1).trim();
      if (!rawBinPath) {
        throw new Error(`Empty binary path in --binary '${pair}'`);
      }
      if (!PLATFORMS[plat]) {
        throw new Error(`Unknown platform '${plat}'. Expected one of: ${Object.keys(PLATFORMS).join(", ")}`);
      }
      opts.binaries[plat] = path.resolve(rawBinPath);
    } else if (a === "--current-binary") {
      const plat = currentPlatformKey();
      if (!plat) {
        throw new Error(`Current host ${process.platform}/${process.arch} is not in supported 4-platform matrix`);
      }
      opts.binaries[plat] = path.resolve(requireOptionValue(argv, ++i, "--current-binary"));
    } else if (a === "--require-all-platforms") {
      opts.requireAllPlatforms = true;
    } else if (a === "--pack") {
      opts.pack = true;
    } else if (a === "--smoke") {
      opts.smoke = true;
    } else if (a === "--smoke-binary") {
      opts.smokeBinary = path.resolve(requireOptionValue(argv, ++i, "--smoke-binary"));
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function getRawPath(env) {
  for (const [k, v] of Object.entries(env)) {
    if (k.toLowerCase() === "path" && typeof v === "string") {
      return v;
    }
  }
  return "";
}

function unquotePathEntry(entry) {
  const trimmed = entry.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function stripMoonFromPath(rawPath) {
  const sep = process.platform === "win32" ? ";" : ":";
  const exts = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  const parts = (rawPath || "").split(sep).filter(Boolean);
  const filtered = parts.filter((rawDir) => {
    const dir = unquotePathEntry(rawDir);
    if (!dir) return false;
    const norm = dir.replace(/\\/g, "/").toLowerCase();
    if (norm.includes("/.moon/") || norm.endsWith("/.moon/bin") || norm.endsWith("/.moon")) {
      return false;
    }
    for (const tool of ["moon", "moonx"]) {
      for (const ext of exts) {
        if (fs.existsSync(path.join(dir, tool + ext))) {
          return false;
        }
      }
    }
    return true;
  });
  return filtered.join(sep);
}

function assertToolAbsentFromPath(toolName, envPath) {
  const sep = process.platform === "win32" ? ";" : ":";
  const exts = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const rawDir of (envPath || "").split(sep).filter(Boolean)) {
    const dir = unquotePathEntry(rawDir);
    if (!dir) continue;
    for (const ext of exts) {
      const candidate = path.join(dir, toolName + ext);
      if (fs.existsSync(candidate)) {
        throw new Error(`Expected ${toolName} to be absent from isolated PATH, found ${candidate}`);
      }
    }
  }
}

function buildCleanEnv() {
  const cleanPath = stripMoonFromPath(getRawPath(process.env));
  assertToolAbsentFromPath("moon", cleanPath);
  assertToolAbsentFromPath("moonx", cleanPath);
  const cleanEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (k.toLowerCase() === "path") continue;
    if (k === "LATTICELOG_MCP_BINARY") continue;
    cleanEnv[k] = v;
  }
  if (process.platform === "win32") {
    cleanEnv.Path = cleanPath;
  } else {
    cleanEnv.PATH = cleanPath;
  }
  return cleanEnv;
}

function resolveNpmCliJs() {
  const envExec = process.env.npm_execpath;
  if (envExec && path.basename(envExec) === "npm-cli.js" && fs.existsSync(envExec)) {
    return envExec;
  }
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js"),
    path.resolve(nodeDir, "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
    path.resolve(nodeDir, "..", "node_modules", "npm", "bin", "npm-cli.js"),
    "/usr/share/nodejs/npm/bin/npm-cli.js",
    "/usr/lib/node_modules/npm/bin/npm-cli.js",
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }
  if (process.platform === "win32") {
    const whereRes = spawnSync("where.exe", ["npm.cmd"], { encoding: "utf8", windowsHide: true });
    if (whereRes.status === 0 && whereRes.stdout) {
      for (const line of whereRes.stdout.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const npmCli = path.join(path.dirname(trimmed), "node_modules", "npm", "bin", "npm-cli.js");
        if (fs.existsSync(npmCli)) {
          return npmCli;
        }
      }
    }
  }
  return null;
}

function runNpmSync(args, cwd) {
  const npmCli = resolveNpmCliJs();
  if (npmCli) {
    return spawnSync(process.execPath, [npmCli, ...args], {
      cwd,
      encoding: "utf8",
      shell: false,
      windowsHide: true,
      timeout: 60_000,
    });
  }
  if (process.platform === "win32") {
    throw new Error("Could not locate npm-cli.js to invoke npm safely without cmd.exe shell interpolation");
  }
  return spawnSync("npm", args, {
    cwd,
    encoding: "utf8",
    shell: false,
    windowsHide: true,
    timeout: 60_000,
  });
}

async function runStdioSmoke(cmd, args, env, label, spawnOpts = {}) {
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), "latticelog-mcp-smoke-ws-"));
  try {
    fs.writeFileSync(path.join(tmpWs, "moon.mod"), 'name = "smoke/app"\nversion = "0.1.0"\n', "utf8");
    fs.writeFileSync(path.join(tmpWs, "main.mbt"), "fn main { () }\n", "utf8");
    fs.writeFileSync(path.join(tmpWs, ".env"), "API_KEY=secret\n", "utf8");

    // 1. Verify --version works cleanly without moon/moonx and produces 0 stderr bytes
    const verArgs = spawnOpts.versionArgs ? spawnOpts.versionArgs : [...args, "--version"];
    const verRes = spawnSync(cmd, verArgs, {
      env,
      encoding: "utf8",
      shell: false,
      windowsHide: true,
      windowsVerbatimArguments: Boolean(spawnOpts.windowsVerbatimArguments),
      timeout: SMOKE_TIMEOUT_MS,
    });
    if (verRes.error) {
      throw new Error(`[${label}] --version spawn error: ${verRes.error.message}`);
    }
    if (verRes.status !== 0) {
      throw new Error(
        `[${label}] --version failed (status=${verRes.status}): stdout=${verRes.stdout} stderr=${verRes.stderr}`,
      );
    }
    if (!verRes.stdout.trim()) {
      throw new Error(`[${label}] --version returned empty stdout`);
    }
    if (verRes.stderr.length !== 0) {
      throw new Error(`[${label}] --version emitted unexpected stderr: ${verRes.stderr}`);
    }

    // 2. Live NDJSON stdio MCP session: initialize -> tools/list -> scan_workspace (allow & deny) -> EOF
    await new Promise((resolve, reject) => {
      let settled = false;
      const finish = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) reject(err);
        else resolve();
      };

      const child = spawn(cmd, args, {
        env,
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
        windowsHide: true,
        windowsVerbatimArguments: Boolean(spawnOpts.windowsVerbatimArguments),
      });

      const timer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        finish(new Error(`[${label}] stdio smoke timed out after ${SMOKE_TIMEOUT_MS}ms`));
      }, SMOKE_TIMEOUT_MS);

      let stderrBuf = "";
      let stdoutBuf = "";
      const responses = [];
      let nonJsonLines = 0;
      let blankLines = 0;

      child.stdin.on("error", () => {
        // Handled cleanly via child exit/stderr diagnostics rather than unhandled EPIPE
      });

      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk) => {
        stderrBuf += chunk;
      });

      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk) => {
        stdoutBuf += chunk;
        let nl;
        while ((nl = stdoutBuf.indexOf("\n")) !== -1) {
          const line = stdoutBuf.slice(0, nl).replace(/\r$/, "");
          stdoutBuf = stdoutBuf.slice(nl + 1);
          if (!line) {
            blankLines += 1;
            continue;
          }
          try {
            responses.push(JSON.parse(line));
          } catch {
            nonJsonLines += 1;
          }
        }
      });

      child.on("error", (err) => finish(err));

      const reqs = [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-11-25",
            capabilities: {},
            clientInfo: { name: "smoke", version: "1.0" },
          },
        },
        {
          jsonrpc: "2.0",
          method: "notifications/initialized",
          params: {},
        },
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/list",
          params: {},
        },
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "scan_workspace",
            arguments: {
              session: "smoke",
              workspace_dir: tmpWs,
              request: { tool_name: "read_file", detail: "read main.mbt" },
              deny_only: true,
            },
          },
        },
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "scan_workspace",
            arguments: {
              session: "smoke",
              workspace_dir: tmpWs,
              refresh_mode: "cached",
              request: { tool_name: "read_file", detail: "read .env" },
              deny_only: true,
            },
          },
        },
      ];

      for (const r of reqs) {
        child.stdin.write(JSON.stringify(r) + "\n");
      }
      child.stdin.end();

      child.on("close", (code, signal) => {
        try {
          if (code !== 0 || signal !== null) {
            throw new Error(
              `[${label}] Expected exit code 0 (signal null), got code=${code} signal=${signal}; stderr=${stderrBuf}`,
            );
          }
          if (stdoutBuf.length !== 0) {
            throw new Error(`[${label}] Trailing unterminated stdout bytes: ${JSON.stringify(stdoutBuf)}`);
          }
          if (blankLines !== 0) {
            throw new Error(`[${label}] Saw ${blankLines} blank stdout line(s)`);
          }
          if (nonJsonLines !== 0) {
            throw new Error(`[${label}] Saw ${nonJsonLines} non-JSON stdout line(s)`);
          }
          if (stderrBuf.length !== 0) {
            throw new Error(`[${label}] Expected empty stderr, got: ${stderrBuf}`);
          }
          if (responses.length !== 4) {
            throw new Error(`[${label}] Expected 4 JSON-RPC responses (silent notification), got ${responses.length}`);
          }
          if (responses[0].id !== 1 || responses[0].result?.protocolVersion !== "2025-11-25") {
            throw new Error(`[${label}] Unexpected initialize response: ${JSON.stringify(responses[0])}`);
          }
          const tools = responses[1].result?.tools || [];
          if (responses[1].id !== 2 || tools.length !== 9) {
            throw new Error(`[${label}] Expected 9 tools from tools/list, got ${tools.length}`);
          }
          const scAllow = responses[2].result?.structuredContent;
          if (responses[2].id !== 3 || responses[2].result?.isError !== false || scAllow?.decision !== "allow") {
            throw new Error(`[${label}] Expected allow on read main.mbt, got ${JSON.stringify(responses[2])}`);
          }
          const scDeny = responses[3].result?.structuredContent;
          if (responses[3].id !== 4 || responses[3].result?.isError !== false || scDeny?.decision !== "deny") {
            throw new Error(`[${label}] Expected deny on read .env, got ${JSON.stringify(responses[3])}`);
          }
          finish(null);
        } catch (err) {
          finish(err);
        }
      });
    });

    console.log(
      `[${label}] PASS (--version=${verRes.stdout.trim()}, initialize + tools/list(9) + scan_workspace allow/deny + clean EOF exit 0)`,
    );
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }
}

async function runLauncherSignalPropagationTest(launcherJs, cleanEnv, curPlat) {
  if (process.platform === "win32") {
    return;
  }
  await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve();
    };

    const child = spawn(process.execPath, [launcherJs], {
      env: cleanEnv,
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      windowsHide: true,
    });

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      finish(new Error(`[npm-launcher-sigterm(${curPlat})] timed out waiting for SIGTERM exit`));
    }, SMOKE_TIMEOUT_MS);

    let stdoutBuf = "";
    let stderrBuf = "";
    let sigtermSent = false;

    child.stdin.on("error", () => {});
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (d) => {
      stderrBuf += d;
    });
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (d) => {
      stdoutBuf += d;
      if (!sigtermSent && stdoutBuf.includes("\n")) {
        const firstLine = stdoutBuf.slice(0, stdoutBuf.indexOf("\n"));
        try {
          const parsed = JSON.parse(firstLine);
          if (parsed.id === 1) {
            sigtermSent = true;
            child.kill("SIGTERM");
          }
        } catch {
          finish(new Error(`[npm-launcher-sigterm(${curPlat})] non-JSON stdout: ${firstLine}`));
        }
      }
    });

    child.on("error", (err) => finish(err));

    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "sigterm-smoke", version: "1.0" },
        },
      }) + "\n",
    );

    child.on("close", (code, signal) => {
      if (!sigtermSent) {
        finish(new Error(`[npm-launcher-sigterm(${curPlat})] exited before SIGTERM was sent (code=${code}, signal=${signal}, stderr=${stderrBuf})`));
        return;
      }
      if (signal !== "SIGTERM" || code !== null) {
        finish(
          new Error(
            `[npm-launcher-sigterm(${curPlat})] expected signal=SIGTERM code=null, got code=${code} signal=${signal} stderr=${stderrBuf}`,
          ),
        );
        return;
      }
      if (stderrBuf.length !== 0) {
        finish(new Error(`[npm-launcher-sigterm(${curPlat})] unexpected stderr: ${stderrBuf}`));
        return;
      }
      console.log(`[npm-launcher-sigterm(${curPlat})] PASS (forwarded SIGTERM -> exited with signal=SIGTERM, code=null)`);
      finish(null);
    });
  });
}

function stagePackages(version, outDir, binaries, requireAllPlatforms) {
  const pkgRoot = path.join(outDir, "packages");
  fs.rmSync(pkgRoot, { recursive: true, force: true });
  fs.mkdirSync(pkgRoot, { recursive: true });

  const licensePath = path.join(REPO_ROOT, "LICENSE");
  const noticesPath = path.join(REPO_ROOT, "THIRD_PARTY_NOTICES.md");
  if (!fs.existsSync(noticesPath)) {
    throw new Error(`Missing required attribution file: ${noticesPath}`);
  }
  const hasNotices = true;
  const stagedDirs = [];

  // 1. Stage meta-package `@latticelog/mcp`
  const metaSrcDir = path.join(REPO_ROOT, "npm", "mcp");
  const metaOutDir = path.join(pkgRoot, "mcp");
  fs.mkdirSync(path.join(metaOutDir, "bin"), { recursive: true });

  const metaPkg = JSON.parse(fs.readFileSync(path.join(metaSrcDir, "package.json"), "utf8"));
  metaPkg.version = version;
  metaPkg.optionalDependencies = {};
  for (const cfg of Object.values(PLATFORMS)) {
    metaPkg.optionalDependencies[cfg.pkgName] = version;
  }
  if (hasNotices && Array.isArray(metaPkg.files) && !metaPkg.files.includes("THIRD_PARTY_NOTICES.md")) {
    metaPkg.files = [...metaPkg.files, "THIRD_PARTY_NOTICES.md"];
  }
  fs.writeFileSync(
    path.join(metaOutDir, "package.json"),
    JSON.stringify(metaPkg, null, 2) + "\n",
    "utf8",
  );
  const launcherDest = path.join(metaOutDir, "bin", "latticelog-mcp.mjs");
  fs.copyFileSync(path.join(metaSrcDir, "bin", "latticelog-mcp.mjs"), launcherDest);
  if (process.platform !== "win32") {
    fs.chmodSync(launcherDest, 0o755);
  }
  fs.copyFileSync(path.join(metaSrcDir, "README.md"), path.join(metaOutDir, "README.md"));
  fs.copyFileSync(licensePath, path.join(metaOutDir, "LICENSE"));
  if (hasNotices) {
    fs.copyFileSync(noticesPath, path.join(metaOutDir, "THIRD_PARTY_NOTICES.md"));
  }
  stagedDirs.push({ key: "meta", pkgName: "@latticelog/mcp", dir: metaOutDir });

  // 2. Stage platform binary packages
  for (const [platKey, cfg] of Object.entries(PLATFORMS)) {
    const srcBin = binaries[platKey];
    if (!srcBin) {
      if (requireAllPlatforms) {
        throw new Error(`Missing required binary for platform '${platKey}' (--binary ${platKey}=<path>)`);
      }
      continue;
    }
    let isFile = false;
    try {
      isFile = fs.statSync(srcBin).isFile();
    } catch {
      isFile = false;
    }
    if (!isFile) {
      throw new Error(`Binary for '${platKey}' not found or not a regular file: ${srcBin}`);
    }
    const platDir = path.join(pkgRoot, cfg.dirName);
    const binDir = path.join(platDir, "bin");
    fs.mkdirSync(binDir, { recursive: true });

    const destBin = path.join(binDir, cfg.binName);
    fs.copyFileSync(srcBin, destBin);
    if (cfg.nodePlatform !== "win32" && process.platform !== "win32") {
      fs.chmodSync(destBin, 0o755);
    }

    const platPkgJson = {
      name: cfg.pkgName,
      version,
      description: `Prebuilt native binary for @latticelog/mcp (${platKey})`,
      license: "Apache-2.0",
      os: cfg.os,
      cpu: cfg.cpu,
      ...(cfg.libc ? { libc: cfg.libc } : {}),
      preferUnplugged: true,
      files: hasNotices
        ? ["bin/", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md"]
        : ["bin/", "README.md", "LICENSE"],
      repository: {
        type: "git",
        url: "https://github.com/wehhew/latticelog-mcp.git",
      },
      homepage: "https://github.com/wehhew/latticelog-mcp#readme",
      bugs: {
        url: "https://github.com/wehhew/latticelog-mcp/issues",
      },
    };
    fs.writeFileSync(
      path.join(platDir, "package.json"),
      JSON.stringify(platPkgJson, null, 2) + "\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(platDir, "README.md"),
      `# \`${cfg.pkgName}\`\n\nPrebuilt native binary for \`@latticelog/mcp\` on \`${platKey}\`. Install \`@latticelog/mcp\` instead of installing this package directly.\n`,
      "utf8",
    );
    fs.copyFileSync(licensePath, path.join(platDir, "LICENSE"));
    if (hasNotices) {
      fs.copyFileSync(noticesPath, path.join(platDir, "THIRD_PARTY_NOTICES.md"));
    }
    stagedDirs.push({ key: platKey, pkgName: cfg.pkgName, dir: platDir });
  }

  return stagedDirs;
}

function packStagedPackages(stagedDirs, outDir) {
  const tarDir = path.join(outDir, "tarballs");
  fs.rmSync(tarDir, { recursive: true, force: true });
  fs.mkdirSync(tarDir, { recursive: true });

  const tarballs = {};
  for (const item of stagedDirs) {
    const res = runNpmSync(["pack", "--pack-destination", tarDir], item.dir);
    if (res.error) {
      throw new Error(`npm pack spawn error for ${item.pkgName}: ${res.error.message}`);
    }
    if (res.status !== 0) {
      throw new Error(`npm pack failed for ${item.pkgName}: ${res.stdout}\n${res.stderr}`);
    }
    const tgzName = res.stdout
      .trim()
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.endsWith(".tgz"))
      .pop();
    if (!tgzName) {
      throw new Error(`Could not determine tarball filename from npm pack output: ${res.stdout}`);
    }
    const fullPath = path.join(tarDir, tgzName);
    if (!fs.existsSync(fullPath)) {
      throw new Error(`Expected tarball missing: ${fullPath}`);
    }
    tarballs[item.key] = fullPath;
    console.log(`Packed ${item.pkgName} -> ${path.relative(REPO_ROOT, fullPath)}`);
  }
  return tarballs;
}

async function runIsolatedNpmSmoke(tarballs, expectedVersion) {
  const curPlat = currentPlatformKey();
  if (!curPlat || !tarballs[curPlat] || !tarballs.meta) {
    throw new Error(
      `Isolated npm smoke requires both meta tarball and current platform (${curPlat}) tarball`,
    );
  }
  const tmpInstallDir = fs.mkdtempSync(path.join(os.tmpdir(), "latticelog-mcp-npm-install-"));
  try {
    // Install the local platform tarball and meta tarball together with --offline --omit=optional
    // so npm never touches the registry for unpublished optionalDependencies while populating
    // node_modules/@latticelog/mcp and node_modules/@latticelog/mcp-<platform>.
    fs.writeFileSync(
      path.join(tmpInstallDir, "package.json"),
      JSON.stringify({ name: "mcp-smoke-consumer", private: true }, null, 2) + "\n",
      "utf8",
    );
    const installRes = runNpmSync(
      [
        "install",
        "--offline",
        "--no-audit",
        "--no-fund",
        "--omit=optional",
        tarballs[curPlat],
        tarballs.meta,
      ],
      tmpInstallDir,
    );
    if (installRes.error) {
      throw new Error(`Isolated offline npm install spawn error: ${installRes.error.message}`);
    }
    if (installRes.status !== 0) {
      throw new Error(
        `Isolated offline npm install failed:\nstdout=${installRes.stdout}\nstderr=${installRes.stderr}`,
      );
    }

    // Verify installed @latticelog/mcp/package.json declares matching optionalDependencies for all 4 platforms
    const installedMetaPkg = JSON.parse(
      fs.readFileSync(path.join(tmpInstallDir, "node_modules", "@latticelog", "mcp", "package.json"), "utf8"),
    );
    if (installedMetaPkg.version !== expectedVersion) {
      throw new Error(
        `Installed @latticelog/mcp version (${installedMetaPkg.version}) !== expected (${expectedVersion})`,
      );
    }
    const installedOptKeys = Object.keys(installedMetaPkg.optionalDependencies || {});
    const expectedPlatformCount = Object.keys(PLATFORMS).length;
    if (installedOptKeys.length !== expectedPlatformCount) {
      throw new Error(
        `Installed @latticelog/mcp optionalDependencies count (${installedOptKeys.length}) !== expected (${expectedPlatformCount})`,
      );
    }
    for (const cfg of Object.values(PLATFORMS)) {
      const optVer = installedMetaPkg.optionalDependencies?.[cfg.pkgName];
      if (optVer !== expectedVersion) {
        throw new Error(
          `Installed @latticelog/mcp optionalDependencies[${cfg.pkgName}] (${optVer}) !== expected (${expectedVersion})`,
        );
      }
    }

    const cleanEnv = buildCleanEnv();

    const binPath = path.join(
      tmpInstallDir,
      "node_modules",
      ".bin",
      process.platform === "win32" ? "latticelog-mcp.cmd" : "latticelog-mcp",
    );
    if (!fs.existsSync(binPath)) {
      throw new Error(`Installed CLI bin shim missing at ${binPath}`);
    }

    // Test via installed launcher script directly with node
    const launcherJs = path.join(
      tmpInstallDir,
      "node_modules",
      "@latticelog",
      "mcp",
      "bin",
      "latticelog-mcp.mjs",
    );
    await runStdioSmoke(process.execPath, [launcherJs], cleanEnv, `npm-launcher(${curPlat}, no-moon-PATH)`);

    // Test via installed .bin shim on both POSIX and Windows
    if (process.platform !== "win32") {
      await runStdioSmoke(binPath, [], cleanEnv, `npm-bin-shim(${curPlat}, no-moon-PATH)`);
    } else {
      const comspec = process.env.ComSpec || "cmd.exe";
      await runStdioSmoke(
        comspec,
        ["/d", "/s", "/c", `""${binPath}""`],
        cleanEnv,
        `npm-bin-shim(${curPlat}, no-moon-PATH)`,
        {
          windowsVerbatimArguments: true,
          versionArgs: ["/d", "/s", "/c", `""${binPath}" --version"`],
        },
      );
    }

    // Verify SIGTERM signal propagation (POSIX)
    await runLauncherSignalPropagationTest(launcherJs, cleanEnv, curPlat);

    // Verify failure mode stays stdout-pure (0 bytes on stdout, clear diagnostic on stderr, exit != 0)
    const badEnv = { ...cleanEnv, LATTICELOG_MCP_BINARY: path.join(tmpInstallDir, "does-not-exist-bin") };
    const badRes = spawnSync(process.execPath, [launcherJs, "--version"], {
      env: badEnv,
      encoding: "utf8",
      shell: false,
      windowsHide: true,
      timeout: SMOKE_TIMEOUT_MS,
    });
    if (badRes.status === 0 || badRes.stdout.length !== 0 || !badRes.stderr.includes("LATTICELOG_MCP_BINARY")) {
      throw new Error(
        `Launcher error path check failed: status=${badRes.status} stdout=${JSON.stringify(badRes.stdout)} stderr=${JSON.stringify(badRes.stderr)}`,
      );
    }
    console.log(`[npm-launcher-error-path(${curPlat})] PASS (exit=${badRes.status}, 0 stdout bytes)`);
  } finally {
    fs.rmSync(tmpInstallDir, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.smokeBinary) {
    let isFile = false;
    try {
      isFile = fs.statSync(opts.smokeBinary).isFile();
    } catch {
      isFile = false;
    }
    if (!isFile) {
      throw new Error(`Smoke binary not found or not a regular file: ${opts.smokeBinary}`);
    }
    const cleanEnv = buildCleanEnv();
    await runStdioSmoke(opts.smokeBinary, [], cleanEnv, `native-binary(${currentPlatformKey() || process.platform})`);
    return;
  }

  const version = opts.version || readMoonModVersion();
  const staged = stagePackages(version, opts.outDir, opts.binaries, opts.requireAllPlatforms);
  console.log(`Staged ${staged.length} npm package(s) for version ${version} in ${path.relative(REPO_ROOT, opts.outDir)}`);

  let tarballs = null;
  if (opts.pack || opts.smoke) {
    tarballs = packStagedPackages(staged, opts.outDir);
  }
  if (opts.smoke) {
    await runIsolatedNpmSmoke(tarballs, version);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack || err.message : String(err));
  process.exit(1);
});

#!/usr/bin/env node
/**
 * Zero-dependency launcher for `@latticelog/mcp`.
 *
 * Resolves the prebuilt platform-specific native `latticelog-mcp` binary from
 * `optionalDependencies` (zero network download at install or run time) and
 * executes it with inherited stdio so MCP NDJSON stdout remains 100% pure.
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const PLATFORM_PACKAGES = {
  "linux:x64": {
    pkg: "@latticelog/mcp-linux-x64",
    bin: "bin/latticelog-mcp",
  },
  "linux:arm64": {
    pkg: "@latticelog/mcp-linux-arm64",
    bin: "bin/latticelog-mcp",
  },
  "darwin:arm64": {
    pkg: "@latticelog/mcp-darwin-arm64",
    bin: "bin/latticelog-mcp",
  },
  "darwin:x64": {
    pkg: "@latticelog/mcp-darwin-x64",
    bin: "bin/latticelog-mcp",
  },
  "win32:x64": {
    pkg: "@latticelog/mcp-win32-x64",
    bin: "bin/latticelog-mcp.exe",
  },
};

function resolveBinary() {
  const envOverride = process.env.LATTICELOG_MCP_BINARY;
  if (typeof envOverride === "string" && envOverride.trim().length > 0) {
    const customPath = path.resolve(envOverride.trim());
    let isFile = false;
    try {
      isFile = fs.statSync(customPath).isFile();
    } catch {
      isFile = false;
    }
    if (!isFile) {
      process.stderr.write(
        `@latticelog/mcp: LATTICELOG_MCP_BINARY points to missing or non-file path: ${customPath}\n`,
      );
      process.exit(1);
    }
    return customPath;
  }

  const key = `${process.platform}:${process.arch}`;
  const target = PLATFORM_PACKAGES[key];
  if (!target) {
    const supported = Object.keys(PLATFORM_PACKAGES).join(", ");
    process.stderr.write(
      `@latticelog/mcp: unsupported platform ${process.platform}/${process.arch}.\n` +
        `Supported prebuilt platforms: ${supported}.\n` +
        `Fallback: install MoonBit CLI and run \`moonx wehhew/latticelog_mcp\`, or build from source at https://github.com/wehhew/latticelog-mcp\n`,
    );
    process.exit(1);
  }

  let launcherRealPath;
  try {
    launcherRealPath = fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    launcherRealPath = fileURLToPath(import.meta.url);
  }
  const require = createRequire(launcherRealPath);
  try {
    const binPath = require.resolve(`${target.pkg}/${target.bin}`);
    if (!fs.statSync(binPath).isFile()) {
      throw new Error(`Resolved path is not a file: ${binPath}`);
    }
    return binPath;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `@latticelog/mcp: could not locate prebuilt binary package ${target.pkg} (${detail}).\n` +
        `If you installed with --omit=optional or --no-optional, reinstall without omitting optional dependencies.\n` +
        `Alternatively download a release binary from https://github.com/wehhew/latticelog-mcp/releases or run \`moonx wehhew/latticelog_mcp\`.\n`,
    );
    process.exit(1);
  }
}

const binaryPath = resolveBinary();
const child = spawn(binaryPath, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: true,
});

const forwardSignals =
  process.platform === "win32" ? ["SIGINT", "SIGTERM"] : ["SIGINT", "SIGTERM", "SIGHUP"];
const signalHandlers = new Map();
for (const sig of forwardSignals) {
  const handler = () => {
    if (child.exitCode === null && child.signalCode === null) {
      try {
        child.kill(sig);
      } catch {
        // child already exited
      }
    }
  };
  signalHandlers.set(sig, handler);
  process.on(sig, handler);
}

function detachSignalHandlers() {
  for (const [sig, handler] of signalHandlers.entries()) {
    process.off(sig, handler);
  }
}

child.on("error", (err) => {
  detachSignalHandlers();
  process.stderr.write(
    `@latticelog/mcp: failed to spawn native binary ${binaryPath}: ${err.message}\n`,
  );
  process.exit(1);
});

child.on("exit", (code, signal) => {
  detachSignalHandlers();
  if (typeof code === "number") {
    process.exit(code);
  }
  if (signal) {
    try {
      process.kill(process.pid, signal);
      return;
    } catch {
      process.exit(1);
    }
  }
  process.exit(1);
});

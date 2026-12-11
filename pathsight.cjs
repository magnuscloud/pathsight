#!/usr/bin/env node
/*
 * PathSight launcher: Network & DNS Intelligence for AWS.
 *
 * One file, no npm packages. Needs Node.js 18 or later.
 *
 *   node pathsight.cjs ui [--port 9200] [--no-browser] [--demo] [--redact] [--verbose]
 *   node pathsight.cjs build [--force]
 *   node pathsight.cjs <pathsight command> [flags]   e.g. login, scan, scans
 *   node pathsight.cjs version
 *
 * The engine is a Go binary (bin/pathsight, with the web UI embedded). This
 * launcher builds it when it is missing or older than the source, then runs
 * it. Building needs Go 1.24+ and npm the first time and after `git pull`.
 *
 * PathSight is read-only: it never changes anything in your AWS accounts.
 */

"use strict";

const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");
const http = require("node:http");
const childProcess = require("node:child_process");

const ROOT = __dirname;
const IS_WINDOWS = process.platform === "win32";
const BINARY = path.join(ROOT, "bin", IS_WINDOWS ? "pathsight.exe" : "pathsight");
const DEFAULT_PORT = 9200; // Wayfinder uses 9000 and PathSight 9100; all can run side by side.

const USAGE = `PathSight: Network & DNS Intelligence for AWS (read-only).

Usage:
  node pathsight.cjs <command> [arguments]

Commands:
  ui [--port ${DEFAULT_PORT}] [--no-browser] [--demo] [--redact] [--verbose]
                         Start the web UI on 127.0.0.1 and open it in your browser
                         --demo uses a built-in hub-and-spoke estate (no AWS needed)
                         --redact hides account IDs, ARNs, IPs, CIDRs and names
  diagnostics [--redact] [--demo]
                         Compact report of the last scan and every skipped call
  build [--force]        Build bin/pathsight (UI + engine); runs automatically when needed
  login --start-url <url> --region <region>
                         Sign in to AWS IAM Identity Center in your browser
  sts                    Sign in with pasted temporary credentials instead
  accounts [--skip id] [--include id]
                         The accounts PathSight can scan
  scan [--regions eu-west-1,us-east-1] [--name <name>]
                         Read every account and region into a saved snapshot
  scans                  Saved snapshots
  status | logout        Sign-in state; remove the cached sign-in
  version                Print the version

PathSight reads Wayfinder client files (~/.wayfinder/clients/*.yaml) for the
SSO portal, roles, regions, hub/spoke overrides and on-prem CIDRs and DNS servers.
`;

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

// Newest modification time under the given paths, skipping build output.
function newestMtime(paths) {
  let newest = 0;
  const skip = new Set(["node_modules", "dist", ".git", "bin"]);
  const walk = (p) => {
    let st;
    try { st = fs.statSync(p); } catch { return; }
    if (st.isDirectory()) {
      for (const name of fs.readdirSync(p)) if (!skip.has(name)) walk(path.join(p, name));
    } else if (st.mtimeMs > newest) {
      newest = st.mtimeMs;
    }
  };
  paths.forEach(walk);
  return newest;
}

const SOURCES = ["go.mod", "go.sum", "cmd", "internal", "web/embed.go", "web/src", "web/index.html", "web/public", "web/package.json", "web/package-lock.json"];

/** True when bin/pathsight is missing or older than any source file. */
function needsBuild(root = ROOT, binary = BINARY) {
  let bin;
  try { bin = fs.statSync(binary).mtimeMs; } catch { return true; }
  return newestMtime(SOURCES.map((s) => path.join(root, s))) > bin;
}

// npm is a .cmd script on Windows, which Node can only start through a
// shell. Instead, run npm's own JavaScript entry point with this Node, so no
// shell is involved anywhere (and Node's DEP0190 warning never appears).
function npmCommand(execPath = process.execPath, env = process.env, exists = fs.existsSync) {
  const candidates = [
    env.npm_execpath,
    path.join(path.dirname(execPath), "node_modules", "npm", "bin", "npm-cli.js"), // Windows installer layout
    path.join(path.dirname(execPath), "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"), // Unix layout
  ];
  for (const c of candidates) {
    if (c && /\.c?js$/.test(c) && exists(c)) return { file: execPath, pre: [c] };
  }
  if (!IS_WINDOWS) return { file: "npm", pre: [] };
  // Last resort on Windows: cmd.exe with fixed arguments only (never user input).
  return { file: env.ComSpec || "cmd.exe", pre: ["/d", "/s", "/c", "npm"], verbatim: true };
}

function resolve(cmd, args) {
  if (cmd !== "npm") return { file: cmd, args, verbatim: false };
  const n = npmCommand();
  return { file: n.file, args: [...n.pre, ...args], verbatim: !!n.verbatim };
}

function have(cmd) {
  const c = resolve(cmd, [cmd === "go" ? "version" : "--version"]);
  const r = childProcess.spawnSync(c.file, c.args, { stdio: "ignore", windowsVerbatimArguments: c.verbatim, windowsHide: true });
  return !r.error && r.status === 0;
}

function run(cmd, args, cwd, extraEnv = {}) {
  const c = resolve(cmd, args);
  const r = childProcess.spawnSync(c.file, c.args, {
    cwd, stdio: "inherit", windowsVerbatimArguments: c.verbatim, env: { ...process.env, ...extraEnv },
  });
  if (r.error) throw new Error(`${cmd}: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")} failed (exit ${r.status})`);
}

function gitDescribe() {
  const r = childProcess.spawnSync("git", ["describe", "--tags", "--always", "--dirty"], { cwd: ROOT, encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim() : "dev";
}

function build(log) {
  const missing = ["go", "npm"].filter((t) => !have(t));
  if (missing.length) {
    throw new Error(`Building PathSight needs ${missing.join(" and ")} on your PATH.\n` +
      "  Go:      https://go.dev/dl/ (1.24 or later)\n" +
      "  Node/npm: https://nodejs.org/ (18 or later)");
  }
  const web = path.join(ROOT, "web");
  if (!fs.existsSync(path.join(web, "node_modules"))) {
    log("Installing UI dependencies (first run only)...\n");
    run("npm", ["ci", "--no-audit", "--no-fund", "--no-update-notifier"], web);
  }
  log("Building the web UI...\n");
  run("npm", ["run", "--silent", "--no-update-notifier", "build"], web);
  log("Building the engine...\n");
  const pkg = "github.com/magnuscloud/pathsight/internal/version";
  const ldflags = `-s -w -X ${pkg}.Version=${gitDescribe()} -X ${pkg}.Date=${new Date().toISOString()}`;
  run("go", ["build", "-trimpath", "-ldflags", ldflags, "-o", BINARY, "./cmd/pathsight"], ROOT, { CGO_ENABLED: "0" });
  log(`Built ${path.relative(ROOT, BINARY)}\n`);
}

function ensureBuilt(log, force = false) {
  if (force || needsBuild()) build(log);
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

/** Parses `ui` arguments. Returns { port, browser, passthrough } or { error }. */
function parseUiArgs(args) {
  const out = { port: DEFAULT_PORT, browser: true, verbose: false, passthrough: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--help" || a === "-h") return { help: true };
    else if (a === "--no-browser" || a === "--no-open") out.browser = false;
    else if (a === "--port") out.port = Number(args[++i]);
    else if (a.startsWith("--port=")) out.port = Number(a.slice(7));
    else if (a === "--demo" || a === "--redact") out.passthrough.push(a);
    else if (a === "--verbose" || a === "-v") out.verbose = true;
    else return { error: `unknown option ${a}` };
  }
  if (!Number.isInteger(out.port) || out.port < 1 || out.port > 65535) return { error: "--port must be between 1 and 65535" };
  return out;
}

function portFree(port) {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once("error", () => resolve(false));
    s.once("listening", () => s.close(() => resolve(true)));
    s.listen(port, "127.0.0.1");
  });
}

function waitForHealthy(url, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve) => {
    const attempt = () => {
      const req = http.get(url + "healthz", (res) => {
        res.resume();
        if (res.statusCode === 200) resolve(true);
        else retry();
      });
      req.on("error", retry);
      req.setTimeout(1000, () => req.destroy());
    };
    const retry = () => (Date.now() > deadline ? resolve(false) : setTimeout(attempt, 250));
    attempt();
  });
}

function inWsl() {
  if (process.platform !== "linux") return false;
  if (process.env.WSL_DISTRO_NAME) return true;
  try { return /microsoft/i.test(fs.readFileSync("/proc/version", "utf8")); } catch { return false; }
}

// Opens the default browser without a shell so the URL is never interpreted.
// Inside WSL it opens the Windows default browser.
function openBrowser(url) {
  let cmd;
  let args;
  if (IS_WINDOWS) [cmd, args] = ["rundll32", ["url.dll,FileProtocolHandler", url]];
  else if (process.platform === "darwin") [cmd, args] = ["open", [url]];
  else if (inWsl()) [cmd, args] = ["powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Start-Process $env:PATHSIGHT_URL"]];
  else [cmd, args] = ["xdg-open", [url]];
  const child = childProcess.spawn(cmd, args, {
    detached: true, stdio: "ignore", windowsHide: true,
    cwd: inWsl() ? "/mnt/c" : undefined,
    env: { ...process.env, PATHSIGHT_URL: url, WSLENV: `PATHSIGHT_URL:${process.env.WSLENV || ""}` },
  });
  child.on("error", () => {});
  child.unref();
}

async function ui(args, log, err) {
  const opts = parseUiArgs(args);
  if (opts.help) { log(USAGE); return 0; }
  if (opts.error) { err(`${opts.error}\nusage: node pathsight.cjs ui [--port ${DEFAULT_PORT}] [--no-browser] [--demo] [--redact] [--verbose]\n`); return 2; }
  if (!(await portFree(opts.port))) { err(`Port ${opts.port} is in use. Pick another with --port, e.g. node pathsight.cjs ui --port ${opts.port + 1}\n`); return 1; }
  ensureBuilt(log);

  const url = `http://127.0.0.1:${opts.port}/`;
  const child = childProcess.spawn(BINARY, ["serve", ...opts.passthrough, "--no-open", "--addr", `127.0.0.1:${opts.port}`, ...(opts.verbose ? ["--verbose"] : [])], { stdio: "inherit" });
  const stop = () => { if (!child.killed) child.kill("SIGTERM"); };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);

  const exited = new Promise((resolve) => child.on("exit", (code) => resolve(code ?? 0)));
  const ready = await Promise.race([waitForHealthy(url, 20000), exited.then(() => false)]);
  if (ready) {
    log(`\nPathSight UI is running${opts.passthrough.includes("--demo") ? " with the demo estate" : ""}:\n\n  ${url}\n\nPress Ctrl+C to stop.\n\n`);
    if (opts.browser) openBrowser(url);
  }
  return exited;
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

async function main(argv) {
  const log = (s) => process.stdout.write(s);
  const err = (s) => process.stderr.write(s);
  const [cmd, ...args] = argv;

  try {
    switch (cmd) {
      case undefined:
      case "help":
      case "-h":
      case "--help":
        log(USAGE);
        return 0;
      case "ui":
        return await ui(args, log, err);
      case "build":
        if (args.includes("--force") || needsBuild()) build(log);
        else log("bin/pathsight is up to date.\n");
        return 0;
      default: {
        // Everything else goes to the engine CLI: login, scan, scans, ...
        ensureBuilt(log);
        const r = childProcess.spawnSync(BINARY, argv, { stdio: "inherit" });
        if (r.error) throw r.error;
        return r.status ?? 1;
      }
    }
  } catch (e) {
    err(`${e.message}\n`);
    return 1;
  }
}

module.exports = { parseUiArgs, needsBuild, newestMtime, npmCommand, DEFAULT_PORT };

if (require.main === module) {
  main(process.argv.slice(2)).then((code) => process.exit(code));
}

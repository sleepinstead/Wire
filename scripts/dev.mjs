import { fork, spawnSync } from "node:child_process";
import { once } from "node:events";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
process.chdir(root);

const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 13)) {
  console.error("Wire needs Node.js 22.13 or newer for built-in SQLite support.");
  process.exit(1);
}

function run(command, args) {
  const result = spawnSync(command, args, { stdio: ["inherit", "pipe", "inherit"] });
  if (result.error) console.error(result.error.message);
  if (result.status !== 0) {
    if (result.stdout?.length) process.stderr.write(result.stdout);
    process.exit(result.status ?? 1);
  }
}

const manifest = readFileSync("frontend/package-lock.json", "utf8");
const stamp = "frontend/node_modules/.wire-installed";
if (!existsSync(stamp) || readFileSync(stamp, "utf8") !== manifest) {
  run("npm", ["--prefix", "frontend", "ci", "--no-audit"]);
  writeFileSync(stamp, manifest);
}
run("npm", ["--prefix", "frontend", "run", "build"]);

const requireFrontend = createRequire(new URL("../frontend/package.json", import.meta.url));
const { preview } = await import(pathToFileURL(requireFrontend.resolve("vite")).href);
let backend;
let web;
let stopping = false;
let running = false;
function stop(code) {
  if (stopping) return;
  stopping = true;
  process.exitCode = code;
  backend?.kill("SIGTERM");
  if (web) void web.close().catch(error => {
    console.error(`Wire shutdown: ${error.message}`);
    process.exitCode = 1;
  });
}
process.on("SIGINT", () => stop(0));
process.on("SIGTERM", () => stop(0));

async function startBackend() {
  backend = fork("backend/server.mjs", {
    env: { ...process.env, WIRE_SERVE_FRONTEND: "0" },
  });
  const exited = once(backend, "exit").then(([code, signal]) => {
    if (running && !stopping) console.error(`Wire backend exited unexpectedly (${signal ?? code}).`);
    stop(code || 1);
    return false;
  });
  const ready = once(backend, "message", { signal: AbortSignal.timeout(10000) })
    .then(([message]) => message?.ready === true);
  return Promise.race([ready, exited]);
}

try {
  web = await preview({ root: "frontend", logLevel: "warn" });
  if (stopping) {
    await web.close();
  } else if (await startBackend() && !stopping) {
    running = true;
    console.log(new URL("monitor", web.resolvedUrls.local[0]).href);
  }
} catch (error) {
  if (!stopping) {
    const message = error.name === "AbortError" ? "The backend did not become ready." : error.message;
    console.error(`Wire startup: ${message}`);
    stop(1);
  }
}

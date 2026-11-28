import { spawn, spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";

const root = fileURLToPath(new URL("../", import.meta.url));
process.chdir(root);

const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 13)) {
  console.error("ITDS needs Node.js 22.13 or newer for built-in SQLite support.");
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
const stamp = "frontend/node_modules/.itds-installed";
if (!existsSync(stamp) || readFileSync(stamp, "utf8") !== manifest) {
  run("npm", ["--prefix", "frontend", "ci", "--no-audit"]);
  writeFileSync(stamp, manifest);
}
run("npm", ["--prefix", "frontend", "run", "build"]);

const children = [
  spawn(process.execPath, ["backend/server.mjs"], {
    stdio: "inherit",
    env: { ...process.env, WIRE_QUIET_STARTUP: "1" },
  }),
  spawn(process.execPath, ["frontend/node_modules/vite/bin/vite.js", "preview", "frontend", "--logLevel", "warn"], {
    stdio: ["ignore", "inherit", "inherit"],
  }),
];
let stopping = false;
function stop(code) {
  if (stopping) return;
  stopping = true;
  process.exitCode = code;
  for (const child of children) child.kill("SIGTERM");
}
for (const child of children) {
  child.on("exit", (code, signal) => {
    if (!stopping) {
      console.error(`Wire process exited unexpectedly (${signal ?? code}).`);
      stop(code || 1);
    }
  });
  child.on("error", (error) => { console.error(error.message); stop(1); });
}
process.on("SIGINT", () => stop(0));
process.on("SIGTERM", () => stop(0));

const preview = "http://127.0.0.1:4173";
const backend = `http://127.0.0.1:${process.env.ITDS_PORT ?? 4174}`;
async function isReady(url) {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(500) });
    await response.body?.cancel();
    return response.ok;
  } catch {
    return false;
  }
}

async function waitForStartup() {
  const deadline = Date.now() + 10000;
  while (!stopping && Date.now() < deadline) {
    if (await isReady(backend + "/api/status") &&
        await isReady(preview + "/api/status") && await isReady(preview + "/monitor")) return true;
    await delay(100);
  }
  return false;
}

const ready = await waitForStartup();
if (!stopping && ready) {
  console.log(preview + "/monitor");
} else if (!stopping) {
  console.error("Wire did not become ready. Check that ports 4173 and 4174 are available.");
  stop(1);
}

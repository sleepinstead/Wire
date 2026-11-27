import { spawn, spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
process.chdir(root);

const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 13)) {
  console.error("ITDS needs Node.js 22.13 or newer for built-in SQLite support.");
  process.exit(1);
}

function run(command, args) {
  const result = spawnSync(command, args, { stdio: "inherit" });
  if (result.error) console.error(result.error.message);
  if (result.status !== 0) process.exit(result.status ?? 1);
}

const manifest = readFileSync("frontend/package-lock.json", "utf8");
const stamp = "frontend/node_modules/.itds-installed";
if (!existsSync(stamp) || readFileSync(stamp, "utf8") !== manifest) {
  run("npm", ["--prefix", "frontend", "ci", "--no-audit"]);
  writeFileSync(stamp, manifest);
}
run("npm", ["--prefix", "frontend", "run", "build"]);

const children = [
  spawn(process.execPath, ["backend/server.mjs"], { stdio: "inherit" }),
  spawn(process.execPath, ["frontend/node_modules/vite/bin/vite.js", "preview", "frontend"], { stdio: "inherit" }),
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

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { extname } from "node:path";
import { pipeline } from "node:stream/promises";

const build = new URL("../frontend/dist/", import.meta.url);
const pages = new Set(["/", "/index.html", "/monitor", "/alerts", "/history", "/settings", "/privacy", "/terms", "/data-handling", "/analysis", "/detection", "/report"]);
const assetName = /^\/assets\/[A-Za-z0-9_.-]+$/;
const assetTypes = {
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};
let frontend;

async function openBuildFile(url) {
  const file = await open(url, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const metadata = await file.stat();
    if (!metadata.isFile()) {
      const error = new Error("Build output is not a regular file.");
      error.code = "ENOENT";
      throw error;
    }
    return { file, length: metadata.size };
  } catch (error) {
    await file.close();
    throw error;
  }
}

async function loadDocument() {
  for (const directory of [build, new URL("assets", build)]) {
    if (!(await lstat(directory)).isDirectory()) throw new Error("The frontend build directory is invalid.");
  }
  const { file } = await openBuildFile(new URL("index.html", build));
  try {
    const html = await file.readFile();
    const scripts = [...html.toString("utf8").matchAll(/<script>([\s\S]*?)<\/script>/g)];
    const hashes = scripts.map(([, source]) => "'sha256-" + createHash("sha256").update(source).digest("base64") + "'");
    const csp = [
      "default-src 'none'", "script-src 'self' " + hashes.join(" "),
      "style-src 'self' 'unsafe-inline'", "font-src 'self'", "img-src 'self' data:",
      "connect-src 'self'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'",
    ].join("; ");
    return { html, csp };
  } finally {
    await file.close();
  }
}

export async function prepareFrontend() {
  frontend ??= await loadDocument();
}

export async function serveFrontend(request, response, pathname) {
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  const headers = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
  };
  if (pages.has(pathname.replace(/\/$/, "") || "/")) {
    await prepareFrontend();
    response.writeHead(200, {
      ...headers,
      "Content-Type": "text/html; charset=utf-8",
      "Content-Length": frontend.html.length,
      "Content-Security-Policy": frontend.csp,
      "Cache-Control": "no-cache",
    });
    response.end(request.method === "HEAD" ? undefined : frontend.html);
    return true;
  }

  const type = assetTypes[extname(pathname)];
  if (!assetName.test(pathname) || !type) return false;
  let asset;
  try {
    asset = await openBuildFile(new URL("." + pathname, build));
  } catch (error) {
    if (["ENOENT", "ELOOP", "ENOTDIR"].includes(error.code)) return false;
    throw error;
  }
  try {
    response.writeHead(200, {
      ...headers,
      "Content-Type": type,
      "Content-Length": asset.length,
      "Cache-Control": "public, max-age=31536000, immutable",
    });
    if (request.method === "HEAD") response.end();
    else await pipeline(asset.file.createReadStream({ autoClose: false }), response);
    return true;
  } finally {
    await asset.file.close();
  }
}

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

test("the production server serves only built pages and supported assets", async t => {
  const root = await mkdtemp(join(tmpdir(), "wire-frontend-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const backend = join(root, "backend");
  const build = join(root, "frontend", "dist");
  const assets = join(build, "assets");
  await mkdir(backend);
  await mkdir(assets, { recursive: true });
  await copyFile(new URL("../backend/frontend.mjs", import.meta.url), join(backend, "frontend.mjs"));
  const bootstrap = 'document.documentElement.dataset.theme = "dark";';
  const html = `<!doctype html><script>${bootstrap}</script><div id="root"></div>`;
  await writeFile(join(build, "index.html"), html);
  await writeFile(join(assets, "app-bundle.js"), "export {};");
  await writeFile(join(assets, "app-bundle.js.map"), "{}");
  await symlink("app-bundle.js", join(assets, "linked.js"));

  const { prepareFrontend, serveFrontend } = await import(pathToFileURL(join(backend, "frontend.mjs")).href);
  await prepareFrontend();
  const server = createServer(async (request, response) => {
    try {
      if (!await serveFrontend(request, response, new URL(request.url, "http://127.0.0.1").pathname)) {
        response.writeHead(404).end();
      }
    } catch (error) {
      response.writeHead(500).end();
      console.error(error);
    }
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;

  const digest = createHash("sha256").update(bootstrap).digest("base64");
  for (const path of ["/", "/monitor", "/history?report=1", "/settings", "/privacy", "/terms", "/data-handling"]) {
    const response = await fetch(url + path);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-cache");
    assert.ok(response.headers.get("content-security-policy").includes(digest));
    assert.equal(await response.text(), html);
  }

  const asset = await fetch(url + "/assets/app-bundle.js");
  assert.equal(asset.status, 200);
  assert.equal(asset.headers.get("x-content-type-options"), "nosniff");
  assert.match(asset.headers.get("cache-control"), /immutable/);
  assert.equal(await asset.text(), "export {};");

  const head = await fetch(url + "/assets/app-bundle.js", { method: "HEAD" });
  assert.equal(head.status, 200);
  assert.equal(Number(head.headers.get("content-length")), "export {};".length);
  assert.equal(await head.text(), "");

  for (const path of ["/api", "/data/database.sqlite", "/assets/app-bundle.js.map", "/assets/linked.js", "/unknown"]) {
    const response = await fetch(url + path);
    assert.equal(response.status, 404);
    await response.text();
  }
});

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { closeSync, constants, openSync, writeSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { Monitor } from "../backend/monitor.mjs";
import { Storage } from "../backend/storage.mjs";
import { failedSshSource, sshDetector } from "../backend/ssh-auth.mjs";

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), "wire-monitor-test-"));
  const pipe = join(directory, "capture.pipe");
  const storage = new Storage(":memory:");
  const monitor = new Monitor(storage, pipe);
  t.after(async () => {
    try { await monitor.serial(() => monitor.stop()); }
    finally {
      storage.db.close();
      await rm(directory, { recursive: true, force: true });
    }
  });
  return { monitor, pipe, storage };
}

async function until(predicate) {
  const deadline = performance.now() + 3000;
  while (!predicate()) {
    if (performance.now() >= deadline) assert.fail("The monitor did not reach the expected state.");
    await delay(20);
  }
}

function tcpRecord() {
  return `${(Date.now() / 1000).toFixed(6)} IP (tos 0x0, ttl 64, id 1, offset 0, flags [DF], proto TCP (6), length 89)\n    192.0.2.5.55612 > 198.51.100.4.443: Flags [P.], seq 1:38, ack 1, win 6379, length 37`;
}

test("live capture reports readiness, parses complete records, and reconnects", async t => {
  const { monitor, pipe, storage } = await fixture(t);
  const session = await monitor.serial(() => monitor.start("live"));
  assert.equal(session.connected, false);
  const writer = openSync(pipe, constants.O_WRONLY | constants.O_NONBLOCK);
  try {
    await until(() => monitor.status().connected);
    const line = tcpRecord();
    writeSync(writer, line.slice(0, 50));
    await monitor.serial(() => monitor.poll(monitor.current));
    assert.equal(monitor.recent(session.id).length, 0);
    writeSync(writer, line.slice(50) + "\n");
    await until(() => monitor.recent(session.id).length === 1);
    assert.equal(storage.summary(session.id, "all", []).packets, 1);
    assert.equal(monitor.recent(session.id)[0].bytes, 89);

    const timestamp = (Date.now() / 1000).toFixed(6);
    writeSync(writer, [
      timestamp + " IP (tos 0x0, ttl 64, id 2, offset 0, flags [none], proto UDP (17), length 48)",
      "    192.0.2.5.51234 > 198.51.100.4.53: domain [length 20]",
      timestamp + " IP6 (hlim 64, next-header ICMPv6 (58) payload length: 16) 2001:db8::4 > fe80::4: ICMP6, echo request, length 16",
      "",
    ].join("\n"));
    await until(() => monitor.recent(session.id).length === 3);
    assert.deepEqual(monitor.recent(session.id).slice(0, 2).map(({ protocol, port, bytes }) => [protocol, port, bytes]), [
      ["ICMPv6", null, 56],
      ["UDP", 53, 48],
    ]);
    assert.equal(storage.summary(session.id, "all", []).packets, 3);
  } finally {
    closeSync(writer);
  }
  await until(() => !monitor.status().connected);
  assert.match(monitor.status().error, /reconnect/);
  const reconnected = openSync(pipe, constants.O_WRONLY | constants.O_NONBLOCK);
  try {
    await until(() => monitor.status().connected);
    assert.equal(monitor.status().error, null);
  } finally {
    closeSync(reconnected);
  }
  await monitor.serial(() => monitor.stop());
  assert.equal(monitor.status().id, null);
  assert.ok(storage.session(session.id).ended);
});

test("live framing discards an overlong record through its newline", async t => {
  const { monitor, pipe, storage } = await fixture(t);
  const session = await monitor.serial(() => monitor.start("live"));
  const writer = openSync(pipe, constants.O_WRONLY | constants.O_NONBLOCK);
  try {
    for (const chunk of [" ".repeat(4096), " ", "discard the overlong record\n", tcpRecord() + "\n"]) {
      writeSync(writer, chunk);
      await monitor.serial(() => monitor.poll(monitor.current));
    }
    assert.equal(storage.summary(session.id, "all", []).packets, 1);
  } finally {
    closeSync(writer);
  }
});

test("SSH detection uses failed OpenSSH logins, source IPs and a 60-second window", () => {
  const source = "2001:db8::15";
  assert.equal(failedSshSource("Failed password for invalid user sample from 192.0.2.15 port 54421 ssh2"), "192.0.2.15");
  assert.equal(failedSshSource("Failed keyboard-interactive/pam for sample from 2001:db8::15 port 54421 ssh2 [preauth]"), source);
  assert.equal(failedSshSource("Failed password for sample from <private> port 54421 ssh2"), null);
  assert.equal(failedSshSource("Accepted password for sample from 192.0.2.15 port 54421 ssh2"), null);
  assert.equal(failedSshSource("pam_unix(sshd:auth): authentication failure; rhost=192.0.2.15"), null);
  const observe = sshDetector();
  for (const time of [1, 2, 3, 4, 61]) assert.equal(observe(source, time), null);
  assert.equal(observe("192.0.2.15", 61), null);
  assert.deepEqual(observe(source, 61), [61, "ssh", source, 5, 5]);
  assert.equal(observe(source, 62), null);
  for (let i = 0; i < 4; i++) assert.equal(observe(source, 122), null);
  assert.deepEqual(observe(source, 122), [122, "ssh", source, 5, 5]);
});

test("Demo records and exports the SSH alert without adding packet traffic for the failures", async t => {
  const { monitor, storage } = await fixture(t);
  const session = await monitor.serial(() => monitor.start("demo"));
  await monitor.serial(async () => {
    const current = monitor.current;
    current.demo.remaining = ["ssh"];
    current.demo.nextAt = 0;
    await monitor.poll(current);
  });
  await monitor.serial(() => monitor.stop());
  const report = storage.summary(session.id, "all", []);
  const finding = report.alerts.find(alert => alert.rule === "ssh");
  assert.equal(finding.mode, "demo");
  assert.equal(finding.severity, "high");
  assert.equal(finding.window, 60);
  assert.equal(finding.observed, 5);
  assert.ok(report.packets < 5);
  assert.match([...storage.export(session.id, report.session)].join(""), /,ssh,192\.0\.2\.35,5,5,85\r\n/);
});

test("ping alerts count only echo requests for each source in the rolling window", () => {
  const ipv4 = (time, source, message = "ICMP echo request") => [
    "capture\t" + time + " IP (tos 0x0, ttl 64, id 1, offset 0, flags [none], proto ICMP (1), length 84)",
    "capture\t    " + source + " > 192.0.2.20: " + message + ", id 1, seq 1, length 64",
  ].join("\n");
  const ipv6 = "capture\t121.000000 IP6 (hlim 64, next-header ICMPv6 (58) payload length: 16) " +
    "2001:db8::4 > 2001:db8::20: [icmp6 sum ok] ICMP6, echo request, length 16";
  const input = [
    "config\t12\t30\t100",
    ...Array(11).fill(ipv4("100.000000", "192.0.2.1")),
    ipv4("100.000000", "192.0.2.2"),
    ipv4("100.000000", "192.0.2.1", "ICMP echo reply"),
    ipv4("100.000000", "192.0.2.1", "ICMP time exceeded, quoted: ICMP echo request"),
    ...Array(13).fill(ipv4("110.000000", "192.0.2.1")),
    ...Array(12).fill(ipv6),
    "scenario\techo\t132",
    "flush",
    "",
  ].join("\n");
  const script = fileURLToPath(new URL("../backend/analyze.sh", import.meta.url));
  const output = execFileSync("/bin/bash", [script], { input, encoding: "utf8" });
  assert.deepEqual(output.split("\n").filter(line => line.startsWith("alert\t")), [
    "alert\t110.000000\techo\t192.0.2.1\t12\t12",
    "alert\t121.000000\techo\t2001:db8::4\t12\t12",
    "alert\t132.000000\techo\t192.0.2.34\t12\t12",
  ]);
});

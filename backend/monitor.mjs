import { randomInt } from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, unlinkSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { ApiError, demoPaceIntervals, now } from "./storage.mjs";
import { followSshLog, sshDetector, sshRule } from "./ssh-auth.mjs";

const maxLineLength = 4096;
const demoRules = ["ports", "syn", "spike", "echo", sshRule.key];
function demoGap(pace) {
  const [min, max] = demoPaceIntervals[pace];
  return randomInt(min, max + 1);
}
const analyzer = fileURLToPath(new URL("./analyze.sh", import.meta.url));

function removePipe(path) {
  const file = lstatSync(path, { throwIfNoEntry: false });
  if (!file) return;
  if (!file.isFIFO()) throw new Error("The capture pipe path is occupied by a regular file.");
  unlinkSync(path);
}

function readPacketLines(session, count) {
  const lines = (session.leftover + session.buffer.toString("latin1", 0, count)).split("\n");
  const trailing = lines.pop();
  if (session.discardingLine && lines.length) {
    lines.shift();
    session.discardingLine = false;
  }
  session.discardingLine ||= trailing.length > maxLineLength;
  session.leftover = session.discardingLine ? "" : trailing;
  return lines.filter(line => line.length <= maxLineLength);
}

class Analyzer {
  constructor(onError) {
    this.child = spawn("/bin/bash", [analyzer], { stdio: ["pipe", "pipe", "inherit"] });
    this.pending = null;
    this.error = null;
    this.reader = createInterface({ input: this.child.stdout });
    this.reader.on("line", line => {
      if (!this.pending) return;
      if (line === "done") {
        const { resolve, lines } = this.pending;
        this.pending = null;
        resolve(lines);
      } else {
        this.pending.lines.push(line);
      }
    });
    const fail = error => {
      if (this.error) return;
      this.error = error;
      this.pending?.reject(error);
      this.pending = null;
      onError(error);
    };
    this.child.on("error", fail);
    this.child.stdin.on("error", fail);
    this.closed = new Promise(resolve => {
      this.child.once("close", () => {
        this.reader.close();
        if (!this.stopping) fail(new Error("The Bash analyzer exited unexpectedly."));
        resolve();
      });
    });
  }

  async send(commands) {
    if (this.error) throw this.error;
    const timeout = setTimeout(() => this.child.kill("SIGKILL"), 3000);
    try {
      return await new Promise((resolve, reject) => {
        this.pending = { resolve, reject, lines: [] };
        this.child.stdin.write(commands.join("\n") + "\nflush\n");
      });
    } finally {
      clearTimeout(timeout);
    }
  }

  async stop() {
    this.stopping = true;
    this.child.stdin.end();
    const timeout = setTimeout(() => this.child.kill("SIGKILL"), 1000);
    try { await this.closed; }
    finally { clearTimeout(timeout); }
  }
}

export class Monitor {
  constructor(storage, pipe) {
    this.storage = storage;
    this.pipe = pipe;
    this.current = null;
    this.queue = Promise.resolve();
  }

  serial(task) {
    const result = this.queue.then(task);
    this.queue = result.catch(() => {});
    return result;
  }

  status() {
    const session = this.current;
    return {
      id: session?.id ?? null,
      mode: session?.mode ?? null,
      connected: session?.connected ?? false,
      error: session?.error ?? null,
      sshLog: session?.sshLog ?? null,
    };
  }

  recent(id) {
    return this.current?.id === id ? this.current.recent : [];
  }

  async start(mode) {
    if (this.current) throw new ApiError(409, "Stop the current session first.");
    const config = this.storage.settings();
    const session = {
      id: null, mode, connected: false, error: null, failed: false,
      recent: [], fd: null, leftover: "", discardingLine: false, buffer: Buffer.alloc(65536),
      demo: mode === "demo" ? { nextAt: performance.now() + demoGap(config.demoPace), pace: config.demoPace, remaining: [], last: null } : null,
    };
    let pipeCreated = false;
    const detectSsh = sshDetector();
    session.sshAlerts = [];
    session.sshFailure = (source, time = now()) => {
      const finding = detectSsh(source, time);
      if (finding && session.sshAlerts.length < 4096) session.sshAlerts.push(finding);
    };
    try {
      if (mode === "live") {
        removePipe(this.pipe);
        execFileSync("/usr/bin/mkfifo", ["-m", "600", this.pipe]);
        pipeCreated = true;
        session.fd = openSync(this.pipe, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
        if (!fstatSync(session.fd).isFIFO()) throw new Error("The capture stream is not a FIFO.");
      }
      session.worker = new Analyzer(error => this.fail(session, error));
      const records = await session.worker.send([this.settingsCommand(config), `tick\t${now()}\tlive`]);
      if (records.length) throw new Error("Unexpected analyzer startup output.");
      session.id = this.storage.start(mode, config.retention);
      this.current = session;
      session.connected = mode === "demo";
      if (mode === "live") {
        session.sshLog = "connecting";
        session.sshReader = followSshLog(session.sshFailure, status => { session.sshLog = status; });
      }
      this.schedule(session, 0);
      return this.status();
    } catch (error) {
      try { await session.worker?.stop(); }
      finally {
        if (session.fd !== null) closeSync(session.fd);
        if (pipeCreated) removePipe(this.pipe);
      }
      if (error instanceof ApiError) throw error;
      console.error("Monitor start failed:", error.message);
      throw new ApiError(500, mode === "live" ? "Could not start live packet capture." : "Could not start the Bash analyzer.");
    }
  }

  settingsCommand(config) {
    return `config\t${config.ports}\t${config.syn}\t${config.spike}`;
  }

  fail(session, error) {
    console.error("Analyzer failure:", error.message);
    session.failed = true;
    session.connected = false;
    session.error = "The analyzer stopped. Stop this session and start a new one.";
  }

  schedule(session, delay) {
    session.timer = setTimeout(() => {
      void this.serial(async () => {
        if (this.current !== session || session.failed) return;
        try {
          const bytes = await this.poll(session);
          const nextDelay = session.mode === "demo" ? 1000 : bytes === session.buffer.length ? 0 : 200;
          this.schedule(session, nextDelay);
        } catch (error) {
          this.fail(session, error);
        }
      });
    }, delay);
  }

  async poll(session, generateDemo = true) {
    const commands = [];
    let count;
    if (session.mode === "live") {
      try {
        count = readSync(session.fd, session.buffer);
      } catch (error) {
        if (error.code !== "EAGAIN" && error.code !== "EWOULDBLOCK") throw error;
      }
      // A nonblocking FIFO returns EOF with no writer and EAGAIN with an idle writer.
      if (count !== 0) {
        session.connected = true;
        session.error = null;
      }
      if (count > 0) {
        for (const line of readPacketLines(session, count)) commands.push("capture\t" + line);
      } else if (count === 0 && session.connected) {
        session.connected = false;
        commands.push("capture-reset");
        session.leftover = "";
        session.discardingLine = false;
        session.error = "The Terminal capture ended. Rerun the command to reconnect, or stop monitoring.";
      }
    }
    const time = now();
    commands.push(`tick\t${time}\t${generateDemo ? session.mode : "live"}`);
    const demo = session.demo;
    if (generateDemo && demo && performance.now() >= demo.nextAt) {
      if (!demo.remaining.length) demo.remaining = [...demoRules];
      const choices = demo.remaining.filter(rule => rule !== demo.last);
      const next = choices[randomInt(choices.length)];
      demo.remaining.splice(demo.remaining.indexOf(next), 1);
      demo.last = next;
      demo.nextAt = performance.now() + demoGap(demo.pace);
      if (next === sshRule.key) {
        for (let i = 0; i < sshRule.threshold; i++) session.sshFailure("192.0.2.35", time);
      } else {
        commands.push(`scenario\t${next}\t${time}`);
      }
    }
    await this.process(session, commands);
    return count ?? 0;
  }

  async process(session, commands) {
    const traffic = [];
    const alerts = [];
    const recent = [];
    for (const line of await session.worker.send(commands)) {
      const [kind, ts, a, b, c, d, e] = line.split("\t");
      if (kind === "traffic") traffic.push([Number(ts), a, b, Number(c), Number(d)]);
      if (kind === "alert") alerts.push([Number(ts), a, b, Number(c), Number(d)]);
      if (kind === "packet") recent.push({
        ts: Number(ts), source: a, destination: b, protocol: c, port: d === "-" ? null : Number(d), bytes: Number(e),
      });
    }
    alerts.push(...session.sshAlerts.splice(0));
    this.storage.writeBatch(session.id, traffic, alerts);
    if (recent.length) session.recent = [...recent.reverse(), ...session.recent].slice(0, 40);
  }

  async updateSettings(config) {
    this.storage.saveSettings(config);
    const session = this.current;
    if (session && !session.failed) {
      if (session.demo && session.demo.pace !== config.demoPace) {
        session.demo.pace = config.demoPace;
        session.demo.nextAt = performance.now() + demoGap(config.demoPace);
      }
      try { await this.process(session, [this.settingsCommand(config)]); }
      catch (error) { this.fail(session, error); }
    }
    return config;
  }

  async stop() {
    const session = this.current;
    if (!session) return this.status();
    clearTimeout(session.timer);
    try {
      await session.sshReader?.stop();
      if (session.mode === "live" && !session.failed) {
        // Drain bounded input already waiting in the pipe before closing the session.
        for (let i = 0; i < 8; i++) {
          const received = await this.poll(session, false);
          if (!received) break;
        }
      }
    } catch (error) {
      this.fail(session, error);
    } finally {
      try {
        await session.worker.stop();
        this.storage.finish(session.id);
      } finally {
        if (session.fd !== null) closeSync(session.fd);
        this.current = null;
        if (session.mode === "live") removePipe(this.pipe);
      }
    }
    return this.status();
  }
}

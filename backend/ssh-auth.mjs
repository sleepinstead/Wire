import { spawn } from "node:child_process";
import { isIP } from "node:net";
import { createInterface } from "node:readline";

export const sshRule = { key: "ssh", threshold: 5, window: 60 };

export function failedSshSource(message) {
  if (typeof message !== "string" || message.length > 4096) return null;
  // PAM can log the same attempt separately. Count only OpenSSH’s failure record.
  const match = /^Failed (?:password|keyboard-interactive(?:\/pam)?) for [^\r\n]+ from (\S+) port \d+ ssh2(?:\s|$)/.exec(message);
  return match && isIP(match[1]) ? match[1] : null;
}

export function sshDetector() {
  const sources = new Map();
  let sweepAt = 0;
  return (source, time) => {
    const { key, threshold, window } = sshRule;
    if (time >= sweepAt) {
      for (const [address, state] of sources) {
        if (state.attempts.at(-1) <= time - window) sources.delete(address);
      }
      sweepAt = time + window;
    }
    let state = sources.get(source);
    if (!state) {
      if (sources.size === 4096) sources.delete(sources.keys().next().value);
      state = { attempts: [], alertedAt: -Infinity };
      sources.set(source, state);
    }
    const attempts = state.attempts.filter(at => at > time - window);
    attempts.push(time);
    state.attempts = attempts.slice(-threshold);
    if (attempts.length < threshold || time - state.alertedAt < window) return null;
    state.alertedAt = time;
    return [time, key, source, attempts.length, threshold];
  };
}

export function followSshLog(onFailure, setStatus) {
  const platform = process.platform;
  const command = platform === "linux"
    ? ["journalctl", "--system", "--follow", "--lines=0", "--output=json", "--no-pager", "_COMM=sshd", "_COMM=sshd-session"]
    : platform === "darwin"
      ? ["/usr/bin/log", "stream", "--style", "ndjson", "--level", "info", "--predicate", 'process == "sshd" OR process == "sshd-session"']
      : null;
  if (!command) {
    setStatus("unavailable");
    return null;
  }
  let stopping = false;
  const [file, ...args] = command;
  const child = spawn(file, args, { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, LC_ALL: "C" } });
  const records = createInterface({ input: child.stdout });
  const diagnostics = createInterface({ input: child.stderr });
  child.on("spawn", () => { if (!stopping) setStatus("listening"); });
  child.on("error", () => { if (!stopping) setStatus("unavailable"); });
  diagnostics.on("line", line => {
    if (!stopping && /permission|denied|no journal files/i.test(line)) setStatus("unavailable");
  });
  records.on("line", line => {
    if (line.length > 16384) return;
    let record;
    try { record = JSON.parse(line); } catch { return; }
    const message = platform === "linux" ? record?.MESSAGE : record?.eventMessage;
    const source = failedSshSource(message);
    if (source) onFailure(source);
    else if (!stopping && platform === "darwin" && /^Failed .* from <private>/.test(message ?? "")) {
      setStatus("redacted");
    }
  });
  const closed = new Promise(resolve => child.once("close", () => {
    records.close();
    diagnostics.close();
    if (!stopping) setStatus("unavailable");
    resolve();
  }));
  return {
    async stop() {
      stopping = true;
      child.kill();
      const timeout = setTimeout(() => child.kill("SIGKILL"), 1000);
      try { await closed; } finally { clearTimeout(timeout); }
    },
  };
}

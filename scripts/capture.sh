#!/bin/bash
set -euo pipefail
project_dir="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
pipe="$project_dir/backend/capture.pipe"

if [[ ! -p "$pipe" ]]; then
  printf '%s\n' 'Start Live capture in Wire first.' >&2
  exit 1
fi
if ! command -v node >/dev/null; then
  printf '%s\n' 'Node.js is required to connect capture. Open Terminal with the Node version used to start Wire.' >&2
  exit 1
fi

if ! tcpdump_bin="$(type -P tcpdump)"; then
  printf '%s\n' 'tcpdump is required for Live Capture. On Ubuntu, run sudo apt install tcpdump.' >&2
  exit 1
fi
if ! sudo_bin="$(type -P sudo)"; then
  printf '%s\n' 'sudo is required to start tcpdump.' >&2
  exit 1
fi

default_interface() {
  case "$OSTYPE" in
    darwin*)
      (/sbin/route -n get "$@" default 2>/dev/null || true) |
        awk '$1 == "interface:" && !found { print $2; found = 1 }'
      ;;
    linux*)
      (ip "$@" route show default 2>/dev/null || true) |
        awk '!found { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); found = 1; break } }'
      ;;
  esac
}

if [[ $# -gt 1 ]]; then
  printf '%s\n' 'Usage: bash scripts/capture.sh [interface]' >&2
  exit 1
fi
interface="${1:-}"
if [[ -z "$interface" ]]; then
  if [[ "$OSTYPE" == linux* ]]; then
    interface="$(default_interface -4)"
    [[ -n "$interface" ]] || interface="$(default_interface -6)"
  else
    interface="$(default_interface)"
    [[ -n "$interface" ]] || interface="$(default_interface -inet6)"
  fi
fi
if [[ ! "$interface" =~ ^[a-zA-Z][a-zA-Z0-9._-]{0,31}$ ]]; then
  printf '%s\n' 'No valid network interface selected. Run tcpdump -D and pass an interface name to scripts/capture.sh.' >&2
  exit 1
fi

# Prompt before opening the pipe. Only tcpdump runs with elevated privileges.
# The unprivileged relay opens the existing FIFO without creating or following a path.
"$sudo_bin" -v
export LC_ALL=C
exec node --input-type=module - "$pipe" "$sudo_bin" \
  "$tcpdump_bin" --immediate-mode -p -nn -K -v -l -tt -s 128 -i "$interface" 'ip or ip6' <<'NODE'
import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { setTimeout as wait } from "node:timers/promises";

let output;
let capture;
let exited;
let watch;
const [, , pipe, sudo, ...command] = process.argv;
const stop = () => capture?.kill();
try {
  try {
    output = await open(pipe, constants.O_WRONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  } catch (error) {
    if (["ENOENT", "ENXIO", "ELOOP"].includes(error.code)) {
      throw new Error("Wire isn’t waiting for this capture. Start Live capture and run the command again.");
    }
    throw error;
  }
  const file = await output.stat();
  if (!file.isFIFO() || file.uid !== process.getuid() || (file.mode & 0o077) !== 0) {
    throw new Error("Wire’s capture path isn’t a private named pipe.");
  }

  capture = spawn(sudo, ["-n", ...command],
    { stdio: ["ignore", "pipe", "inherit"] });
  exited = new Promise(resolve => capture.once("close", resolve));
  capture.once("error", error => capture.stdout.destroy(error));
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  watch = setInterval(async () => {
    try {
      const path = await lstat(pipe);
      if (!path.isFIFO() || path.dev !== file.dev || path.ino !== file.ino) stop();
    } catch {
      stop();
    }
  }, 500);
  for await (const chunk of capture.stdout) {
    let offset = 0;
    while (offset < chunk.length) {
      try {
        const { bytesWritten } = await output.write(chunk, offset, chunk.length - offset, null);
        offset += bytesWritten;
      } catch (error) {
        if (error.code !== "EAGAIN" && error.code !== "EWOULDBLOCK") throw error;
        await wait(20);
      }
    }
  }
  const code = await exited;
  process.exitCode = code ?? 0;
} catch (error) {
  if (error.code !== "EPIPE") {
    console.error(error.message);
    process.exitCode = 1;
  }
} finally {
  clearInterval(watch);
  if (capture?.exitCode === null && capture.signalCode === null) {
    stop();
    await exited;
  }
  await output?.close();
}
NODE

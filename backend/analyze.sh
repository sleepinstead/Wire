#!/bin/bash
# Keep one awk process alive for the session so detection windows survive each batch.
set -euo pipefail
export LC_ALL=C
awk_bin="$(command -v awk)"
awk_args=()
version="$("$awk_bin" -W version </dev/null 2>&1 || true)"
if [[ "$version" == *"mawk "* ]]; then
  # Wire sends short batches over a pipe that stays open for the full session.
  awk_args=(-W interactive)
fi
exec "$awk_bin" ${awk_args[@]+"${awk_args[@]}"} -f "${BASH_SOURCE[0]%/*}/analyze.awk"

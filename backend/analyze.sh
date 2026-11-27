#!/bin/bash
# Keep one awk process alive for the session so detection windows survive each batch.
set -euo pipefail
export LC_ALL=C
exec /usr/bin/awk -f "${BASH_SOURCE[0]%/*}/analyze.awk"

#!/usr/bin/env bash
# Build (unprivileged) and run (sudo -n) the block-race experiment.
# Usage: hack/network-block-experiments/block-race/run.sh [race|tools] [extra harness flags, e.g. -iters 50]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
mode="${1:-race}"; shift || true
mkdir -p "$here/bin"
gcc -O2 -Wall -Wextra -o "$here/bin/client" "$here/../client/client.c"
(cd "$repo" && go build -tags block_race -o "$here/bin/harness" ./hack/network-block-experiments/block-race/harness)
out="$here/out/$mode-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
{ uname -r; nproc; grep -m1 'model name' /proc/cpuinfo; curl --version | head -1; bash --version | head -1; git -C "$repo" rev-parse HEAD; } > "$out/env.txt" 2>&1 || true # head can SIGPIPE its producer under pipefail
if ! sudo -n true 2>/dev/null; then
  echo "passwordless sudo not available; run manually as root:" >&2
  echo "  sudo $here/bin/harness -mode $mode -client $here/bin/client -out $out $*" >&2
  exit 1
fi
sudo -n "$here/bin/harness" -mode "$mode" -client "$here/bin/client" -out "$out" "$@"
echo "results: $out"

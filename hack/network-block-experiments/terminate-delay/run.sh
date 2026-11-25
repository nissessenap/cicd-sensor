#!/usr/bin/env bash
# Build (unprivileged) and run (sudo -n) the terminate race over a delayed
# veth link, once per delay. Runs sequentially.
# Usage: hack/network-block-experiments/terminate-delay/run.sh "0 1 10 50" [extra harness flags]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
delays="${1:-0 1 10 50}"; shift || true
mkdir -p "$here/bin"
gcc -O2 -Wall -Wextra -o "$here/bin/client" "$here/../client/client.c"
(cd "$repo" && go build -tags terminate_race -o "$here/bin/harness" ./hack/network-block-experiments/terminate-delay/harness)
stamp="$(date +%Y%m%d-%H%M%S)"
if ! sudo -n true 2>/dev/null; then
  echo "passwordless sudo not available; run manually as root, once per delay:" >&2
  for d in $delays; do
    echo "  sudo $here/bin/harness -client $here/bin/client -out $here/out/delay-$stamp/${d}ms -delay-ms $d $*" >&2
  done
  exit 1
fi
for d in $delays; do
  out="$here/out/delay-$stamp/${d}ms"
  mkdir -p "$out"
  { uname -r; nproc; grep -m1 'model name' /proc/cpuinfo; git -C "$repo" rev-parse HEAD; } > "$out/env.txt" 2>&1
  sudo -n "$here/bin/harness" -client "$here/bin/client" -out "$out" -delay-ms "$d" "$@"
done
echo "results: $here/out/delay-$stamp"

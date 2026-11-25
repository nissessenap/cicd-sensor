#!/usr/bin/env bash
# Build (unprivileged) and run (sudo -n) the dns-race experiment.
# Usage: hack/network-block-experiments/dns-race/run.sh [extra harness flags, e.g. -iters 50]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
mkdir -p "$here/bin"
gcc -O2 -Wall -Wextra -o "$here/bin/client" "$here/client/client.c"
# Standalone BPF object; only reads the repo's vendored headers.
clang -O2 -g -Wall -Werror -mcpu=v3 -target bpf -D__TARGET_ARCH_x86 \
  -I "$repo/internal/agent/bpf/include/libbpf" -I "$repo/internal/agent/bpf/include/vmlinux" \
  -c "$here/bpf/dnsrace.bpf.c" -o "$here/bin/dnsrace.bpf.o"
(cd "$repo" && go build -tags dns_race -o "$here/bin/harness" ./hack/network-block-experiments/dns-race/harness)
out="$here/out/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
{ uname -r; nproc; grep -m1 'model name' /proc/cpuinfo; curl --version | head -1; python3 --version; go version; ldd --version | head -1; git -C "$repo" rev-parse HEAD; } > "$out/env.txt" 2>&1 || true # head can SIGPIPE its producer under pipefail
if ! sudo -n true 2>/dev/null; then
  echo "passwordless sudo not available; run manually as root:" >&2
  echo "  sudo $here/bin/harness -client $here/bin/client -bpf $here/bin/dnsrace.bpf.o -out $out $*" >&2
  exit 1
fi
sudo -n "$here/bin/harness" -client "$here/bin/client" -bpf "$here/bin/dnsrace.bpf.o" -out "$out" "$@"
echo "results: $out/summary.md"

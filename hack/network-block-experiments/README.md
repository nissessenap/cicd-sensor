# Network block experiments

Measurement harnesses for the network `block` spike. They are not part of the
product: every Go file here sits behind a build tag (`terminate_race`,
`block_race`, `dns_race`), so `go build ./...`, `go vet ./...` and `make check`
never compile them. Each harness wires the Agent's kernel pipeline (or, for
`dns-race`, a standalone BPF object) in-process against one throwaway cgroup
and writes `summary.md` plus raw CSV / JSON under `<experiment>/out/`.

`terminate-race` and `terminate-delay` measure the existing `terminate` action.
`block-race` measures `block`. `dns-race` measures neither action; it times a
DNS-driven allowlist built from its own BPF programs.

## Experiments

Run from anywhere; each script resolves the repository root itself. Extra
arguments are passed to the harness (`-iters N`, `-variants a,b`, ...; see the
`flag` block in each `harness/main.go`).

| Experiment | Question it answers | Command | Rough runtime (defaults) |
| --- | --- | --- | --- |
| `terminate-race` | How much data does a process get out between a `network_connect` that matches a `terminate` rule and the SIGKILL landing? | `terminate-race/run.sh` | ~10 min |
| `block-race` (race) | Does anything reach the listener when the same clients hit a `block` rule, idle, under CPU load, and with a sibling flooding the job's event stream? | `block-race/run.sh race` | ~25 min |
| `block-race` (tools) | What do common tools (curl, wget, pip, npm, go, git, ...) do when `connect()` returns `EPERM`: fail fast, retry, hang? | `block-race/run.sh tools` | ~5 min |
| `terminate-delay` | How does the `terminate` race change when the destination is behind a link with added latency? | `terminate-delay/run.sh "0 1 10 50"` (one-way delays in ms) | ~15 min per delay |
| `dns-race` | If allowed IPs are learned from DNS answers seen in BPF and inserted from userspace, how often does the client's `connect()` win the race against the insert? | `dns-race/run.sh` | ~5 min |

## Requirements

- Linux with cgroup v2 mounted at `/sys/fs/cgroup`, and a kernel that can load
  the Agent's BPF programs.
- Root through passwordless `sudo`. The scripts build unprivileged and run only
  the harness with `sudo -n`; without it they print the command to run by hand.
- Go and `gcc` for every experiment; `clang` with the BPF target for `dns-race`.
- `ip`, plus `tc` with the `netem` qdisc, for `terminate-delay`; `ip` for
  `block-race tools`.
- Optional clients (`curl`, `bash`, `python3`, `wget`, `npm`, `git`, ...): a
  variant whose tool is missing is skipped or fails its warm-up.

## What they do to the host

- Create one cgroup named `cicd-sensor-*-race-<pid>` under
  `/sys/fs/cgroup`, load BPF programs and attach them, and remove both on exit.
  Nothing is pinned in bpffs. A leftover cgroup from a crashed run is removed by
  the next run of the same experiment.
- Traffic stays on loopback (`127.0.0.0/8`) or on TEST-NET-1 (`192.0.2.0/24`)
  inside network namespaces that have no route to anywhere else.
- `terminate-delay` creates two anonymous network namespaces joined by a veth
  pair; `block-race tools` creates one empty anonymous namespace. They have no
  name, so `ip netns list` does not show them, and they vanish with the process.
- `terminate-delay` with a non-zero delay makes the kernel autoload the
  `sch_netem` module, which stays loaded until reboot or `rmmod sch_netem`.
- `dns-race` binds a fake DNS server on `127.77.53.1:53` and bind-mounts a
  private `resolv.conf` / `nsswitch.conf` inside per-client mount namespaces;
  the host resolver configuration is not changed.
- Rules match only the harness's own listener address and ports. Clients spawn
  with a parent-death signal, so killing the harness kills them too.

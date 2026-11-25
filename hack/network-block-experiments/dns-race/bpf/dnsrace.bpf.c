// dns-race experiment BPF. Local experiment only; observe-only.
// Both programs always return 1 (allow) and are attached to one throwaway
// test cgroup, never to the cgroup root.
#include "vmlinux.h"
#include "bpf_helpers.h"
#include "bpf_endian.h"

char LICENSE[] SEC("license") = "GPL";

#define ETH_P_IP 0x0800
#define PAYLOAD_MAX 512
#define KIND_DNS 1
#define KIND_NOISE 2

volatile const __u16 dns_port_a = 0; // fake DNS server, unprivileged port
volatile const __u16 dns_port_b = 0; // fake DNS server, port 53 on a private loopback IP
volatile const __u16 noise_port = 0; // UDP port the noise sibling sends to itself on

struct dns_ev {
    __u32 kind;
    __u32 len;
    __u64 ts;
    __u8 payload[PAYLOAD_MAX];
};

struct noise_ev {
    __u32 kind;
    __u32 len;
    __u64 ts;
    __u8 pad[240];
};

struct conn_ev {
    __u64 ts;
    __u32 daddr; // network byte order
    __u32 pid;
    __u16 dport; // host byte order
    __u8 present;
    __u8 socktype;
    __u32 _pad;
};

// Shared by DNS answers and noise, like the production `events` ringbuf.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

// Measurement-only channel, not part of the simulated design.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} conns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u8);
} allowed SEC(".maps");

// 0 dns submitted, 1 dns dropped (ringbuf full), 2 noise submitted,
// 3 noise dropped, 4 conn record dropped
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

static __always_inline void count(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&counters, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

SEC("cgroup_skb/ingress")
int dnsrace_ingress(struct __sk_buff *skb)
{
    __u64 ts = bpf_ktime_get_ns();
    if (skb->protocol != bpf_htons(ETH_P_IP))
        return 1;
    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0)
        return 1;
    if (iph.protocol != IPPROTO_UDP || iph.ihl != 5)
        return 1;
    struct udphdr uh;
    if (bpf_skb_load_bytes(skb, 20, &uh, sizeof(uh)) < 0)
        return 1;
    __u16 sport = bpf_ntohs(uh.source);
    __u16 dport = bpf_ntohs(uh.dest);

    if (noise_port && dport == noise_port) {
        struct noise_ev *n = bpf_ringbuf_reserve(&events, sizeof(*n), 0);
        if (!n) {
            count(3);
            return 1;
        }
        n->kind = KIND_NOISE;
        n->len = 0;
        n->ts = ts;
        bpf_ringbuf_submit(n, 0);
        count(2);
        return 1;
    }
    if (!sport || (sport != dns_port_a && sport != dns_port_b))
        return 1;

    __u32 len = skb->len;
    if (len <= 28)
        return 1;
    len -= 28;
    if (len > PAYLOAD_MAX)
        len = PAYLOAD_MAX;
    struct dns_ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        count(1);
        return 1;
    }
    e->kind = KIND_DNS;
    e->len = len;
    e->ts = ts;
    if (len < 1 || len > PAYLOAD_MAX || bpf_skb_load_bytes(skb, 28, e->payload, len) < 0) {
        bpf_ringbuf_discard(e, 0);
        return 1;
    }
    bpf_ringbuf_submit(e, 0);
    count(0);
    return 1;
}

SEC("cgroup/connect4")
int dnsrace_connect4(struct bpf_sock_addr *ctx)
{
    __u64 ts = bpf_ktime_get_ns();
    __u32 ip = ctx->user_ip4;
    // Only the experiment's answer range 127.16.0.0/12.
    if ((ip & 0xff) != 127 || ((ip >> 8) & 0xf0) != 16)
        return 1;
    __u8 *hit = bpf_map_lookup_elem(&allowed, &ip);
    struct conn_ev ev = {};
    ev.ts = ts;
    ev.daddr = ip;
    ev.pid = bpf_get_current_pid_tgid() >> 32;
    ev.dport = bpf_ntohs((__u16)ctx->user_port);
    ev.present = hit ? 1 : 0;
    ev.socktype = (__u8)ctx->type;
    if (bpf_ringbuf_output(&conns, &ev, sizeof(ev), 0) < 0)
        count(4);
    return 1; // observe only: never refuse
}

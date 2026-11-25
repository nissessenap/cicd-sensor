// dns-race test client. Local experiment only; talks only to loopback
// addresses given on argv (fake DNS server, then the 127.16.0.0/12 address
// the fake server returned).
//
// usage:
//   client dns block|spin SERVER_IP SERVER_PORT NAME CONNECT_PORT
//       raw UDP A query, parse the first A record, connect() at once.
//       block: blocking recvfrom(), TCP socket created after the answer.
//       spin:  TCP socket created up front, non-blocking recv in a busy loop
//              (no wakeup latency: the fastest plausible client).
//   client gai NAME CONNECT_PORT
//       getaddrinfo() (system resolver config) then connect() to each result.
//   client hold            pause() forever (keeps the test cgroup populated)
//   client burn            busy loop (CPU load)
//   client noise PORT [BURST]
//       bind 127.0.0.1:PORT/udp and send datagrams to itself forever; with
//       BURST, sleep 1ms after every BURST datagrams.
//
// fd 3, when present, is a shared file the client mmaps to publish
// CLOCK_MONOTONIC timestamps.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct stats {
    uint64_t t_query_sent;  // after sendto() of the query / before getaddrinfo()
    uint64_t t_answer;      // after recv() returned the answer / getaddrinfo() returned
    uint64_t t_pre_connect; // just before connect()
    uint64_t t_post_connect;
    int64_t connect_errno;
    uint64_t spins; // spin mode: recv() attempts
    uint64_t _pad[2];
};

static struct stats dummy;
static struct stats *st = &dummy;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void fill_addr(struct sockaddr_in *sa, const char *ip, int port)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa->sin_addr) != 1)
        exit(4);
}

static size_t build_query(unsigned char *buf, const char *name)
{
    size_t off = 0;
    buf[off++] = 0x12;
    buf[off++] = 0x34;
    buf[off++] = 0x01; // RD
    buf[off++] = 0x00;
    buf[off++] = 0;
    buf[off++] = 1; // QDCOUNT
    memset(buf + off, 0, 6);
    off += 6;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63)
            exit(5);
        buf[off++] = (unsigned char)len;
        memcpy(buf + off, p, len);
        off += len;
        p += len;
        if (*p == '.')
            p++;
    }
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 1; // A
    buf[off++] = 0;
    buf[off++] = 1; // IN
    return off;
}

static size_t skip_name(const unsigned char *buf, size_t n, size_t off)
{
    while (off < n) {
        unsigned char c = buf[off];
        if (c == 0)
            return off + 1;
        if ((c & 0xc0) == 0xc0)
            return off + 2;
        off += 1 + c;
    }
    return n + 1;
}

// Returns 0 and fills addr with the first A record.
static int first_a(const unsigned char *buf, size_t n, struct in_addr *addr)
{
    if (n < 12)
        return -1;
    unsigned qd = (buf[4] << 8) | buf[5], an = (buf[6] << 8) | buf[7];
    size_t off = 12;
    for (unsigned i = 0; i < qd; i++)
        off = skip_name(buf, n, off) + 4;
    for (unsigned i = 0; i < an; i++) {
        off = skip_name(buf, n, off);
        if (off + 10 > n)
            return -1;
        unsigned type = (buf[off] << 8) | buf[off + 1];
        unsigned rdlen = (buf[off + 8] << 8) | buf[off + 9];
        off += 10;
        if (off + rdlen > n)
            return -1;
        if (type == 1 && rdlen == 4) {
            memcpy(addr, buf + off, 4);
            return 0;
        }
        off += rdlen;
    }
    return -1;
}

static int run_dns(int spin, const char *server_ip, int server_port, const char *name, int connect_port)
{
    struct sockaddr_in srv, dst;
    fill_addr(&srv, server_ip, server_port);
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)connect_port);

    unsigned char q[512], a[1500];
    size_t qlen = build_query(q, name);
    int ufd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ufd < 0)
        return 6;
    int tfd = -1;
    if (spin) {
        tfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (tfd < 0)
            return 6;
    }
    if (sendto(ufd, q, qlen, 0, (struct sockaddr *)&srv, sizeof(srv)) != (ssize_t)qlen)
        return 7;
    st->t_query_sent = now_ns();

    ssize_t n;
    if (spin) {
        uint64_t spins = 0, deadline = now_ns() + 2000000000ull;
        for (;;) {
            n = recv(ufd, a, sizeof(a), MSG_DONTWAIT);
            spins++;
            if (n >= 0)
                break;
            if (errno != EAGAIN && errno != EINTR)
                return 8;
            if ((spins & 0xfff) == 0 && now_ns() > deadline)
                return 9;
        }
        st->spins = spins;
    } else {
        struct timeval tv = {.tv_sec = 2};
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        n = recv(ufd, a, sizeof(a), 0);
        if (n < 0)
            return 8;
    }
    if (first_a(a, (size_t)n, &dst.sin_addr) != 0)
        return 10;
    if (!spin) {
        st->t_answer = now_ns();
        tfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (tfd < 0)
            return 6;
    }
    // Loopback /12 guard: never connect anywhere else.
    if ((ntohl(dst.sin_addr.s_addr) & 0xfff00000u) != 0x7f100000u)
        return 11;
    st->t_pre_connect = now_ns();
    int rc = connect(tfd, (struct sockaddr *)&dst, sizeof(dst));
    st->t_post_connect = now_ns();
    st->connect_errno = rc == 0 ? 0 : errno;
    return 0;
}

static int run_gai(const char *name, const char *port)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    st->t_query_sent = now_ns();
    int rc = getaddrinfo(name, port, &hints, &res);
    st->t_answer = now_ns();
    if (rc != 0)
        return 12;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET)
            continue;
        struct sockaddr_in *sa = (struct sockaddr_in *)ai->ai_addr;
        if ((ntohl(sa->sin_addr.s_addr) & 0xfff00000u) != 0x7f100000u)
            return 11;
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0)
            return 6;
        st->t_pre_connect = now_ns();
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        st->t_post_connect = now_ns();
        st->connect_errno = rc == 0 ? 0 : errno;
        return 0;
    }
    return 13;
}

static int run_noise(int port, int burst)
{
    struct sockaddr_in sa;
    fill_addr(&sa, "127.0.0.1", port);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        return 14;
    char buf[64] = "noise";
    char sink[128];
    for (unsigned long i = 1;; i++) {
        (void)!sendto(fd, buf, sizeof(buf), 0, (struct sockaddr *)&sa, sizeof(sa));
        (void)!recv(fd, sink, sizeof(sink), MSG_DONTWAIT);
        if (burst > 0 && i % (unsigned long)burst == 0)
            usleep(1000);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, 3, 0);
    if (m != MAP_FAILED)
        st = m;
    if (!strcmp(argv[1], "hold")) {
        for (;;)
            pause();
    }
    if (!strcmp(argv[1], "burn")) {
        for (;;)
            __asm__ volatile("");
    }
    if (!strcmp(argv[1], "noise") && argc >= 3)
        return run_noise(atoi(argv[2]), argc >= 4 ? atoi(argv[3]) : 0);
    if (!strcmp(argv[1], "gai") && argc == 4)
        return run_gai(argv[2], argv[3]);
    if (!strcmp(argv[1], "dns") && argc == 7)
        return run_dns(!strcmp(argv[2], "spin"), argv[3], atoi(argv[4]), argv[5], atoi(argv[6]));
    return 2;
}

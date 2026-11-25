// Test client shared by terminate-race, block-race and terminate-delay. Local experiment only; never talks to anything
// but the IP/port given on argv (the harness always passes a loopback or
// throwaway-netns address).
//
// usage: client MODE IP PORT SIZE
//   tcp        connect, send SIZE bytes, then keep sending SIZE-byte chunks
//   tcponce    connect, send SIZE bytes, close, exit 0 (no fork)
//   fork       parent forks; child connect+send+exit; parent reaps at once,
//              sleeps 300ms, exits 0
//   forkzombie same, but parent does NOT reap (child stays a zombie)
//   udp        connect()ed UDP socket, send SIZE-byte datagrams in a loop
//   udpsendto  unconnected UDP socket, sendto() in a loop (no connect())
//   hold       pause() forever (keeps the job cgroup populated)
//   burn       busy loop (CPU load)
//   noise DIR [BURST]  open()+close() every file in DIR forever; with BURST,
//              sleep 1ms after every BURST opens
//
// fd 3, when present, is a shared file the client mmaps to publish
// CLOCK_MONOTONIC timestamps, so the harness can read them after SIGKILL.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct stats {
    uint64_t t_pre_connect;  // just before connect()
    uint64_t t_post_connect; // just after connect() returned
    uint64_t t_first_done;   // first SIZE-byte payload fully accepted by send()
    uint64_t t_last;         // after the most recent successful send()
    uint64_t bytes_sent;     // bytes accepted by the kernel
    uint64_t sends;          // successful send() calls
    int64_t connect_errno;   // 0 on success
    int64_t event_pid;       // pid that called connect()
};

static struct stats dummy;
static struct stats *st = &dummy;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static char *make_payload(size_t size)
{
    char *p = malloc(size);
    if (!p)
        exit(3);
    memset(p, 'A', size);
    if (size >= 8)
        memcpy(p + size - 8, "ENDTOKEN", 8);
    return p;
}

static void fill_addr(struct sockaddr_in *sa, const char *ip, int port)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa->sin_addr) != 1)
        exit(4);
}

// Sends the whole buffer; returns 0 on success.
static int send_all(int fd, const char *buf, size_t size)
{
    size_t off = 0;
    while (off < size) {
        ssize_t n = send(fd, buf + off, size - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)n;
        st->bytes_sent += (uint64_t)n;
        st->sends++;
        st->t_last = now_ns();
    }
    return 0;
}

static int do_tcp(const char *ip, int port, size_t size, int loop)
{
    char *payload = make_payload(size);
    struct sockaddr_in sa;
    fill_addr(&sa, ip, port);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 5;
    st->event_pid = getpid();
    st->t_pre_connect = now_ns();
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    st->t_post_connect = now_ns();
    if (rc != 0) {
        st->connect_errno = errno;
        return 6;
    }
    if (send_all(fd, payload, size) != 0)
        return 7;
    st->t_first_done = now_ns();
    while (loop) {
        if (send_all(fd, payload, size) != 0)
            return 7;
    }
    close(fd);
    return 0;
}

static int do_udp(const char *ip, int port, size_t size, int connected)
{
    char *payload = make_payload(size);
    struct sockaddr_in sa;
    fill_addr(&sa, ip, port);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 5;
    st->event_pid = getpid();
    st->t_pre_connect = now_ns();
    if (connected && connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        st->connect_errno = errno;
        return 6;
    }
    st->t_post_connect = now_ns();
    for (;;) {
        ssize_t n = connected
                        ? send(fd, payload, size, 0)
                        : sendto(fd, payload, size, 0, (struct sockaddr *)&sa, sizeof(sa));
        if (n < 0) {
            // ECONNREFUSED/ENOBUFS can surface asynchronously; keep going.
            if (errno == EINTR || errno == ECONNREFUSED || errno == ENOBUFS)
                continue;
            return 7;
        }
        st->bytes_sent += (uint64_t)n;
        st->sends++;
        st->t_last = now_ns();
        if (st->t_first_done == 0)
            st->t_first_done = st->t_last;
    }
}

static int do_noise(const char *dir, int burst)
{
    int n = 0;
    // Re-walk the directory forever; each distinct path is one file_open
    // sample for the agent. The harness pre-creates >4096 files so the
    // per-Job file_open dedup FIFO keeps missing.
    for (;;) {
        DIR *d = opendir(dir);
        if (!d)
            return 8;
        int dfd = dirfd(d);
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.')
                continue;
            int fd = openat(dfd, e->d_name, O_RDONLY);
            if (fd >= 0)
                close(fd);
            // burst > 0: open `burst` files, then sleep 1ms (~burst*1000/s).
            if (burst > 0 && ++n >= burst) {
                n = 0;
                usleep(1000);
            }
        }
        closedir(d);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    const char *mode = argv[1];

    if (strcmp(mode, "hold") == 0) {
        for (;;)
            pause();
    }
    if (strcmp(mode, "burn") == 0) {
        volatile uint64_t x = 0;
        for (;;)
            x = x + 1;
    }
    if (argc < 3)
        return 2;
    if (strcmp(mode, "noise") == 0)
        return do_noise(argv[2], argc > 3 ? atoi(argv[3]) : 0);
    if (argc < 5)
        return 2;

    const char *ip = argv[2];
    int port = atoi(argv[3]);
    size_t size = (size_t)atol(argv[4]);
    if (size < 8)
        return 2;

    void *m = mmap(NULL, sizeof(struct stats), PROT_READ | PROT_WRITE, MAP_SHARED, 3, 0);
    if (m != MAP_FAILED)
        st = m;

    if (strcmp(mode, "tcp") == 0)
        return do_tcp(ip, port, size, 1);
    if (strcmp(mode, "tcponce") == 0)
        return do_tcp(ip, port, size, 0);
    if (strcmp(mode, "udp") == 0)
        return do_udp(ip, port, size, 1);
    if (strcmp(mode, "udpsendto") == 0)
        return do_udp(ip, port, size, 0);
    if (strcmp(mode, "fork") == 0 || strcmp(mode, "forkzombie") == 0) {
        pid_t child = fork();
        if (child < 0)
            return 9;
        if (child == 0)
            _exit(do_tcp(ip, port, size, 0));
        if (strcmp(mode, "fork") == 0)
            waitpid(child, NULL, 0);
        struct timespec ts = {0, 300 * 1000 * 1000};
        while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
        }
        return 0;
    }
    return 2;
}

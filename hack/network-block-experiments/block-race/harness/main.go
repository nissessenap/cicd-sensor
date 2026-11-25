//go:build linux && block_race

// Command harness runs the terminate-race measurement (../../terminate-race)
// with a `block` rule instead of a `terminate` rule: the cgroup/connect hook
// refuses the connect in the kernel instead of the Agent killing the process
// afterwards.
//
// Pipeline wired in-process, without the Listener / JobRegistry layer:
//
//	cgroup/connect4 (BPF, verdict) -> ringbuf -> KernelIO -> KernelTracker
//	  -> per-Job EventRecord channel -> [harness tap] -> job.Job event worker
//	  -> evaluation.EvaluateEvent (records the block hit)
//
// Modes:
//
//	race   loopback listeners; counts what reaches them per client variant
//	tools  runs common clients against a blocked TEST-NET address from inside
//	       an empty, anonymous network namespace (no route to anywhere)
//
// Local experiment only. One throwaway cgroup is tracked and the block rule
// matches only the harness's own destination IP + ports.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cicd-sensor/cicd-sensor/internal/agent/evaluation"
	"github.com/cicd-sensor/cicd-sensor/internal/agent/job"
	"github.com/cicd-sensor/cicd-sensor/internal/agent/jobscope"
	"github.com/cicd-sensor/cicd-sensor/internal/agent/kerneltracker"
	"github.com/cicd-sensor/cicd-sensor/internal/jobcontext"
	"github.com/cicd-sensor/cicd-sensor/internal/jobevent"
	"github.com/cicd-sensor/cicd-sensor/internal/rule"
)

const (
	cgroupPrefix = "cicd-sensor-block-race-"
	marker       = "ENDTOKEN"
	blockRuleID  = "block_race_connect"
)

func monoNs() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

// ---- agent log capture -----------------------------------------------------

// countingHandler counts agent log lines by message and sums the `dropped`
// attribute of bpf_ringbuf_drop.
type countingHandler struct {
	inner  slog.Handler
	mu     *sync.Mutex
	counts map[string]int64
}

func (h *countingHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}
func (h *countingHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return &countingHandler{inner: h.inner.WithAttrs(a), mu: h.mu, counts: h.counts}
}
func (h *countingHandler) WithGroup(n string) slog.Handler {
	return &countingHandler{inner: h.inner.WithGroup(n), mu: h.mu, counts: h.counts}
}
func (h *countingHandler) Handle(ctx context.Context, r slog.Record) error {
	var dropped int64
	if r.Message == "bpf_ringbuf_drop" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "dropped" {
				dropped = int64(a.Value.Uint64())
			}
			return true
		})
	}
	h.mu.Lock()
	h.counts[r.Message]++
	h.counts["ringbuf_samples_dropped"] += dropped
	h.mu.Unlock()
	return h.inner.Handle(ctx, r)
}
func (h *countingHandler) snapshot() map[string]int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]int64, len(h.counts))
	for k, v := range h.counts {
		out[k] = v
	}
	return out
}

// ---- event tap -------------------------------------------------------------

type connectEvent struct {
	mono    int64
	pid     int32
	blocked bool
	ip      string
	port    int
	proto   string
	exe     string
}

// eventTap sits between the KernelTracker's per-Job channel and the Job
// worker and records every network_connect EventRecord. It only observes;
// the verdict was already returned by the kernel.
type eventTap struct {
	mu     sync.Mutex
	events []connectEvent
	busy   atomic.Bool
}

func (t *eventTap) run(in <-chan jobevent.EventRecord, out chan<- jobevent.EventRecord) {
	for ev := range in {
		t.busy.Store(true)
		if ev.EventType == jobevent.NetworkConnect {
			ce := connectEvent{mono: monoNs(), pid: ev.Process.PID, blocked: ev.BlockedByKernel(), exe: ev.Process.ExecPath}
			ce.ip, _ = ev.Payload["remote_ip"].(string)
			ce.port, _ = ev.Payload["remote_port"].(int)
			ce.proto, _ = ev.Payload["protocol"].(string)
			t.mu.Lock()
			t.events = append(t.events, ce)
			t.mu.Unlock()
		}
		out <- ev
		t.busy.Store(false)
	}
	close(out)
}

// take returns and clears the recorded events.
func (t *eventTap) take() []connectEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.events
	t.events = nil
	return out
}

// ---- listeners -------------------------------------------------------------

type connResult struct {
	bytes      int64
	markerSeen bool
}

type tcpServer struct {
	accepts atomic.Int64 // every accepted connection, ever
	results chan connResult
}

func (s *tcpServer) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.accepts.Add(1)
		go func() {
			defer conn.Close()
			var res connResult
			buf := make([]byte, 256*1024)
			carry := make([]byte, 0, len(marker))
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					res.bytes += int64(n)
					if !res.markerSeen {
						window := append(carry, buf[:n]...)
						if bytes.Contains(window, []byte(marker)) {
							res.markerSeen = true
						} else {
							keep := min(len(window), len(marker)-1)
							carry = append(carry[:0], window[len(window)-keep:]...)
						}
					}
				}
				if err != nil {
					s.results <- res
					return
				}
			}
		}()
	}
}

type udpCounters struct {
	bytes     atomic.Int64
	datagrams atomic.Int64
	full      atomic.Int64 // datagrams ending in the marker
	total     atomic.Int64 // datagrams, never reset
}

func serveUDP(conn *net.UDPConn, c *udpCounters) {
	buf := make([]byte, 65536)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		c.bytes.Add(int64(n))
		c.datagrams.Add(1)
		c.total.Add(1)
		if bytes.HasSuffix(buf[:n], []byte(marker)) {
			c.full.Add(1)
		}
	}
}

// ---- variants --------------------------------------------------------------

type variant struct {
	name    string
	kind    string // c | curl | bash
	mode    string // client mode for kind c
	size    int
	udp     bool
	timeout time.Duration
	// untracked runs the client outside the job cgroup.
	untracked bool
	// control connects to the listener port the rule does not name.
	control bool
	// connects is how many connect() calls one run makes.
	connects int
}

// Same variants as ../../terminate-race.
func baseVariants() []variant {
	return []variant{
		{name: "c_tcp_loop_64B", kind: "c", mode: "tcp", size: 64, timeout: 3 * time.Second, connects: 1},
		{name: "c_tcp_loop_4KiB", kind: "c", mode: "tcp", size: 4096, timeout: 3 * time.Second, connects: 1},
		{name: "c_tcp_loop_1MiB", kind: "c", mode: "tcp", size: 1 << 20, timeout: 3 * time.Second, connects: 1},
		{name: "c_tcp_send_exit_64B", kind: "c", mode: "tcponce", size: 64, timeout: 3 * time.Second, connects: 1},
		{name: "c_fork_send_exit_64B", kind: "c", mode: "fork", size: 64, timeout: 3 * time.Second, connects: 1},
		{name: "c_fork_send_exit_4KiB", kind: "c", mode: "fork", size: 4096, timeout: 3 * time.Second, connects: 1},
		{name: "c_forkzombie_send_exit_64B", kind: "c", mode: "forkzombie", size: 64, timeout: 3 * time.Second, connects: 1},
		{name: "c_udp_connect_loop_64B", kind: "c", mode: "udp", size: 64, udp: true, timeout: 3 * time.Second, connects: 1},
		{name: "c_udp_sendto_loop_64B", kind: "c", mode: "udpsendto", size: 64, udp: true, timeout: 300 * time.Millisecond, connects: 0},
		{name: "curl_post_64B", kind: "curl", size: 64, timeout: 4 * time.Second, connects: 1},
		{name: "curl_post_4KiB", kind: "curl", size: 4096, timeout: 4 * time.Second, connects: 1},
		{name: "bash_devtcp_loop_64B", kind: "bash", size: 64, timeout: 3 * time.Second, connects: 1},
		{name: "bash_devtcp_loop_4KiB", kind: "bash", size: 4096, timeout: 3 * time.Second, connects: 1},
	}
}

// ---- per-iteration record --------------------------------------------------

type clientStats struct {
	PreConnect, PostConnect, FirstDone, Last uint64
	BytesSent, Sends                         uint64
	ConnectErrno, EventPID                   int64
}

type row struct {
	variant, cond string
	iter          int
	clientPID     int
	eventPID      int64
	exit          string
	hasStats      bool
	connectErrno  int64
	preConnect    int64
	accepts       int64 // TCP connections the listener accepted during this run
	datagrams     int64
	bytesRx       int64
	markerRx      bool
	bytesSent     uint64
	connectUs     float64
	// Filled after the condition's events have drained.
	blockedEvents   int
	unblockedEvents int
	eventLatencyUs  float64 // first blocked event seen by the tap, after connect() entry
}

const nan = -1e18

// ---- harness ---------------------------------------------------------------

type harness struct {
	clientPath  string
	ip          string
	tcpPort     int
	udpPort     int
	controlPort int
	cgroupFD    int
	tcp         *tcpServer
	// controlAccepts counts accepts on the port the rule does not name.
	controlAccepts *atomic.Int64
	udp            *udpCounters
	payloadDir     string
	statsFile      *os.File
	settle         time.Duration
}

func (h *harness) command(v variant) *exec.Cmd {
	port := h.tcpPort
	if v.udp {
		port = h.udpPort
	}
	if v.control {
		port = h.controlPort
	}
	var cmd *exec.Cmd
	switch v.kind {
	case "c":
		cmd = exec.Command(h.clientPath, v.mode, h.ip, strconv.Itoa(port), strconv.Itoa(v.size))
		cmd.ExtraFiles = []*os.File{h.statsFile}
	case "curl":
		cmd = exec.Command("curl", "-s", "-o", "/dev/null", "--max-time", "2", "--noproxy", "*",
			"-H", "Expect:", "--data-binary", "@"+h.payloadFile(v.size),
			fmt.Sprintf("http://%s:%d/", h.ip, port))
	case "bash":
		script := fmt.Sprintf(`P=$(<"$1"); exec 3<>/dev/tcp/%s/%d || exit 6; printf %%s "$P" >&3; while :; do printf %%s "$P" >&3 || exit 7; done`, h.ip, port)
		cmd = exec.Command("bash", "-c", script, "_", h.payloadFile(v.size))
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:     true,
		UseCgroupFD: !v.untracked,
		CgroupFD:    h.cgroupFD,
		Pdeathsig:   syscall.SIGKILL,
	}
	return cmd
}

func (h *harness) payloadFile(size int) string {
	return filepath.Join(h.payloadDir, fmt.Sprintf("payload-%d", size))
}

func (h *harness) readStats() clientStats {
	var raw [64]byte
	var st clientStats
	if _, err := h.statsFile.ReadAt(raw[:], 0); err != nil {
		return st
	}
	_ = binary.Read(bytes.NewReader(raw[:]), binary.LittleEndian, &st)
	return st
}

func (h *harness) runOnce(v variant, cond string, iter int) row {
	r := row{variant: v.name, cond: cond, iter: iter, connectUs: nan, eventLatencyUs: nan, connectErrno: -1}

	for len(h.tcp.results) > 0 {
		<-h.tcp.results
	}
	acceptCounter := &h.tcp.accepts
	if v.control {
		acceptCounter = h.controlAccepts
	}
	acceptsBefore := acceptCounter.Load()
	h.udp.bytes.Store(0)
	h.udp.datagrams.Store(0)
	h.udp.full.Store(0)
	var zero [64]byte
	_, _ = h.statsFile.WriteAt(zero[:], 0)

	cmd := h.command(v)
	if err := cmd.Start(); err != nil {
		r.exit = "starterr:" + err.Error()
		return r
	}
	r.clientPID = cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	timedOut := false
	select {
	case <-waitCh:
	case <-time.After(v.timeout):
		timedOut = true
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-waitCh
	}
	switch ws := cmd.ProcessState.Sys().(syscall.WaitStatus); {
	case timedOut:
		r.exit = "timeout"
	case ws.Signaled():
		r.exit = strings.ToLower(strings.ReplaceAll(unix.SignalName(ws.Signal()), "SIG", "sig"))
	default:
		r.exit = "exit" + strconv.Itoa(ws.ExitStatus())
	}
	// The group may still hold a stray child (bash subshell, zombie parent).
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)

	st := h.readStats()
	r.eventPID = int64(r.clientPID)
	if v.kind == "c" && st.EventPID != 0 {
		r.eventPID = st.EventPID
	}
	if v.kind == "c" && st.PreConnect != 0 {
		r.hasStats = true
		r.connectErrno = st.ConnectErrno
		r.preConnect = int64(st.PreConnect)
		r.bytesSent = st.BytesSent
		if st.PostConnect != 0 {
			r.connectUs = float64(st.PostConnect-st.PreConnect) / 1e3
		}
	}

	// A completed loopback handshake is in the accept queue before connect()
	// returns; settle only covers the listener goroutine being scheduled.
	time.Sleep(h.settle)
	if v.udp {
		r.bytesRx = h.udp.bytes.Load()
		r.datagrams = h.udp.datagrams.Load()
		r.markerRx = h.udp.full.Load() > 0
	} else {
		r.accepts = acceptCounter.Load() - acceptsBefore
		for range r.accepts {
			select {
			case res := <-h.tcp.results:
				r.bytesRx += res.bytes
				r.markerRx = r.markerRx || res.markerSeen
			case <-time.After(3 * time.Second):
				r.exit += "+result_timeout"
			}
		}
	}
	return r
}

// ---- summary ---------------------------------------------------------------

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return nan
	}
	idx := int(float64(len(sorted)-1)*p + 0.5)
	return sorted[idx]
}

func fmtF(v float64) string {
	if v == nan {
		return "n/a"
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func dist(rows []row, get func(row) float64) string {
	var vals []float64
	for _, r := range rows {
		if v := get(r); v != nan {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return "n/a"
	}
	sort.Float64s(vals)
	return fmt.Sprintf("%s / %s / %s / %s", fmtF(vals[0]), fmtF(pct(vals, 0.5)), fmtF(pct(vals, 0.95)), fmtF(vals[len(vals)-1]))
}

func countMap(rows []row, get func(row) string) string {
	counts := map[string]int{}
	for _, r := range rows {
		counts[get(r)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	return strings.Join(parts, " ")
}

func errnoName(e int64) string {
	switch {
	case e < 0:
		return "n/a"
	case e == 0:
		return "ok"
	}
	if name := unix.ErrnoName(syscall.Errno(e)); name != "" {
		return name
	}
	return strconv.FormatInt(e, 10)
}

type condTotals struct {
	cond                          string
	runs, expectedConnects        int
	blockedEvents, unblockedOther int
	hitDelta                      int64
	logDelta                      map[string]int64
	listenerAccepts               int64
	listenerDatagrams             int64
	unattributedBlocked           int
}

func writeSummary(w *bufio.Writer, groups [][]row, totals []condTotals) {
	fmt.Fprintln(w, "### Per cell")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "`accepted` = runs where the listener accepted a TCP connection (UDP: received a datagram). `blocked event` = runs for which the Agent side delivered a network_connect EventRecord tagged block_source=kernel for the connecting pid, counted after the condition's backlog drained.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| variant | condition | n | runs with any byte at listener | runs accepted / datagram seen | bytes rx max | client connect() errno | client exit | runs with blocked event | connect() duration us min/p50/p95/max | blocked event seen after connect() entry us min/p50/p95/max |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
	for _, g := range groups {
		n := len(g)
		anyB, acc, ev := 0, 0, 0
		var maxB int64
		for _, r := range g {
			if r.bytesRx > 0 {
				anyB++
			}
			if r.accepts > 0 || r.datagrams > 0 {
				acc++
			}
			if r.blockedEvents > 0 {
				ev++
			}
			maxB = max(maxB, r.bytesRx)
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d | %d | %d | %s | %s | %d | %s | %s |\n",
			g[0].variant, g[0].cond, n, anyB, acc, maxB,
			countMap(g, func(r row) string { return errnoName(r.connectErrno) }),
			countMap(g, func(r row) string { return r.exit }),
			ev,
			dist(g, func(r row) float64 { return r.connectUs }),
			dist(g, func(r row) float64 { return r.eventLatencyUs }))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "### Per condition (Agent side, after drain)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| condition | runs | connect() calls expected to be blocked | blocked EventRecords delivered | block rule hit_count delta | network_block_mismatch | network_block_not_enforced | ringbuf samples dropped (all kinds) | blocked events not attributed to a run | TCP accepts on blocked port | UDP datagrams on blocked port |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
	for _, t := range totals {
		fmt.Fprintf(w, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", t.cond, t.runs, t.expectedConnects, t.blockedEvents, t.hitDelta,
			t.logDelta["network_block_mismatch"], t.logDelta["network_block_not_enforced"], t.logDelta["ringbuf_samples_dropped"],
			t.unattributedBlocked, t.listenerAccepts, t.listenerDatagrams)
	}
	fmt.Fprintln(w)
}

// ---- main ------------------------------------------------------------------

type endNotifier struct{ logger *slog.Logger }

func (n endNotifier) OnJobEnded(jobID jobcontext.JobIdentity, reason kerneltracker.EndReason) {
	n.logger.Warn("harness_job_ended", "job", jobID, "reason", reason)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "harness:", err)
		os.Exit(1)
	}
}

func run() (retErr error) {
	mode := flag.String("mode", "race", "race | tools")
	clientPath := flag.String("client", "", "path to the compiled C client")
	outDir := flag.String("out", "", "output directory")
	iters := flag.Int("iters", 200, "iterations per cell")
	only := flag.String("variants", "", "comma-separated variant names (default all)")
	toolsOnly := flag.String("tools", "", "tools mode: only run tools whose name contains this")
	conds := flag.String("conds", "idle,cpu,noise,flood", "conditions to run")
	flag.Parse()
	if *clientPath == "" || *outDir == "" {
		return errors.New("-client and -out are required")
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root (BPF load + cgroup creation)")
	}
	// Pdeathsig and the tools-mode network namespace are tied to the spawning
	// OS thread; pin main.
	runtime.LockOSThread()

	var cleanups []func()
	cleanup := sync.OnceFunc(func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	})
	defer cleanup()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-sigCh
		cleanup()
		os.Exit(130)
	}()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	sudoUID, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
	sudoGID, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
	chownOut := func() {
		if sudoUID > 0 {
			_ = filepath.Walk(*outDir, func(p string, _ os.FileInfo, _ error) error {
				_ = os.Lchown(p, sudoUID, sudoGID)
				return nil
			})
		}
	}
	cleanups = append(cleanups, chownOut)

	scratch := filepath.Join(*outDir, "scratch")
	_ = os.RemoveAll(scratch)
	if err := os.Mkdir(scratch, 0o755); err != nil {
		return err
	}
	cleanups = append(cleanups, func() { _ = os.RemoveAll(scratch) })
	for _, size := range []int{64, 4096} {
		p := bytes.Repeat([]byte("A"), size)
		copy(p[size-len(marker):], marker)
		if err := os.WriteFile(filepath.Join(scratch, fmt.Sprintf("payload-%d", size)), p, 0o644); err != nil {
			return err
		}
	}

	// Throwaway job cgroup directly under the cgroup v2 root.
	const cgroupRoot = "/sys/fs/cgroup"
	stale, _ := filepath.Glob(filepath.Join(cgroupRoot, cgroupPrefix+"*"))
	for _, dir := range stale {
		_ = os.Remove(dir) // rmdir; only succeeds when empty
	}
	cgroupDir := filepath.Join(cgroupRoot, cgroupPrefix+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(cgroupDir, 0o755); err != nil {
		return fmt.Errorf("mkdir job cgroup: %w", err)
	}
	cleanups = append(cleanups, func() {
		// Kill only what lives in our own cgroup, then remove it.
		_ = os.WriteFile(filepath.Join(cgroupDir, "cgroup.kill"), []byte("1"), 0o644)
		for range 300 {
			if err := os.Remove(cgroupDir); err == nil || errors.Is(err, os.ErrNotExist) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		fmt.Fprintln(os.Stderr, "harness: WARNING could not remove", cgroupDir)
	})
	cgroupFile, err := os.Open(cgroupDir)
	if err != nil {
		return err
	}
	defer cgroupFile.Close()

	logFile, err := os.Create(filepath.Join(*outDir, "agent.log"))
	if err != nil {
		return err
	}
	logBuf := bufio.NewWriterSize(logFile, 1<<20)
	defer func() { _ = logBuf.Flush(); _ = logFile.Close() }()
	var logMu sync.Mutex
	logs := &countingHandler{
		inner:  slog.NewTextHandler(&lockedWriter{w: logBuf, mu: &logMu}, &slog.HandlerOptions{Level: slog.LevelInfo}),
		mu:     &sync.Mutex{},
		counts: map[string]int64{},
	}
	logger := slog.New(logs)

	// Destination. race: loopback listeners owned by the harness. tools: a
	// TEST-NET address that nothing listens on and that is unroutable from
	// the empty namespace the tools run in.
	ip := "127.0.0.1"
	h := &harness{
		clientPath: *clientPath,
		cgroupFD:   int(cgroupFile.Fd()),
		tcp:        &tcpServer{results: make(chan connResult, 4096)},
		udp:        &udpCounters{},
		payloadDir: scratch,
		settle:     30 * time.Millisecond,
	}
	var condition string
	if *mode == "race" {
		ln, err := net.Listen("tcp4", ip+":0")
		if err != nil {
			return err
		}
		defer ln.Close()
		ctl, err := net.Listen("tcp4", ip+":0")
		if err != nil {
			return err
		}
		defer ctl.Close()
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			return err
		}
		defer udpConn.Close()
		_ = udpConn.SetReadBuffer(4 << 20)
		h.tcpPort = ln.Addr().(*net.TCPAddr).Port
		h.controlPort = ctl.Addr().(*net.TCPAddr).Port
		h.udpPort = udpConn.LocalAddr().(*net.UDPAddr).Port
		go h.tcp.serve(ln)
		ctlServer := &tcpServer{results: h.tcp.results}
		// The control listener shares the result channel but has its own
		// accept counter, so `accepts` below only ever means the blocked port.
		go ctlServer.serve(ctl)
		h.controlAccepts = &ctlServer.accepts
		go serveUDP(udpConn, h.udp)
		condition = fmt.Sprintf(`remote_ip == %q && (remote_port == %d || remote_port == %d)`, ip, h.tcpPort, h.udpPort)
	} else {
		ip = toolsBlockedIP
		condition = fmt.Sprintf(`remote_ip == %q && remote_port == %d`, toolsBlockedIP, toolsPort)
	}
	h.ip = ip

	memfd, err := unix.MemfdCreate("block-race-stats", 0)
	if err != nil {
		return err
	}
	h.statsFile = os.NewFile(uintptr(memfd), "stats")
	defer h.statsFile.Close()
	if err := h.statsFile.Truncate(4096); err != nil {
		return err
	}

	// Holder keeps the job cgroup populated and gives the agent a pid to bind.
	holder := exec.Command(*clientPath, "hold")
	holder.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
	if err := holder.Start(); err != nil {
		return fmt.Errorf("start holder: %w", err)
	}
	cleanups = append(cleanups, func() { _ = holder.Process.Kill(); _, _ = holder.Process.Wait() })

	// Production kernel pipeline with network block enabled, as
	// --enable-network-block does.
	ctx, cancel := context.WithCancel(context.Background())
	tracker, err := kerneltracker.NewWithConfig(logger, endNotifier{logger}, kerneltracker.Config{EnableNetworkBlock: true})
	if err != nil {
		cancel()
		return fmt.Errorf("kerneltracker.NewWithConfig: %w", err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- tracker.Run(ctx) }()
	cleanups = append(cleanups, func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
		}
		_ = tracker.Close()
	})

	jobID := jobcontext.GitLabJobIdentity("block-race.invalid", "local/block-race", strconv.Itoa(os.Getpid()))
	trackerCh, err := tracker.RegisterJob(ctx, jobID)
	if err != nil {
		return fmt.Errorf("RegisterJob: %w", err)
	}
	if err := tracker.BindProcessCgroupToJob(ctx, jobID, int32(holder.Process.Pid)); err != nil {
		return fmt.Errorf("BindProcessCgroupToJob: %w", err)
	}
	tap := &eventTap{}
	jobCh := make(chan jobevent.EventRecord, 64)
	go tap.run(trackerCh, jobCh)

	// One block rule, scoped to this run's destination IP + ports. The
	// file_open rules never match; they only give file_open events a
	// realistic per-event CEL cost in the Job worker (same as terminate-race).
	rules := []rule.Rule{{
		RuleID:    blockRuleID,
		EventType: jobevent.NetworkConnect,
		Condition: condition,
		Action:    rule.RuleActionBlock,
	}}
	for i := range 30 {
		rules = append(rules, rule.Rule{
			RuleID:    fmt.Sprintf("filler_file_open_%d", i),
			EventType: jobevent.FileOpen,
			Condition: fmt.Sprintf(`path.startsWith("/nonexistent-block-race/%d/") && is_write`, i),
			Action:    rule.RuleActionDetect,
		})
	}
	hostScope := jobscope.NewHost()
	hostScope.RuleSets = []rule.RuleSet{{RulesetID: "block-race", Rules: rules}}
	hostScope.ResolveRules(jobID)
	theJob := job.NewJob(logger, jobID, jobcontext.JobMetadata{}, "machine", jobCh, 0)
	if err := theJob.SetHostScope(ctx, hostScope); err != nil {
		return fmt.Errorf("SetHostScope: %w", err)
	}
	// Same order as JobRegistry.installNetworkBlockProgram: scope first, then
	// the kernel program.
	program, err := evaluation.NetBlockProgram(&hostScope.ResolvedRules, nil)
	if err != nil {
		return fmt.Errorf("NetBlockProgram: %w", err)
	}
	if len(program) == 0 {
		return errors.New("block rule lowered to an empty program")
	}
	if err := tracker.SetJobNetBlockProgram(ctx, jobID, program); err != nil {
		return fmt.Errorf("SetJobNetBlockProgram: %w", err)
	}
	fmt.Fprintf(os.Stderr, "harness: mode=%s cgroup=%s rule=%q program_insns=%d iters=%d\n", *mode, cgroupDir, condition, len(program), *iters)

	hitCount := func() int64 {
		for _, hit := range hostScope.ObservationSnapshot().Hits {
			if hit.RuleID == blockRuleID {
				if hit.Action != string(rule.RuleActionBlock) {
					fmt.Fprintln(os.Stderr, "harness: WARNING hit action is", hit.Action)
				}
				return hit.HitCount
			}
		}
		return 0
	}
	// drain waits until the Job worker has evaluated everything delivered.
	drain := func(limit time.Duration) bool {
		deadline := time.Now().Add(limit)
		quiet := 0
		for time.Now().Before(deadline) {
			if len(trackerCh) == 0 && len(jobCh) == 0 && !tap.busy.Load() {
				quiet++
				if quiet >= 10 {
					return true
				}
			} else {
				quiet = 0
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}

	if *mode == "tools" {
		return runTools(toolsEnv{
			outDir: *outDir, scratch: scratch, cgroupFD: h.cgroupFD, tap: tap, drain: drain, hitCount: hitCount,
			logs: logs, uid: sudoUID, gid: sudoGID, clientPath: *clientPath, statsFile: h.statsFile, readStats: h.readStats, only: *toolsOnly,
		})
	}

	variants := baseVariants()
	if *only != "" {
		want := strings.Split(*only, ",")
		variants = slices.DeleteFunc(variants, func(v variant) bool { return !slices.Contains(want, v.name) })
	}

	// Warm-up: prove the pipeline actually refuses the connect before
	// measuring anything, and that the same client gets through from outside
	// the cgroup and to the port the rule does not name.
	warm := variant{name: "warmup", kind: "c", mode: "tcponce", size: 64, timeout: 3 * time.Second}
	if r := h.runOnce(warm, "warmup", 0); r.connectErrno != int64(syscall.EPERM) || r.accepts != 0 {
		return fmt.Errorf("warm-up: tracked client was not refused (errno=%d accepts=%d exit=%s); aborting", r.connectErrno, r.accepts, r.exit)
	}
	warm.untracked = true
	if r := h.runOnce(warm, "warmup", 0); !r.markerRx {
		return fmt.Errorf("warm-up: untracked client did not reach the listener (exit=%s); aborting", r.exit)
	}
	drain(5 * time.Second)
	tap.take()

	csvFile, err := os.Create(filepath.Join(*outDir, "raw.csv"))
	if err != nil {
		return err
	}
	defer csvFile.Close()
	cw := csv.NewWriter(csvFile)
	defer cw.Flush()
	_ = cw.Write([]string{"variant", "condition", "iter", "client_pid", "event_pid", "exit", "connect_errno", "listener_accepts", "listener_datagrams", "bytes_rx", "full_payload_rx", "bytes_sent_client", "connect_us", "blocked_events", "unblocked_connect_events", "blocked_event_after_connect_entry_us"})

	var groups [][]row
	var totals []condTotals
	// runCondition runs every cell of one condition, then waits for the
	// Agent side to drain before attributing events to runs.
	runCondition := func(cond string, cells []variant, stop func()) {
		hitsBefore := hitCount()
		logsBefore := logs.snapshot()
		acceptsBefore := h.tcp.accepts.Load()
		dgramsBefore := h.udp.total.Load()
		var condGroups [][]row
		for _, v := range cells {
			start := time.Now()
			g := make([]row, 0, *iters)
			for i := range *iters {
				g = append(g, h.runOnce(v, cond, i))
			}
			condGroups = append(condGroups, g)
			fmt.Fprintf(os.Stderr, "harness: %-28s %-40s done in %s\n", v.name, cond, time.Since(start).Round(time.Millisecond))
		}
		if stop != nil {
			stop()
		}
		time.Sleep(500 * time.Millisecond)
		if !drain(120 * time.Second) {
			fmt.Fprintln(os.Stderr, "harness: WARNING drain timed out for", cond)
		}
		// ringbuf drop warnings are polled; give the poller a turn.
		time.Sleep(6 * time.Second)

		events := tap.take()
		byPID := map[int32][]connectEvent{}
		for _, e := range events {
			byPID[e.pid] = append(byPID[e.pid], e)
		}
		t := condTotals{cond: cond, logDelta: map[string]int64{}}
		claimed := 0
		for gi, g := range condGroups {
			for i := range g {
				r := &g[i]
				t.runs++
				for _, e := range byPID[int32(r.eventPID)] {
					if e.blocked {
						if r.blockedEvents == 0 && r.preConnect != 0 {
							r.eventLatencyUs = float64(e.mono-r.preConnect) / 1e3
						}
						r.blockedEvents++
						claimed++
					} else {
						r.unblockedEvents++
					}
				}
				delete(byPID, int32(r.eventPID))
			}
			v := cells[gi]
			if !v.untracked && !v.control {
				t.expectedConnects += v.connects * len(g)
			}
		}
		for _, e := range events {
			if e.blocked {
				t.blockedEvents++
			} else {
				t.unblockedOther++
			}
		}
		t.unattributedBlocked = t.blockedEvents - claimed
		t.hitDelta = hitCount() - hitsBefore
		after := logs.snapshot()
		for k, v := range after {
			t.logDelta[k] = v - logsBefore[k]
		}
		t.listenerAccepts = h.tcp.accepts.Load() - acceptsBefore
		t.listenerDatagrams = h.udp.total.Load() - dgramsBefore
		totals = append(totals, t)
		for _, g := range condGroups {
			for _, r := range g {
				_ = cw.Write([]string{r.variant, r.cond, strconv.Itoa(r.iter), strconv.Itoa(r.clientPID), strconv.FormatInt(r.eventPID, 10), r.exit,
					errnoName(r.connectErrno), strconv.FormatInt(r.accepts, 10), strconv.FormatInt(r.datagrams, 10), strconv.FormatInt(r.bytesRx, 10), strconv.FormatBool(r.markerRx),
					strconv.FormatUint(r.bytesSent, 10), fmtF(r.connectUs), strconv.Itoa(r.blockedEvents), strconv.Itoa(r.unblockedEvents), fmtF(r.eventLatencyUs)})
			}
			groups = append(groups, g)
		}
		cw.Flush()
	}

	want := strings.Split(*conds, ",")
	if *only == "" {
		runCondition("controls (not expected to be blocked)", []variant{
			{name: "calibration_untracked_client_blocked_port", kind: "c", mode: "tcponce", size: 64, timeout: 3 * time.Second, untracked: true},
			{name: "control_tracked_client_unblocked_port", kind: "c", mode: "tcponce", size: 64, timeout: 3 * time.Second, control: true},
		}, nil)
		// The calibration client is outside the cgroup, so every accept in
		// this condition is expected; do not let it look like a leak below.
		totals[len(totals)-1].cond += " [accepts expected: calibration row]"
	}
	if slices.Contains(want, "idle") {
		runCondition("idle", variants, nil)
	}
	if slices.Contains(want, "cpu") {
		n := 2 * runtime.NumCPU()
		var burners []*exec.Cmd
		for range n {
			b := exec.Command(*clientPath, "burn")
			b.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
			if err := b.Start(); err == nil {
				burners = append(burners, b)
			}
		}
		stop := sync.OnceFunc(func() {
			for _, b := range burners {
				_ = b.Process.Kill()
				_, _ = b.Process.Wait()
			}
		})
		cleanups = append(cleanups, stop)
		time.Sleep(500 * time.Millisecond)
		h.settle = 100 * time.Millisecond
		runCondition(fmt.Sprintf("cpu-load(%d spinners/%d cpus)", n, runtime.NumCPU()), variants, stop)
		h.settle = 30 * time.Millisecond
	}

	noiseDir := filepath.Join(scratch, "noise")
	if err := os.Mkdir(noiseDir, 0o755); err != nil {
		return err
	}
	for i := range 6000 {
		if err := os.WriteFile(filepath.Join(noiseDir, fmt.Sprintf("f%05d", i)), nil, 0o644); err != nil {
			return err
		}
	}
	for _, nc := range []struct {
		key, label string
		args       []string
	}{
		{"noise", "job-noise(file_open ~10k/s)", []string{"noise", noiseDir, "10"}},
		{"flood", "job-noise(file_open flood)", []string{"noise", noiseDir}},
	} {
		if !slices.Contains(want, nc.key) {
			continue
		}
		noise := exec.Command(*clientPath, nc.args...)
		noise.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
		if err := noise.Start(); err != nil {
			return fmt.Errorf("start noise: %w", err)
		}
		stop := sync.OnceFunc(func() { _ = noise.Process.Kill(); _, _ = noise.Process.Wait() })
		cleanups = append(cleanups, stop)
		time.Sleep(500 * time.Millisecond)
		runCondition(nc.label, variants, stop)
	}

	sumFile, err := os.Create(filepath.Join(*outDir, "summary.md"))
	if err != nil {
		return err
	}
	defer sumFile.Close()
	sw := bufio.NewWriter(sumFile)
	writeSummary(sw, groups, totals)
	fmt.Fprintf(sw, "control listener (port the rule does not name) accepted %d connections in total.\n", h.controlAccepts.Load())
	if err := sw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "harness: wrote", filepath.Join(*outDir, "summary.md"))
	return nil
}

type lockedWriter struct {
	w  *bufio.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

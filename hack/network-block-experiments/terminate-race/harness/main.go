//go:build linux && terminate_race

// Command harness measures how much data a process can send between a
// network_connect that matches a `terminate` rule and the SIGKILL landing.
//
// It wires the production pipeline in-process, without the Listener /
// JobRegistry layer:
//
//	cgroup/connect4 (BPF) -> ringbuf -> KernelIO -> KernelTracker
//	  -> per-Job EventRecord channel -> job.Job event worker
//	  -> evaluation.EvaluateEvent -> terminateProcess (SIGKILL)
//
// Local experiment only. It tracks one throwaway cgroup, and the terminate
// rule matches only the harness's own listener IP + ports.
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

	"github.com/cicd-sensor/cicd-sensor/internal/agent/job"
	"github.com/cicd-sensor/cicd-sensor/internal/agent/jobscope"
	"github.com/cicd-sensor/cicd-sensor/internal/agent/kerneltracker"
	"github.com/cicd-sensor/cicd-sensor/internal/jobcontext"
	"github.com/cicd-sensor/cicd-sensor/internal/jobevent"
	"github.com/cicd-sensor/cicd-sensor/internal/rule"
)

const (
	cgroupPrefix = "cicd-sensor-terminate-race-"
	marker       = "ENDTOKEN"
)

func monoNs() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

// ---- agent log capture -----------------------------------------------------

type agentLog struct {
	msg    string
	reason string
	mono   int64
}

// captureHandler records terminate_* log lines keyed by pid, stamped with
// CLOCK_MONOTONIC so they are comparable to the client's timestamps.
type captureHandler struct {
	inner slog.Handler
	mu    *sync.Mutex
	byPID map[int64][]agentLog
}

func (h *captureHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}
func (h *captureHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return &captureHandler{inner: h.inner.WithAttrs(a), mu: h.mu, byPID: h.byPID}
}
func (h *captureHandler) WithGroup(n string) slog.Handler {
	return &captureHandler{inner: h.inner.WithGroup(n), mu: h.mu, byPID: h.byPID}
}
func (h *captureHandler) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "terminate_process") {
		now := monoNs()
		entry := agentLog{msg: r.Message, mono: now}
		pid := int64(-1)
		r.Attrs(func(a slog.Attr) bool {
			switch a.Key {
			case "pid":
				pid = a.Value.Int64()
			case "reason":
				entry.reason = a.Value.String()
			}
			return true
		})
		h.mu.Lock()
		h.byPID[pid] = append(h.byPID[pid], entry)
		h.mu.Unlock()
	}
	return h.inner.Handle(ctx, r)
}

func (h *captureHandler) take(pid int64, wait time.Duration) []agentLog {
	deadline := time.Now().Add(wait)
	for {
		h.mu.Lock()
		entries := h.byPID[pid]
		// terminate_process_sent is followed by a group-SIGINT line; wait
		// for that second line so the summary is stable.
		complete := len(entries) >= 2 || (len(entries) == 1 && entries[0].msg != "terminate_process_sent")
		if complete || time.Now().After(deadline) {
			delete(h.byPID, pid)
			h.mu.Unlock()
			return entries
		}
		h.mu.Unlock()
		time.Sleep(200 * time.Microsecond)
	}
}

// ---- listeners -------------------------------------------------------------

type connResult struct {
	bytes      int64
	markerSeen bool
	acceptMono int64
}

func serveTCP(ln net.Listener, results chan<- connResult) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		acceptMono := monoNs()
		go func() {
			defer conn.Close()
			res := connResult{acceptMono: acceptMono}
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
					results <- res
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
	// untracked runs the client outside the job cgroup (calibration: no
	// event, no kill expected).
	untracked bool
}

func baseVariants() []variant {
	return []variant{
		{name: "c_tcp_loop_64B", kind: "c", mode: "tcp", size: 64, timeout: 3 * time.Second},
		{name: "c_tcp_loop_4KiB", kind: "c", mode: "tcp", size: 4096, timeout: 3 * time.Second},
		{name: "c_tcp_loop_1MiB", kind: "c", mode: "tcp", size: 1 << 20, timeout: 3 * time.Second},
		{name: "c_tcp_send_exit_64B", kind: "c", mode: "tcponce", size: 64, timeout: 3 * time.Second},
		{name: "c_fork_send_exit_64B", kind: "c", mode: "fork", size: 64, timeout: 3 * time.Second},
		{name: "c_fork_send_exit_4KiB", kind: "c", mode: "fork", size: 4096, timeout: 3 * time.Second},
		{name: "c_forkzombie_send_exit_64B", kind: "c", mode: "forkzombie", size: 64, timeout: 3 * time.Second},
		{name: "c_udp_connect_loop_64B", kind: "c", mode: "udp", size: 64, udp: true, timeout: 3 * time.Second},
		{name: "c_udp_sendto_loop_64B", kind: "c", mode: "udpsendto", size: 64, udp: true, timeout: 300 * time.Millisecond},
		{name: "curl_post_64B", kind: "curl", size: 64, timeout: 4 * time.Second},
		{name: "curl_post_4KiB", kind: "curl", size: 4096, timeout: 4 * time.Second},
		{name: "bash_devtcp_loop_64B", kind: "bash", size: 64, timeout: 3 * time.Second},
		{name: "bash_devtcp_loop_4KiB", kind: "bash", size: 4096, timeout: 3 * time.Second},
	}
}

var loadVariantNames = []string{"c_tcp_loop_64B", "c_tcp_loop_4KiB", "c_tcp_loop_1MiB", "c_fork_send_exit_64B", "curl_post_4KiB", "bash_devtcp_loop_64B"}
var noiseVariantNames = []string{"c_tcp_loop_64B", "c_tcp_loop_4KiB"}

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
	exit          string // sigkill | sigint | exit0 | exitN | timeout
	connSeen      bool
	bytesRx       int64
	markerRx      bool
	fullDatagrams int64
	bytesSent     uint64
	connectUs     float64 // connect() duration
	killAfterPre  float64 // kill sent, relative to just before connect()
	killAfterPost float64 // kill sent, relative to connect() return (<0: before return)
	aliveAfter    float64 // last successful send, relative to connect() return
	firstDone     float64 // first payload fully handed to kernel, rel. connect() return
	agent         string  // agent terminate log summary
	hasStats      bool
	diedInConnect bool // stamped connect() entry but never its return
	isTCPC        bool
	hasKill       bool
}

const nan = -1e18

// ---- harness ---------------------------------------------------------------

type harness struct {
	clientPath string
	ip         string
	tcpPort    int
	udpPort    int
	cgroupFD   int
	logs       *captureHandler
	tcpResults chan connResult
	udp        *udpCounters
	payloadDir string
	statsFile  *os.File
}

func (h *harness) command(v variant) *exec.Cmd {
	port := h.tcpPort
	if v.udp {
		port = h.udpPort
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
		// Own process group, as CI runners do per step; terminateProcess
		// SIGINTs the group of the offending pid, so this also keeps that
		// signal away from the harness and the user's shell.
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
	r := row{variant: v.name, cond: cond, iter: iter,
		connectUs: nan, killAfterPre: nan, killAfterPost: nan, aliveAfter: nan, firstDone: nan}

	for len(h.tcpResults) > 0 {
		<-h.tcpResults
	}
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

	var acceptMono int64
	if v.udp {
		time.Sleep(5 * time.Millisecond)
		r.bytesRx = h.udp.bytes.Load()
		r.fullDatagrams = h.udp.full.Load()
		r.markerRx = r.fullDatagrams > 0
		r.connSeen = h.udp.datagrams.Load() > 0
	} else {
		select {
		case res := <-h.tcpResults:
			r.connSeen = true
			r.bytesRx = res.bytes
			r.markerRx = res.markerSeen
			acceptMono = res.acceptMono
		case <-time.After(500 * time.Millisecond):
		}
	}
	_ = acceptMono

	entries := h.logs.take(r.eventPID, 300*time.Millisecond)
	var killMono int64
	var parts []string
	for _, e := range entries {
		s := strings.TrimPrefix(e.msg, "terminate_process_")
		if e.reason != "" {
			s += "(" + e.reason + ")"
		}
		parts = append(parts, s)
		if e.msg == "terminate_process_sent" {
			killMono = e.mono
		}
	}
	if len(parts) == 0 {
		parts = []string{"no_terminate_log"}
	}
	r.agent = strings.Join(parts, "+")

	if v.kind == "c" && st.PreConnect != 0 {
		r.hasStats = true
		r.isTCPC = !v.udp
		r.diedInConnect = st.PostConnect == 0
		r.bytesSent = st.BytesSent
		if st.PostConnect != 0 {
			r.connectUs = float64(st.PostConnect-st.PreConnect) / 1e3
			if st.Last != 0 {
				r.aliveAfter = float64(int64(st.Last)-int64(st.PostConnect)) / 1e3
			}
			if st.FirstDone != 0 {
				r.firstDone = float64(int64(st.FirstDone)-int64(st.PostConnect)) / 1e3
			}
		}
		if killMono != 0 {
			r.hasKill = true
			r.killAfterPre = float64(killMono-int64(st.PreConnect)) / 1e3
			if st.PostConnect != 0 {
				r.killAfterPost = float64(killMono-int64(st.PostConnect)) / 1e3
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

func writeSummary(w *bufio.Writer, groups [][]row) {
	fmt.Fprintln(w, "### Outcome and bytes received by the listener")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| variant | condition | n | full payload arrived | any bytes arrived | bytes rx min / p50 / p95 / max | client exit | agent terminate log |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- |")
	for _, g := range groups {
		n := len(g)
		full, anyB := 0, 0
		for _, r := range g {
			if r.markerRx {
				full++
			}
			if r.bytesRx > 0 {
				anyB++
			}
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d (%.1f%%) | %d (%.1f%%) | %s | %s | %s |\n",
			g[0].variant, g[0].cond, n, full, 100*float64(full)/float64(n), anyB, 100*float64(anyB)/float64(n),
			strings.ReplaceAll(dist(g, func(r row) float64 { return float64(r.bytesRx) }), ".0", ""),
			countMap(g, func(r row) string { return r.exit }),
			countMap(g, func(r row) string { return r.agent }))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "### Timing, C client only (microseconds; min / p50 / p95 / max)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "connect() duration and the columns relative to connect() return only exist for runs that survived connect(), so they are biased toward slow kills. 'kill sent after connect() entry' covers every run with a kill.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| variant | condition | killed inside connect() | connect() duration | kill sent after connect() entry | kill sent after connect() return | first payload handed to kernel after connect() return | last successful send after connect() return |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- |")
	for _, g := range groups {
		if !g[0].hasStats && !g[len(g)-1].hasStats {
			continue
		}
		died := 0
		for _, r := range g {
			if r.diedInConnect {
				died++
			}
		}
		fmt.Fprintf(w, "| %s | %s | %d/%d | %s | %s | %s | %s | %s |\n", g[0].variant, g[0].cond, died, len(g),
			dist(g, func(r row) float64 { return r.connectUs }),
			dist(g, func(r row) float64 { return r.killAfterPre }),
			dist(g, func(r row) float64 { return r.killAfterPost }),
			dist(g, func(r row) float64 { return r.firstDone }),
			dist(g, func(r row) float64 { return r.aliveAfter }))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "### Kill latency exceedance, C TCP client (fraction of runs where the kill was sent later than X after connect() entry)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Runs with no kill at all count as exceeding every X.")
	fmt.Fprintln(w)
	thresholds := []float64{100, 250, 500, 1000, 2000, 5000, 20000, 100000}
	fmt.Fprint(w, "| variant | condition | n |")
	for _, th := range thresholds {
		fmt.Fprintf(w, " >%gms |", th/1000)
	}
	fmt.Fprint(w, "\n| --- | --- | --- |")
	for range thresholds {
		fmt.Fprint(w, " --- |")
	}
	fmt.Fprintln(w)
	for _, g := range groups {
		var lat []float64
		for _, r := range g {
			if !r.isTCPC {
				continue
			}
			if r.hasKill {
				lat = append(lat, r.killAfterPre)
			} else {
				lat = append(lat, 1e15)
			}
		}
		if len(lat) == 0 || strings.HasPrefix(g[0].cond, "calibration") {
			continue
		}
		fmt.Fprintf(w, "| %s | %s | %d |", g[0].variant, g[0].cond, len(lat))
		for _, th := range thresholds {
			c := 0
			for _, v := range lat {
				if v > th {
					c++
				}
			}
			fmt.Fprintf(w, " %.1f%% |", 100*float64(c)/float64(len(lat)))
		}
		fmt.Fprintln(w)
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
	clientPath := flag.String("client", "", "path to the compiled C client")
	outDir := flag.String("out", "", "output directory")
	iters := flag.Int("iters", 200, "iterations per variant")
	only := flag.String("variants", "", "comma-separated variant names (default all)")
	withLoad := flag.Bool("load", true, "repeat selected variants under CPU load")
	withNoise := flag.Bool("noise", true, "repeat selected variants with a file_open-heavy sibling in the job cgroup")
	flag.Parse()
	if *clientPath == "" || *outDir == "" {
		return errors.New("-client and -out are required")
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root (BPF load + cgroup creation)")
	}
	// Pdeathsig is tied to the spawning OS thread; pin main so children are
	// only reaped by it when the harness itself dies.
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
	chownOut := func() {
		uid, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
		gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
		if uid > 0 {
			_ = filepath.Walk(*outDir, func(p string, _ os.FileInfo, _ error) error {
				_ = os.Lchown(p, uid, gid)
				return nil
			})
		}
	}
	cleanups = append(cleanups, chownOut)

	// Scratch files (payloads, noise files); removed on exit.
	scratch := filepath.Join(*outDir, "scratch")
	_ = os.RemoveAll(scratch)
	if err := os.Mkdir(scratch, 0o755); err != nil {
		return err
	}
	cleanups = append(cleanups, func() { _ = os.RemoveAll(scratch) })
	if err := os.Chmod(scratch, 0o755); err != nil {
		return err
	}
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
		for range 200 {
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
	capture := &captureHandler{
		inner: slog.NewTextHandler(&lockedWriter{w: logBuf, mu: &logMu}, &slog.HandlerOptions{Level: slog.LevelInfo}),
		mu:    &sync.Mutex{},
		byPID: map[int64][]agentLog{},
	}
	logger := slog.New(capture)

	// Listeners. Loopback only.
	const ip = "127.0.0.1"
	ln, err := net.Listen("tcp4", ip+":0")
	if err != nil {
		return err
	}
	defer ln.Close()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		return err
	}
	defer udpConn.Close()
	_ = udpConn.SetReadBuffer(4 << 20)

	memfd, err := unix.MemfdCreate("terminate-race-stats", 0)
	if err != nil {
		return err
	}
	statsFile := os.NewFile(uintptr(memfd), "stats")
	defer statsFile.Close()
	if err := statsFile.Truncate(4096); err != nil {
		return err
	}

	h := &harness{
		clientPath: *clientPath,
		ip:         ip,
		tcpPort:    ln.Addr().(*net.TCPAddr).Port,
		udpPort:    udpConn.LocalAddr().(*net.UDPAddr).Port,
		cgroupFD:   int(cgroupFile.Fd()),
		logs:       capture,
		tcpResults: make(chan connResult, 4096),
		udp:        &udpCounters{},
		payloadDir: scratch,
		statsFile:  statsFile,
	}
	go serveTCP(ln, h.tcpResults)
	go serveUDP(udpConn, h.udp)

	// Holder keeps the job cgroup populated and gives the agent a pid to bind.
	holder := exec.Command(*clientPath, "hold")
	holder.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
	if err := holder.Start(); err != nil {
		return fmt.Errorf("start holder: %w", err)
	}
	cleanups = append(cleanups, func() { _ = holder.Process.Kill(); _, _ = holder.Process.Wait() })

	// Production kernel pipeline.
	ctx, cancel := context.WithCancel(context.Background())
	tracker, err := kerneltracker.New(logger, endNotifier{logger})
	if err != nil {
		cancel()
		return fmt.Errorf("kerneltracker.New: %w", err)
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

	jobID := jobcontext.GitLabJobIdentity("terminate-race.invalid", "local/terminate-race", strconv.Itoa(os.Getpid()))
	eventCh, err := tracker.RegisterJob(ctx, jobID)
	if err != nil {
		return fmt.Errorf("RegisterJob: %w", err)
	}
	if err := tracker.BindProcessCgroupToJob(ctx, jobID, int32(holder.Process.Pid)); err != nil {
		return fmt.Errorf("BindProcessCgroupToJob: %w", err)
	}

	// One terminate rule, scoped to this run's listener IP + ports. The
	// file_open rules never match; they only give file_open events a
	// realistic per-event CEL cost in the Job worker.
	rules := []rule.Rule{{
		RuleID:    "terminate_race_connect",
		EventType: jobevent.NetworkConnect,
		Condition: fmt.Sprintf(`remote_ip == %q && (remote_port == %d || remote_port == %d)`, ip, h.tcpPort, h.udpPort),
		Action:    rule.RuleActionTerminate,
	}}
	for i := range 30 {
		rules = append(rules, rule.Rule{
			RuleID:    fmt.Sprintf("filler_file_open_%d", i),
			EventType: jobevent.FileOpen,
			Condition: fmt.Sprintf(`path.startsWith("/nonexistent-terminate-race/%d/") && is_write`, i),
			Action:    rule.RuleActionDetect,
		})
	}
	hostScope := jobscope.NewHost()
	hostScope.RuleSets = []rule.RuleSet{{RulesetID: "terminate-race", Rules: rules}}
	hostScope.ResolveRules(jobID)
	theJob := job.NewJob(logger, jobID, jobcontext.JobMetadata{}, "machine", eventCh, 0)
	if err := theJob.SetHostScope(ctx, hostScope); err != nil {
		return fmt.Errorf("SetHostScope: %w", err)
	}

	fmt.Fprintf(os.Stderr, "harness: cgroup=%s tcp=%s:%d udp=%s:%d iters=%d\n", cgroupDir, ip, h.tcpPort, ip, h.udpPort, *iters)

	variants := baseVariants()
	if *only != "" {
		want := strings.Split(*only, ",")
		variants = slices.DeleteFunc(variants, func(v variant) bool { return !slices.Contains(want, v.name) })
	}
	byName := func(names []string) []variant {
		var out []variant
		for _, v := range variants {
			if slices.Contains(names, v.name) {
				out = append(out, v)
			}
		}
		return out
	}

	// Warm-up: prove the pipeline actually kills before measuring anything.
	warm := variant{name: "warmup", kind: "c", mode: "tcp", size: 64, timeout: 3 * time.Second}
	killed := false
	for range 20 {
		if r := h.runOnce(warm, "warmup", 0); r.exit == "sigkill" {
			killed = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !killed {
		return errors.New("warm-up: terminate rule never killed the client; pipeline not working, aborting")
	}

	csvFile, err := os.Create(filepath.Join(*outDir, "raw.csv"))
	if err != nil {
		return err
	}
	defer csvFile.Close()
	cw := csv.NewWriter(csvFile)
	defer cw.Flush()
	_ = cw.Write([]string{"variant", "condition", "iter", "client_pid", "event_pid", "exit", "conn_seen", "bytes_rx", "full_payload_rx", "full_datagrams_rx", "bytes_sent_client", "connect_us", "kill_after_connect_entry_us", "kill_after_connect_return_us", "first_payload_done_after_return_us", "last_send_after_return_us", "agent_log"})

	var groups [][]row
	runGroup := func(v variant, cond string) {
		start := time.Now()
		g := make([]row, 0, *iters)
		for i := range *iters {
			r := h.runOnce(v, cond, i)
			g = append(g, r)
			_ = cw.Write([]string{r.variant, r.cond, strconv.Itoa(r.iter), strconv.Itoa(r.clientPID), strconv.FormatInt(r.eventPID, 10), r.exit,
				strconv.FormatBool(r.connSeen), strconv.FormatInt(r.bytesRx, 10), strconv.FormatBool(r.markerRx), strconv.FormatInt(r.fullDatagrams, 10),
				strconv.FormatUint(r.bytesSent, 10), fmtF(r.connectUs), fmtF(r.killAfterPre), fmtF(r.killAfterPost), fmtF(r.firstDone), fmtF(r.aliveAfter), r.agent})
		}
		groups = append(groups, g)
		fmt.Fprintf(os.Stderr, "harness: %-28s %-12s done in %s\n", v.name, cond, time.Since(start).Round(time.Millisecond))
	}

	if *only == "" {
		runGroup(variant{name: "c_tcp_send_exit_64B", kind: "c", mode: "tcponce", size: 64, timeout: 3 * time.Second, untracked: true},
			"calibration: client outside job cgroup")
	}
	for _, v := range variants {
		runGroup(v, "idle")
	}

	if *withLoad {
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
		for _, v := range byName(loadVariantNames) {
			runGroup(v, fmt.Sprintf("cpu-load(%d spinners/%d cpus)", n, runtime.NumCPU()))
		}
		stop()
	}

	if *withNoise {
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
			label string
			args  []string
		}{
			{"job-noise(file_open ~10k/s)", []string{"noise", noiseDir, "10"}},
			{"job-noise(file_open flood)", []string{"noise", noiseDir}},
		} {
			noise := exec.Command(*clientPath, nc.args...)
			noise.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
			if err := noise.Start(); err != nil {
				return fmt.Errorf("start noise: %w", err)
			}
			stop := sync.OnceFunc(func() { _ = noise.Process.Kill(); _, _ = noise.Process.Wait() })
			cleanups = append(cleanups, stop)
			time.Sleep(500 * time.Millisecond)
			for _, v := range byName(noiseVariantNames) {
				runGroup(v, nc.label)
			}
			stop()
			// Let the Job worker drain the backlog before the next condition.
			for range 600 {
				if theJob.QueuedEvents() == 0 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}

	sumFile, err := os.Create(filepath.Join(*outDir, "summary.md"))
	if err != nil {
		return err
	}
	defer sumFile.Close()
	sw := bufio.NewWriter(sumFile)
	writeSummary(sw, groups)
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

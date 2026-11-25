//go:build linux && dns_race

// Command harness measures the race in a DNS-driven allowlist: a DNS answer
// is observed in BPF, shipped through a ringbuf, parsed in userspace and the
// resolved IP inserted into an `allowed` BPF map. The question is how often
// the client's connect() to that IP runs before the insert.
//
//	fake DNS server (loopback) --answer--> client in test cgroup
//	     cgroup_skb/ingress (BPF) -> events ringbuf -> agent goroutine
//	         -> dnsmessage parse -> allowed.Update(ip)
//	     client: recv answer -> connect(ip) -> cgroup/connect4 (BPF)
//	         -> lookup allowed[ip] -> conns ringbuf {ts, present}
//
// Local experiment only. Standalone BPF object, attached to one throwaway
// cgroup. The connect hook never refuses anything.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	cgroupPrefix = "cicd-sensor-dns-race-"
	dnsIPB       = "127.77.53.1" // port-53 listener for resolv.conf-based clients
	zone         = "dnsrace.test"
	kindDNS      = 1
	kindNoise    = 2
)

func monoNs() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

func ipFor(c uint32) [4]byte {
	return [4]byte{127, 16 + byte(c>>16)&0x0f, byte(c >> 8), byte(c)}
}

// ---- goclient self-mode ----------------------------------------------------

// goClient is the "Go net.Resolver with a custom dialer" variant: the stock
// net.Dialer path with the pure-Go resolver pointed at the fake server.
func goClient(server, name, port string) int {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp4", server)
	}}
	d := net.Dialer{Resolver: r, Timeout: 2 * time.Second}
	conn, err := d.Dial("tcp", net.JoinHostPort(name, port))
	if err == nil {
		_ = conn.Close()
		return 0
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return 12
	}
	return 0 // connection refused is the expected outcome
}

// ---- fake DNS server -------------------------------------------------------

func serveDNS(conn *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		resp := dnsmessage.Header{ID: hdr.ID, Response: true, RecursionDesired: hdr.RecursionDesired, RecursionAvailable: true}
		name := strings.ToLower(q.Name.String())
		label, rest, _ := strings.Cut(name, ".")
		c, convErr := strconv.ParseUint(strings.TrimPrefix(label, "q"), 10, 32)
		known := convErr == nil && rest == zone+"." && strings.HasPrefix(label, "q") && c < 1<<20
		if !known {
			resp.RCode = dnsmessage.RCodeNameError
		}
		b := dnsmessage.NewBuilder(make([]byte, 0, 512), resp)
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		// AAAA and everything else: NOERROR with no answers (NODATA).
		if known && q.Type == dnsmessage.TypeA && q.Class == dnsmessage.ClassINET {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.AResource{A: ipFor(uint32(c))})
		}
		msg, err := b.Finish()
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(msg, addr)
	}
}

// ---- agent + measurement readers ------------------------------------------

type agentRec struct {
	ansTs  int64 // BPF ktime at cgroup_skb/ingress
	readTs int64 // userspace: record returned by ringbuf reader
	preTs  int64 // userspace: just before allowed.Update
	postTs int64 // userspace: allowed.Update returned
}

type connRec struct {
	ts       int64
	pid      uint32
	port     uint16
	present  bool
	sockType uint8
	count    int
}

type state struct {
	mu        sync.Mutex
	agent     map[[4]byte]agentRec
	conns     map[[4]byte]connRec
	noiseCost atomic.Int64 // synthetic ns of work per noise event
	noiseSeen atomic.Int64
	lastEvent atomic.Int64
	allowed   *ebpf.Map
}

// runAgent is the simulated option-(c) userspace path. It inserts directly
// from the ringbuf reader goroutine, which is the best case: no extra channel
// hop to a KernelTracker reactor or Job worker.
func (s *state) runAgent(rd *ringbuf.Reader) {
	var rec ringbuf.Record
	one := uint8(1)
	for {
		if err := rd.ReadInto(&rec); err != nil {
			return
		}
		readTs := monoNs()
		s.lastEvent.Store(readTs)
		raw := rec.RawSample
		if len(raw) < 16 {
			continue
		}
		kind := binary.LittleEndian.Uint32(raw[0:4])
		if kind == kindNoise {
			s.noiseSeen.Add(1)
			if cost := s.noiseCost.Load(); cost > 0 {
				for end := readTs + cost; monoNs() < end; {
				}
			}
			continue
		}
		if kind != kindDNS {
			continue
		}
		plen := int(binary.LittleEndian.Uint32(raw[4:8]))
		ansTs := int64(binary.LittleEndian.Uint64(raw[8:16]))
		if plen > len(raw)-16 {
			continue
		}
		var p dnsmessage.Parser
		if _, err := p.Start(raw[16 : 16+plen]); err != nil {
			continue
		}
		if err := p.SkipAllQuestions(); err != nil {
			continue
		}
		for {
			h, err := p.AnswerHeader()
			if err != nil {
				break
			}
			if h.Type != dnsmessage.TypeA {
				if p.SkipAnswer() != nil {
					break
				}
				continue
			}
			a, err := p.AResource()
			if err != nil {
				break
			}
			if a.A[0] != 127 || a.A[1]&0xf0 != 16 {
				continue
			}
			preTs := monoNs()
			err = s.allowed.Update(a.A, one, ebpf.UpdateAny)
			postTs := monoNs()
			if err != nil {
				continue
			}
			s.mu.Lock()
			if _, dup := s.agent[a.A]; !dup {
				s.agent[a.A] = agentRec{ansTs: ansTs, readTs: readTs, preTs: preTs, postTs: postTs}
			}
			s.mu.Unlock()
		}
	}
}

func (s *state) runConns(rd *ringbuf.Reader) {
	var rec ringbuf.Record
	for {
		if err := rd.ReadInto(&rec); err != nil {
			return
		}
		raw := rec.RawSample
		if len(raw) < 20 {
			continue
		}
		var ip [4]byte
		copy(ip[:], raw[8:12])
		c := connRec{
			ts:       int64(binary.LittleEndian.Uint64(raw[0:8])),
			pid:      binary.LittleEndian.Uint32(raw[12:16]),
			port:     binary.LittleEndian.Uint16(raw[16:18]),
			present:  raw[18] != 0,
			sockType: raw[19],
			count:    1,
		}
		s.mu.Lock()
		if prev, ok := s.conns[ip]; ok {
			prev.count++
			s.conns[ip] = prev // keep the first connect
		} else {
			s.conns[ip] = c
		}
		s.mu.Unlock()
	}
}

func (s *state) waitConn(ip [4]byte, wait time.Duration) (connRec, bool) {
	deadline := time.Now().Add(wait)
	for {
		s.mu.Lock()
		c, ok := s.conns[ip]
		s.mu.Unlock()
		if ok || time.Now().After(deadline) {
			return c, ok
		}
		time.Sleep(200 * time.Microsecond)
	}
}

func (s *state) waitAgent(ip [4]byte, wait time.Duration) (agentRec, bool) {
	deadline := time.Now().Add(wait)
	for {
		s.mu.Lock()
		a, ok := s.agent[ip]
		s.mu.Unlock()
		if ok || time.Now().After(deadline) {
			return a, ok
		}
		time.Sleep(200 * time.Microsecond)
	}
}

func (s *state) forget(ip [4]byte) {
	s.mu.Lock()
	delete(s.agent, ip)
	delete(s.conns, ip)
	s.mu.Unlock()
	_ = s.allowed.Delete(ip)
}

// ---- variants --------------------------------------------------------------

type variant struct {
	name    string
	kind    string // cblock | cspin | cgai | go | python | curl
	mountNS bool   // needs private resolv.conf + nsswitch.conf
	timeout time.Duration
}

func allVariants() []variant {
	return []variant{
		{name: "c_raw_blocking_recv", kind: "cblock", timeout: 4 * time.Second},
		{name: "c_raw_spin_recv", kind: "cspin", timeout: 4 * time.Second},
		{name: "c_getaddrinfo", kind: "cgai", mountNS: true, timeout: 6 * time.Second},
		{name: "go_dialer_resolver", kind: "go", timeout: 6 * time.Second},
		{name: "python_create_connection", kind: "python", mountNS: true, timeout: 6 * time.Second},
		{name: "curl_getaddrinfo", kind: "curl", mountNS: true, timeout: 6 * time.Second},
	}
}

const pyScript = `import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
except OSError:
    pass
`

// nsScript runs in a private mount namespace (CLONE_NEWNS, propagation
// private), so the bind mounts are invisible to the host and vanish with the
// process.
const nsScript = `mount --bind "$1" /etc/resolv.conf && mount --bind "$2" /etc/nsswitch.conf && shift 2 && exec "$@"`

type harness struct {
	st          *state
	clientPath  string
	self        string
	dnsPortA    int
	connectPort int
	cgroupFD    int
	statsFile   *os.File
	resolvConf  string
	nsswitch    string
	next        uint32
	counters    *ebpf.Map
}

func (h *harness) command(v variant, name string) *exec.Cmd {
	cp := strconv.Itoa(h.connectPort)
	var argv []string
	switch v.kind {
	case "cblock":
		argv = []string{h.clientPath, "dns", "block", "127.0.0.1", strconv.Itoa(h.dnsPortA), name, cp}
	case "cspin":
		argv = []string{h.clientPath, "dns", "spin", "127.0.0.1", strconv.Itoa(h.dnsPortA), name, cp}
	case "cgai":
		argv = []string{h.clientPath, "gai", name, cp}
	case "go":
		argv = []string{h.self, "goclient", fmt.Sprintf("127.0.0.1:%d", h.dnsPortA), name, cp}
	case "python":
		argv = []string{"/usr/bin/python3", "-c", pyScript, name, cp}
	case "curl":
		argv = []string{"/usr/bin/curl", "-q", "-s", "-o", "/dev/null", "--max-time", "2", "--noproxy", "*", fmt.Sprintf("http://%s:%s/", name, cp)}
	}
	attr := &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
	if v.mountNS {
		argv = append([]string{"/bin/sh", "-c", nsScript, "_", h.resolvConf, h.nsswitch}, argv...)
		attr.Unshareflags = syscall.CLONE_NEWNS
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent"}
	cmd.ExtraFiles = []*os.File{h.statsFile}
	cmd.SysProcAttr = attr
	return cmd
}

type clientStats struct {
	QuerySent, Answer, PreConnect, PostConnect uint64
	ConnectErrno                               int64
	Spins                                      uint64
	Pad                                        [2]uint64
}

func (h *harness) readStats() clientStats {
	var raw [64]byte
	var st clientStats
	if _, err := h.statsFile.ReadAt(raw[:], 0); err != nil {
		return st
	}
	st.QuerySent = binary.LittleEndian.Uint64(raw[0:])
	st.Answer = binary.LittleEndian.Uint64(raw[8:])
	st.PreConnect = binary.LittleEndian.Uint64(raw[16:])
	st.PostConnect = binary.LittleEndian.Uint64(raw[24:])
	st.ConnectErrno = int64(binary.LittleEndian.Uint64(raw[32:]))
	st.Spins = binary.LittleEndian.Uint64(raw[40:])
	return st
}

type row struct {
	variant, cond string
	iter          int
	ip            string
	exit          string
	connSeen      bool
	present       bool
	sockType      uint8
	connCount     int
	inserted      bool // agent insert observed within the wait
	connTs        int64
	agent         agentRec
	client        clientStats
}

const nan = -1e18

func (r row) ansToConnect() float64 {
	if !r.connSeen || !r.inserted {
		return nan
	}
	return float64(r.connTs-r.agent.ansTs) / 1e3
}
func (r row) ansToRead() float64 {
	if !r.inserted {
		return nan
	}
	return float64(r.agent.readTs-r.agent.ansTs) / 1e3
}
func (r row) ansToInserted() float64 {
	if !r.inserted {
		return nan
	}
	return float64(r.agent.postTs-r.agent.ansTs) / 1e3
}

// margin is connect entry minus insert completion; negative means the
// connect ran first (a false block under enforcement).
func (r row) margin() float64 {
	if !r.connSeen || !r.inserted {
		return nan
	}
	return float64(r.connTs-r.agent.postTs) / 1e3
}

func (h *harness) runOnce(v variant, cond string, iter int, agentWait time.Duration) row {
	c := h.next
	h.next++
	ip := ipFor(c)
	name := fmt.Sprintf("q%d.%s", c, zone)
	r := row{variant: v.name, cond: cond, iter: iter, ip: net.IP(ip[:]).String()}
	var zero [64]byte
	_, _ = h.statsFile.WriteAt(zero[:], 0)

	cmd := h.command(v, name)
	if err := cmd.Start(); err != nil {
		r.exit = "starterr:" + err.Error()
		return r
	}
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
		r.exit = "sig" + strconv.Itoa(int(ws.Signal()))
	default:
		r.exit = "exit" + strconv.Itoa(ws.ExitStatus())
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)

	r.client = h.readStats()
	if cr, ok := h.st.waitConn(ip, 300*time.Millisecond); ok {
		r.connSeen = true
		r.present = cr.present
		r.sockType = cr.sockType
		r.connTs = cr.ts
	}
	if ar, ok := h.st.waitAgent(ip, agentWait); ok {
		r.inserted = true
		r.agent = ar
	}
	// Re-read: the client may have connected more than once.
	h.st.mu.Lock()
	r.connCount = h.st.conns[ip].count
	h.st.mu.Unlock()
	h.st.forget(ip)
	return r
}

func (h *harness) counter(idx uint32) uint64 {
	var v uint64
	_ = h.counters.Lookup(idx, &v)
	return v
}

// ---- summary ---------------------------------------------------------------

type group struct {
	rows                               []row
	dnsDropped, noiseSub, noiseDropped uint64
	elapsed                            time.Duration
	agentWait                          time.Duration
}

func pct(sorted []float64, p float64) float64 {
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
	return fmt.Sprintf("%s / %s / %s / %s (n=%d)", fmtF(vals[0]), fmtF(pct(vals, 0.5)), fmtF(pct(vals, 0.95)), fmtF(vals[len(vals)-1]), len(vals))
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

func writeSummary(w *bufio.Writer, groups []group) {
	fmt.Fprintln(w, "### False-block rate (measured in BPF at connect() entry)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "`absent at connect` is the `allowed` map lookup result inside the cgroup/connect4 hook. The percentage is over iterations where a connect was observed. `never inserted` = the agent had not inserted the IP by the end of the per-iteration wait (answer dropped by a full ringbuf, or still queued).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| variant | condition | n | connect observed | absent at connect (false block) | never inserted within wait | DNS answers dropped (ringbuf full) | noise events/s submitted (dropped/s) | timestamp inconsistencies | client exit |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
	for _, g := range groups {
		n := len(g.rows)
		conn, absent, never, incons := 0, 0, 0, 0
		for _, r := range g.rows {
			if !r.inserted {
				never++
			}
			if !r.connSeen {
				continue
			}
			conn++
			if !r.present {
				absent++
			}
			if r.inserted && ((r.present && r.connTs < r.agent.preTs) || (!r.present && r.connTs > r.agent.postTs)) {
				incons++
			}
		}
		rate := "n/a"
		if conn > 0 {
			rate = fmt.Sprintf("%d (%.1f%%)", absent, 100*float64(absent)/float64(conn))
		}
		secs := g.elapsed.Seconds()
		fmt.Fprintf(w, "| %s | %s | %d | %d | %s | %d (wait %s) | %d | %.0f (%.0f) | %d | %s |\n",
			g.rows[0].variant, g.rows[0].cond, n, conn, rate, never, g.agentWait, g.dnsDropped,
			float64(g.noiseSub)/secs, float64(g.noiseDropped)/secs, incons,
			countMap(g.rows, func(r row) string { return r.exit }))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "### Timing (microseconds; min / p50 / p95 / max)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "All columns need the agent's record for the answer (it carries the BPF answer timestamp), so iterations whose answer was never inserted within the wait are excluded here and counted in the table above. `connect - inserted` < 0 means connect() entered the hook before the insert returned.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| variant | condition | answer seen in BPF -> connect() entry (client reaction) | answer seen in BPF -> agent read from ringbuf | answer seen in BPF -> inserted in map (agent reaction) | connect() entry - inserted (margin) |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- |")
	for _, g := range groups {
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", g.rows[0].variant, g.rows[0].cond,
			dist(g.rows, row.ansToConnect), dist(g.rows, row.ansToRead), dist(g.rows, row.ansToInserted), dist(g.rows, row.margin))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "### How late was the insert? (fraction of observed connects where the insert completed more than X after connect() entry)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "`>0` equals the timestamp-derived false-block rate. Connects whose IP was never inserted within the wait count as exceeding every X.")
	fmt.Fprintln(w)
	thresholds := []float64{0, 50, 100, 250, 500, 1000, 5000, 20000, 100000, 1000000}
	labels := []string{">0", ">50us", ">100us", ">250us", ">500us", ">1ms", ">5ms", ">20ms", ">100ms", ">1s"}
	fmt.Fprint(w, "| variant | condition | n |")
	for _, l := range labels {
		fmt.Fprintf(w, " %s |", l)
	}
	fmt.Fprint(w, "\n| --- | --- | --- |")
	for range labels {
		fmt.Fprint(w, " --- |")
	}
	fmt.Fprintln(w)
	for _, g := range groups {
		var late []float64
		for _, r := range g.rows {
			if !r.connSeen {
				continue
			}
			if r.inserted {
				late = append(late, -r.margin())
			} else {
				late = append(late, 1e15)
			}
		}
		if len(late) == 0 {
			continue
		}
		fmt.Fprintf(w, "| %s | %s | %d |", g.rows[0].variant, g.rows[0].cond, len(late))
		for _, th := range thresholds {
			c := 0
			for _, v := range late {
				if v > th {
					c++
				}
			}
			fmt.Fprintf(w, " %.1f%% |", 100*float64(c)/float64(len(late)))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "### C client userspace view (microseconds; min / p50 / p95 / max)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| variant | condition | answer returned to client -> just before connect() | connect() syscall duration |")
	fmt.Fprintln(w, "| --- | --- | --- | --- |")
	for _, g := range groups {
		if !strings.HasPrefix(g.rows[0].variant, "c_") {
			continue
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s |\n", g.rows[0].variant, g.rows[0].cond,
			dist(g.rows, func(r row) float64 {
				if r.client.Answer == 0 || r.client.PreConnect == 0 {
					return nan
				}
				return float64(r.client.PreConnect-r.client.Answer) / 1e3
			}),
			dist(g.rows, func(r row) float64 {
				if r.client.PostConnect == 0 || r.client.PreConnect == 0 {
					return nan
				}
				return float64(r.client.PostConnect-r.client.PreConnect) / 1e3
			}))
	}
	fmt.Fprintln(w)
}

// ---- main ------------------------------------------------------------------

func main() {
	if len(os.Args) == 5 && os.Args[1] == "goclient" {
		os.Exit(goClient(os.Args[2], os.Args[3], os.Args[4]))
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "harness:", err)
		os.Exit(1)
	}
}

func run() (retErr error) {
	clientPath := flag.String("client", "", "path to the compiled C client")
	bpfPath := flag.String("bpf", "", "path to dnsrace.bpf.o")
	outDir := flag.String("out", "", "output directory")
	iters := flag.Int("iters", 200, "iterations per variant")
	only := flag.String("variants", "", "comma-separated variant names (default all)")
	withLoad := flag.Bool("load", true, "repeat under CPU load")
	withNoise := flag.Bool("noise", true, "repeat with a sibling flooding the shared ringbuf")
	synthCostUs := flag.Int("synthetic-cost-us", 20, "synthetic per-noise-event agent work for the 'slow consumer' conditions")
	flag.Parse()
	if *clientPath == "" || *outDir == "" || *bpfPath == "" {
		return errors.New("-client, -bpf and -out are required")
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root (BPF load + cgroup creation)")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Pdeathsig is tied to the spawning OS thread; pin main.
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
	cleanups = append(cleanups, func() {
		uid, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
		gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
		if uid > 0 {
			_ = filepath.Walk(*outDir, func(p string, _ os.FileInfo, _ error) error {
				_ = os.Lchown(p, uid, gid)
				return nil
			})
		}
	})

	scratch := filepath.Join(*outDir, "scratch")
	_ = os.RemoveAll(scratch)
	if err := os.Mkdir(scratch, 0o755); err != nil {
		return err
	}
	cleanups = append(cleanups, func() { _ = os.RemoveAll(scratch) })
	resolvConf := filepath.Join(scratch, "resolv.conf")
	nsswitch := filepath.Join(scratch, "nsswitch.conf")
	if err := os.WriteFile(resolvConf, []byte("nameserver "+dnsIPB+"\noptions timeout:1 attempts:1\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(nsswitch, []byte("hosts: files dns\n"), 0o644); err != nil {
		return err
	}

	// Throwaway test cgroup directly under the cgroup v2 root.
	const cgroupRoot = "/sys/fs/cgroup"
	stale, _ := filepath.Glob(filepath.Join(cgroupRoot, cgroupPrefix+"*"))
	for _, dir := range stale {
		_ = os.Remove(dir) // rmdir; only succeeds when empty
	}
	cgroupDir := filepath.Join(cgroupRoot, cgroupPrefix+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(cgroupDir, 0o755); err != nil {
		return fmt.Errorf("mkdir test cgroup: %w", err)
	}
	cleanups = append(cleanups, func() {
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

	// Fake DNS server: loopback only.
	dnsA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer dnsA.Close()
	dnsB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(dnsIPB), Port: 53})
	if err != nil {
		return fmt.Errorf("listen %s:53: %w", dnsIPB, err)
	}
	defer dnsB.Close()
	go serveDNS(dnsA)
	go serveDNS(dnsB)
	dnsPortA := dnsA.LocalAddr().(*net.UDPAddr).Port

	// Reserve a TCP port on 127.0.0.1. Clients connect to 127.16.x.y:port,
	// where nothing listens: connection refused, on loopback. Holding the
	// listener guarantees no wildcard listener owns the port.
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer reserve.Close()
	connectPort := reserve.Addr().(*net.TCPAddr).Port
	// Noise port: the noise sibling binds it itself.
	tmpUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	noisePort := tmpUDP.LocalAddr().(*net.UDPAddr).Port
	_ = tmpUDP.Close()

	// BPF: standalone object, never pinned; links die with this process.
	spec, err := ebpf.LoadCollectionSpec(*bpfPath)
	if err != nil {
		return fmt.Errorf("load bpf spec: %w", err)
	}
	for name, val := range map[string]uint16{"dns_port_a": uint16(dnsPortA), "dns_port_b": 53, "noise_port": uint16(noisePort)} {
		if err := spec.Variables[name].Set(val); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	// Same sizing rule as production kernelio (4 MiB per CPU, min 8 MiB, pow2).
	rbSize := uint32(8 << 20)
	for uint64(rbSize) < uint64(runtime.NumCPU())*(4<<20) {
		rbSize <<= 1
	}
	spec.Maps["events"].MaxEntries = rbSize
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load bpf: %w", err)
	}
	cleanups = append(cleanups, coll.Close)
	lIngress, err := link.AttachCgroup(link.CgroupOptions{Path: cgroupDir, Attach: ebpf.AttachCGroupInetIngress, Program: coll.Programs["dnsrace_ingress"]})
	if err != nil {
		return fmt.Errorf("attach ingress: %w", err)
	}
	cleanups = append(cleanups, func() { _ = lIngress.Close() })
	lConnect, err := link.AttachCgroup(link.CgroupOptions{Path: cgroupDir, Attach: ebpf.AttachCGroupInet4Connect, Program: coll.Programs["dnsrace_connect4"]})
	if err != nil {
		return fmt.Errorf("attach connect4: %w", err)
	}
	cleanups = append(cleanups, func() { _ = lConnect.Close() })

	st := &state{agent: map[[4]byte]agentRec{}, conns: map[[4]byte]connRec{}, allowed: coll.Maps["allowed"]}
	evReader, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		return err
	}
	cleanups = append(cleanups, func() { _ = evReader.Close() })
	connReader, err := ringbuf.NewReader(coll.Maps["conns"])
	if err != nil {
		return err
	}
	cleanups = append(cleanups, func() { _ = connReader.Close() })
	go st.runAgent(evReader)
	go st.runConns(connReader)

	memfd, err := unix.MemfdCreate("dns-race-stats", 0)
	if err != nil {
		return err
	}
	statsFile := os.NewFile(uintptr(memfd), "stats")
	defer statsFile.Close()
	if err := statsFile.Truncate(4096); err != nil {
		return err
	}

	h := &harness{st: st, clientPath: *clientPath, self: self, dnsPortA: dnsPortA, connectPort: connectPort,
		cgroupFD: int(cgroupFile.Fd()), statsFile: statsFile, resolvConf: resolvConf, nsswitch: nsswitch, counters: coll.Maps["counters"]}

	holder := exec.Command(*clientPath, "hold")
	holder.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
	if err := holder.Start(); err != nil {
		return fmt.Errorf("start holder: %w", err)
	}
	cleanups = append(cleanups, func() { _ = holder.Process.Kill(); _, _ = holder.Process.Wait() })

	fmt.Fprintf(os.Stderr, "harness: cgroup=%s dns=127.0.0.1:%d,%s:53 connect-port=%d noise-port=%d ringbuf=%dMiB iters=%d\n",
		cgroupDir, dnsPortA, dnsIPB, connectPort, noisePort, rbSize>>20, *iters)

	variants := allVariants()
	if *only != "" {
		want := strings.Split(*only, ",")
		variants = slices.DeleteFunc(variants, func(v variant) bool { return !slices.Contains(want, v.name) })
	}
	byName := func(names ...string) []variant {
		var out []variant
		for _, v := range variants {
			if slices.Contains(names, v.name) {
				out = append(out, v)
			}
		}
		return out
	}

	// Warm-up: prove every variant produces an observed connect and an
	// insert before measuring anything. A variant that cannot is skipped.
	var usable []variant
	var skipped []string
	for _, v := range variants {
		ok := false
		for range 5 {
			r := h.runOnce(v, "warmup", 0, 2*time.Second)
			if r.connSeen && r.inserted {
				ok = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if ok {
			usable = append(usable, v)
		} else {
			skipped = append(skipped, v.name)
			fmt.Fprintf(os.Stderr, "harness: SKIP %s: warm-up never produced connect+insert\n", v.name)
		}
	}
	variants = usable
	if len(variants) == 0 {
		return errors.New("warm-up: no variant works; pipeline broken, aborting")
	}

	csvFile, err := os.Create(filepath.Join(*outDir, "raw.csv"))
	if err != nil {
		return err
	}
	defer csvFile.Close()
	cw := csv.NewWriter(csvFile)
	defer cw.Flush()
	_ = cw.Write([]string{"variant", "condition", "iter", "ip", "exit", "connect_seen", "present_at_connect", "sock_type", "connect_count",
		"inserted_within_wait", "connect_ktime_ns", "answer_ktime_ns", "agent_read_ns", "agent_pre_update_ns", "agent_post_update_ns",
		"client_answer_ns", "client_pre_connect_ns", "client_post_connect_ns", "client_connect_errno", "client_spins"})

	var groups []group
	runGroup := func(v variant, cond string, agentWait time.Duration) {
		start := time.Now()
		d0, n0, nd0 := h.counter(1), h.counter(2), h.counter(3)
		g := group{agentWait: agentWait}
		for i := range *iters {
			r := h.runOnce(v, cond, i, agentWait)
			g.rows = append(g.rows, r)
			i64 := func(v int64) string { return strconv.FormatInt(v, 10) }
			u64 := func(v uint64) string { return strconv.FormatUint(v, 10) }
			_ = cw.Write([]string{r.variant, r.cond, strconv.Itoa(r.iter), r.ip, r.exit, strconv.FormatBool(r.connSeen), strconv.FormatBool(r.present),
				strconv.Itoa(int(r.sockType)), strconv.Itoa(r.connCount), strconv.FormatBool(r.inserted), i64(r.connTs), i64(r.agent.ansTs),
				i64(r.agent.readTs), i64(r.agent.preTs), i64(r.agent.postTs), u64(r.client.Answer), u64(r.client.PreConnect), u64(r.client.PostConnect),
				i64(r.client.ConnectErrno), u64(r.client.Spins)})
		}
		g.elapsed = time.Since(start)
		g.dnsDropped, g.noiseSub, g.noiseDropped = h.counter(1)-d0, h.counter(2)-n0, h.counter(3)-nd0
		groups = append(groups, g)
		fmt.Fprintf(os.Stderr, "harness: %-26s %-44s done in %s\n", v.name, cond, g.elapsed.Round(time.Millisecond))
	}

	for _, v := range variants {
		runGroup(v, "idle", 2*time.Second)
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
		for _, v := range variants {
			runGroup(v, fmt.Sprintf("cpu-load(%d spinners/%d cpus)", n, runtime.NumCPU()), 2*time.Second)
		}
		stop()
	}

	if *withNoise {
		cost := time.Duration(*synthCostUs) * time.Microsecond
		for _, nc := range []struct {
			label     string
			args      []string
			cost      time.Duration
			agentWait time.Duration
			variants  []variant
		}{
			{"ringbuf-noise(~10k/s), fast consumer", []string{"noise", strconv.Itoa(noisePort), "10"}, 0, 2 * time.Second, variants},
			{"ringbuf-noise(flood), fast consumer", []string{"noise", strconv.Itoa(noisePort)}, 0, 2 * time.Second,
				byName("c_raw_blocking_recv", "c_raw_spin_recv", "c_getaddrinfo", "curl_getaddrinfo")},
			{fmt.Sprintf("ringbuf-noise(~10k/s), SYNTHETIC %s/event consumer", cost), []string{"noise", strconv.Itoa(noisePort), "10"}, cost, 2 * time.Second,
				byName("c_raw_blocking_recv", "c_getaddrinfo", "curl_getaddrinfo")},
			{fmt.Sprintf("ringbuf-noise(flood), SYNTHETIC %s/event consumer", cost), []string{"noise", strconv.Itoa(noisePort)}, cost, 500 * time.Millisecond,
				byName("c_raw_blocking_recv", "curl_getaddrinfo")},
		} {
			st.noiseCost.Store(int64(nc.cost))
			noise := exec.Command(*clientPath, nc.args...)
			noise.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: h.cgroupFD, Pdeathsig: syscall.SIGKILL}
			if err := noise.Start(); err != nil {
				return fmt.Errorf("start noise: %w", err)
			}
			stop := sync.OnceFunc(func() { _ = noise.Process.Kill(); _, _ = noise.Process.Wait() })
			cleanups = append(cleanups, stop)
			time.Sleep(500 * time.Millisecond)
			for _, v := range nc.variants {
				runGroup(v, nc.label, nc.agentWait)
			}
			stop()
			// Drop the synthetic cost and let the agent drain the backlog.
			st.noiseCost.Store(0)
			for range 1200 {
				if monoNs()-st.lastEvent.Load() > int64(300*time.Millisecond) {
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
	if len(skipped) > 0 {
		fmt.Fprintf(sw, "Skipped variants (warm-up failed): %s\n\n", strings.Join(skipped, ", "))
	}
	writeSummary(sw, groups)
	if err := sw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "harness: wrote", filepath.Join(*outDir, "summary.md"))
	return nil
}

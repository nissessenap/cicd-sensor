//go:build linux && block_race

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// TEST-NET-1 (RFC 5737). The tools run in an empty network namespace, so
// even an unblocked connect to these cannot leave the machine.
const (
	toolsBlockedIP = "192.0.2.10"
	toolsControlIP = "192.0.2.11"
	toolsPort      = 8080
	toolsPath      = "/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin"
)

type toolsEnv struct {
	outDir, scratch string
	cgroupFD        int
	tap             *eventTap
	drain           func(time.Duration) bool
	hitCount        func() int64
	logs            *countingHandler
	uid, gid        int
	clientPath      string
	statsFile       *os.File
	readStats       func() clientStats
	only            string
}

type toolSpec struct {
	name    string
	argv    []string
	env     []string
	setup   [][]string // commands run first, untracked by the result (no network)
	timeout time.Duration
}

type toolResult struct {
	Tool             string   `json:"tool"`
	Run              int      `json:"run"`
	Argv             []string `json:"argv"`
	Exit             string   `json:"exit"`
	DurationMs       int64    `json:"duration_ms"`
	BlockedConnects  int      `json:"blocked_connects"`
	BlockedAtMs      []int64  `json:"blocked_at_ms"`
	BlockedBy        []string `json:"blocked_exec_paths"`
	OtherConnects    []string `json:"other_connect_events"`
	HitDelta         int64    `json:"block_hit_delta"`
	RingbufDropDelta int64    `json:"ringbuf_samples_dropped"`
	OutputTail       string   `json:"output_tail"`
}

func runTools(te toolsEnv) error {
	if te.uid <= 0 {
		return errors.New("tools mode needs SUDO_UID: tools run as the invoking user, not root")
	}
	// Empty anonymous network namespace for this (locked) thread and every
	// child it spawns. It has no name, no veth and no route; it disappears
	// with the process.
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("unshare netns: %w", err)
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		return fmt.Errorf("lo up: %w: %s", err, out)
	}
	routes, _ := exec.Command("ip", "-4", "route", "show", "table", "all").CombinedOutput()
	links, _ := exec.Command("ip", "-br", "link").CombinedOutput()
	if n := len(strings.Fields(string(links))); n == 0 || !strings.HasPrefix(string(links), "lo") || strings.Count(strings.TrimSpace(string(links)), "\n") != 0 {
		return fmt.Errorf("tools namespace is not empty, refusing to run: %s", links)
	}

	base := filepath.Join(te.scratch, "tools")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	_ = os.Chown(te.scratch, te.uid, te.gid)
	_ = os.Chown(base, te.uid, te.gid)

	sumFile, err := os.Create(filepath.Join(te.outDir, "tools.md"))
	if err != nil {
		return err
	}
	defer sumFile.Close()
	w := bufio.NewWriter(sumFile)
	defer w.Flush()
	fmt.Fprintf(w, "namespace links:\n```\n%s```\nnamespace IPv4 routes (all tables):\n```\n%s```\n\n", links, routes)

	// Sanity: the C client sees EPERM for the blocked address and
	// ENETUNREACH for an address the rule does not name.
	for _, target := range []string{toolsBlockedIP, toolsControlIP} {
		var zero [64]byte
		_, _ = te.statsFile.WriteAt(zero[:], 0)
		cmd := exec.Command(te.clientPath, "tcponce", target, strconv.Itoa(toolsPort), "64")
		cmd.ExtraFiles = []*os.File{te.statsFile}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: te.cgroupFD, Pdeathsig: syscall.SIGKILL}
		_ = cmd.Run()
		st := te.readStats()
		fmt.Fprintf(w, "sanity: C client connect() to %s:%d -> errno %s\n\n", target, toolsPort, errnoName(st.ConnectErrno))
		want := int64(syscall.EPERM)
		if target == toolsControlIP {
			want = int64(syscall.ENETUNREACH)
		}
		if st.ConnectErrno != want {
			return fmt.Errorf("sanity: connect to %s gave errno %d, want %d; aborting", target, st.ConnectErrno, want)
		}
	}
	te.drain(5 * time.Second)
	te.tap.take()

	url := fmt.Sprintf("http://%s:%d", toolsBlockedIP, toolsPort)
	ctlURL := fmt.Sprintf("http://%s:%d", toolsControlIP, toolsPort)
	specs := []toolSpec{
		{name: "curl", argv: []string{"curl", "-sS", "-o", "/dev/null", "--noproxy", "*", "--max-time", "60", url + "/"}},
		{name: "curl --retry 3", argv: []string{"curl", "-sS", "-o", "/dev/null", "--noproxy", "*", "--retry", "3", "--max-time", "60", url + "/"}},
		{name: "curl --retry 3 --retry-all-errors", argv: []string{"curl", "-sS", "-o", "/dev/null", "--noproxy", "*", "--retry", "3", "--retry-all-errors", "--max-time", "60", url + "/"}},
		{name: "curl (control: unblocked, unroutable IP)", argv: []string{"curl", "-sS", "-o", "/dev/null", "--noproxy", "*", "--max-time", "60", ctlURL + "/"}},
		{name: "wget (wget2 defaults)", argv: []string{"wget", "-O", "/dev/null", url + "/file"}},
		{name: "wget --tries=3", argv: []string{"wget", "--tries=3", "-O", "/dev/null", url + "/file"}},
		{name: "python urllib", argv: []string{"python3", "-c", "import urllib.request; urllib.request.urlopen('" + url + "/', timeout=30).read()"}},
		{name: "python requests", argv: []string{"python3", "-c", "import requests; requests.get('" + url + "/', timeout=30)"}},
		{name: "pip download", argv: []string{"python3", "-m", "pip", "download", "--no-deps", "--no-input", "--disable-pip-version-check",
			"--index-url", url + "/simple", "--trusted-host", toolsBlockedIP, "-d", "dl", "requests"}},
		{name: "npm install", argv: []string{"npm", "install", "left-pad", "--registry=" + url + "/", "--no-audit", "--no-fund", "--no-update-notifier"},
			setup: [][]string{{"sh", "-c", `printf '{"name":"t","version":"1.0.0"}' > package.json`}}},
		{name: "go get (GOPROXY)", argv: []string{"go", "get", "golang.org/x/text@v0.14.0"},
			env:   []string{"GOPROXY=" + url, "GOSUMDB=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOTELEMETRY=off"},
			setup: [][]string{{"go", "mod", "init", "example.invalid/t"}}},
		{name: "git clone (http)", argv: []string{"git", "clone", url + "/repo.git"}},
	}
	only := te.only
	repeats := 2

	var results []toolResult
	var skipped []string
	for _, spec := range specs {
		if only != "" && !strings.Contains(spec.name, only) {
			continue
		}
		spec.timeout = 300 * time.Second
		// Resolve against the PATH the tools get, not sudo's secure_path.
		resolved := ""
		for _, dir := range strings.Split(toolsPath, ":") {
			if st, err := os.Stat(filepath.Join(dir, spec.argv[0])); err == nil && !st.IsDir() {
				resolved = filepath.Join(dir, spec.argv[0])
				break
			}
		}
		if resolved == "" {
			skipped = append(skipped, spec.name+" (not installed)")
			continue
		}
		spec.argv = append([]string{resolved}, spec.argv[1:]...)
		for i, st := range spec.setup {
			if st[0] == filepath.Base(resolved) {
				spec.setup[i] = append([]string{resolved}, st[1:]...)
			}
		}
		for n := range repeats {
			res, err := te.runTool(base, spec, n)
			if err != nil {
				return err
			}
			results = append(results, res)
			fmt.Fprintf(os.Stderr, "harness: %-40s run %d: %s in %dms, %d blocked connects\n", spec.name, n, res.Exit, res.DurationMs, res.BlockedConnects)
		}
	}

	fmt.Fprintln(w, "| tool | run | exit | total time | blocked connect() calls | blocked at (ms after start) | connecting binary | other connect events | block hit delta | last output line |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
	for _, r := range results {
		at := make([]string, 0, len(r.BlockedAtMs))
		for _, ms := range r.BlockedAtMs {
			at = append(at, strconv.FormatInt(ms, 10))
		}
		if len(at) > 24 {
			at = append(at[:24], fmt.Sprintf("... (%d more)", len(at)-24))
		}
		lines := strings.Split(strings.TrimSpace(r.OutputTail), "\n")
		last := strings.ReplaceAll(lines[len(lines)-1], "|", "\\|")
		if len(last) > 220 {
			last = last[:220] + "..."
		}
		fmt.Fprintf(w, "| %s | %d | %s | %.2fs | %d | %s | %s | %s | %d | `%s` |\n", r.Tool, r.Run, r.Exit, float64(r.DurationMs)/1000, r.BlockedConnects,
			strings.Join(at, " "), strings.Join(r.BlockedBy, " "), strings.Join(r.OtherConnects, " "), r.HitDelta, last)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "skipped:", strings.Join(skipped, "; "))
	raw, _ := json.MarshalIndent(results, "", "  ")
	return os.WriteFile(filepath.Join(te.outDir, "tools.json"), raw, 0o644)
}

func (te toolsEnv) runTool(base string, spec toolSpec, n int) (toolResult, error) {
	res := toolResult{Tool: spec.name, Run: n, Argv: spec.argv}
	slug := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(spec.name)) + "-" + strconv.Itoa(n)
	dir := filepath.Join(base, slug)
	home := filepath.Join(dir, "home")
	work := filepath.Join(dir, "work")
	for _, d := range []string{dir, home, work, filepath.Join(home, "tmp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return res, err
		}
		_ = os.Chown(d, te.uid, te.gid)
	}
	// Nothing here points at the user's real config or caches.
	env := []string{
		"PATH=" + toolsPath,
		"LC_ALL=C", "HOME=" + home, "TMPDIR=" + filepath.Join(home, "tmp"),
		"XDG_CACHE_HOME=" + filepath.Join(home, ".cache"), "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "XDG_DATA_HOME=" + filepath.Join(home, ".local/share"),
		"PIP_CACHE_DIR=" + filepath.Join(home, "pip-cache"), "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PYTHONNOUSERSITE=1",
		"npm_config_cache=" + filepath.Join(home, "npm-cache"), "npm_config_userconfig=" + filepath.Join(home, "npmrc"), "npm_config_update_notifier=false",
		"GOPATH=" + filepath.Join(home, "go"), "GOMODCACHE=" + filepath.Join(home, "go/pkg/mod"), "GOCACHE=" + filepath.Join(home, "go-build"), "GOENV=off",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
	}
	env = append(env, spec.env...)
	mk := func(argv []string, tracked bool) *exec.Cmd {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = work
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Setpgid:     true,
			UseCgroupFD: tracked,
			CgroupFD:    te.cgroupFD,
			Pdeathsig:   syscall.SIGKILL,
			Credential:  &syscall.Credential{Uid: uint32(te.uid), Gid: uint32(te.gid)},
		}
		return cmd
	}
	for _, s := range spec.setup {
		if out, err := mk(s, false).CombinedOutput(); err != nil {
			return res, fmt.Errorf("%s setup %v: %w: %s", spec.name, s, err, out)
		}
	}

	te.drain(5 * time.Second)
	te.tap.take()
	hitsBefore := te.hitCount()
	dropsBefore := te.logs.snapshot()["ringbuf_samples_dropped"]

	outPath := filepath.Join(te.outDir, "tool-"+slug+".txt")
	outFile, err := os.Create(outPath)
	if err != nil {
		return res, err
	}
	defer outFile.Close()
	cmd := mk(spec.argv, true)
	cmd.Stdout = outFile
	cmd.Stderr = outFile
	startMono := monoNs()
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("%s: %w", spec.name, err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	timedOut := false
	select {
	case <-waitCh:
	case <-time.After(spec.timeout):
		timedOut = true
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-waitCh
	}
	res.DurationMs = time.Since(start).Milliseconds()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	switch ws := cmd.ProcessState.Sys().(syscall.WaitStatus); {
	case timedOut:
		res.Exit = fmt.Sprintf("still running at %s, killed by harness", spec.timeout)
	case ws.Signaled():
		res.Exit = "signal " + unix.SignalName(ws.Signal())
	default:
		res.Exit = strconv.Itoa(ws.ExitStatus())
	}

	time.Sleep(300 * time.Millisecond)
	te.drain(10 * time.Second)
	time.Sleep(1200 * time.Millisecond) // ringbuf drop poller
	exes := map[string]bool{}
	for _, e := range te.tap.take() {
		if e.blocked {
			res.BlockedConnects++
			res.BlockedAtMs = append(res.BlockedAtMs, (e.mono-startMono)/1e6)
			exes[filepath.Base(e.exe)] = true
		} else {
			res.OtherConnects = append(res.OtherConnects, fmt.Sprintf("%s:%d/%s", e.ip, e.port, e.proto))
		}
	}
	for exe := range exes {
		res.BlockedBy = append(res.BlockedBy, exe)
	}
	sort.Strings(res.BlockedBy)
	slices.Sort(res.OtherConnects)
	res.OtherConnects = slices.Compact(res.OtherConnects)
	res.HitDelta = te.hitCount() - hitsBefore
	res.RingbufDropDelta = te.logs.snapshot()["ringbuf_samples_dropped"] - dropsBefore

	raw, _ := os.ReadFile(outPath)
	if len(raw) > 1500 {
		raw = raw[len(raw)-1500:]
	}
	res.OutputTail = string(raw)
	return res, nil
}

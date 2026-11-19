package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxAutoForwards caps the auto forwards of one VM, so a program that opens
// thousands of listeners can't make the daemon open thousands on the host.
const maxAutoForwards = 256

// SampleEnd ends each sample of WatchCommand's output.
const SampleEnd = "__WDVM__"

// WatchCommand runs in a VM for as long as the daemon watches it, printing
// the listening TCP sockets every two seconds. One long-lived session costs
// far less than an SSH handshake per sample. When the session closes, the
// next echo hits a closed pipe and the loop ends.
const WatchCommand = "while :; do ss -Hltn; echo " + SampleEnd + "; sleep 2; done"

// Listening is a TCP port something listens on in a VM.
type Listening struct {
	Port int
	// Loopback is set when every socket on the port is bound to a loopback
	// address, so the port can't be reached at the VM's IP.
	Loopback bool
}

// ParseListening reads the output of `ss -Hltn` (lines like
// "LISTEN 0 511 127.0.0.1:5173 0.0.0.0:*"), one entry per port, sorted.
func ParseListening(out string) []Listening {
	byPort := map[int]*Listening{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		if j := strings.Index(addr, "%"); j >= 0 {
			addr = addr[:j] // 127.0.0.53%lo
		}
		lo := strings.HasPrefix(addr, "127.") || addr == "::1" || strings.HasPrefix(addr, "::ffff:127.")
		if l, ok := byPort[port]; ok {
			l.Loopback = l.Loopback && lo
		} else {
			byPort[port] = &Listening{Port: port, Loopback: lo}
		}
	}
	out2 := make([]Listening, 0, len(byPort))
	for _, l := range byPort {
		out2 = append(out2, *l)
	}
	sort.Slice(out2, func(i, j int) bool { return out2[i].Port < out2[j].Port })
	return out2
}

// HiddenPort reports ports every VM listens on (sshd, the DNS stub), which
// are never forwarded automatically and not worth listing.
func HiddenPort(p int) bool { return p == 22 || p == 53 }

// SampleReader splits WatchCommand's output into samples.
type SampleReader struct{ sc *bufio.Scanner }

// NewSampleReader reads samples from r.
func NewSampleReader(r io.Reader) *SampleReader {
	return &SampleReader{sc: bufio.NewScanner(r)}
}

// maxSample bounds one sample, in case the stream isn't what we expect.
const maxSample = 1 << 20

// Next blocks until the next whole sample. It returns io.EOF when the
// stream ends.
func (r *SampleReader) Next() ([]Listening, error) {
	var b strings.Builder
	for r.sc.Scan() {
		line := r.sc.Text()
		if strings.TrimSpace(line) == SampleEnd {
			return ParseListening(b.String()), nil
		}
		if b.Len() > maxSample {
			return nil, errors.New("port sample too large")
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if err := r.sc.Err(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

// PortStream is a live session reporting a VM's listening ports.
type PortStream interface {
	// LocalPort is the host side port of the session's TCP connection.
	// That connection is left out of the idle check, so watching a VM
	// doesn't keep it awake.
	LocalPort() int
	// Next blocks until the next sample.
	Next() ([]Listening, error)
	// Close ends the session. It may be called more than once, and while
	// Next is blocked.
	Close() error
}

// Watcher timing. Variables so tests can shorten them.
var (
	// watchStale ends a session that sent nothing for this long, e.g. after
	// the VM was reset under it.
	watchStale      = 15 * time.Second
	watchMinBackoff = time.Second
	watchMaxBackoff = 30 * time.Second
)

// watcher is the session streaming one VM's listening ports.
type watcher struct {
	t      Target
	cancel context.CancelFunc
}

// connKey identifies a host TCP connection to a VM by its remote IP and
// local port.
type connKey struct {
	ip   string
	port int
}

// seenPorts are the ports an auto VM was seen listening on, with how many
// samples in a row each has been missing from. A port is dropped after two
// misses, so a server restarting between samples keeps its forward.
type seenPorts map[int]int

func (s seenPorts) observe(sample []Listening) (changed bool) {
	present := map[int]bool{}
	for _, l := range sample {
		present[l.Port] = true
	}
	for p := range s {
		if present[p] {
			continue
		}
		s[p]++
		if s[p] >= 2 {
			delete(s, p)
			changed = true
		}
	}
	for p := range present {
		if _, ok := s[p]; !ok {
			changed = true
		}
		s[p] = 0
	}
	return changed
}

func (s seenPorts) ports() []int {
	out := make([]int, 0, len(s))
	for p := range s {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// vmPorts is one running VM's input to planForwards.
type vmPorts struct {
	name      string
	manual    []Forward
	auto      bool
	listening []int
}

// plannedFwd is a forward planForwards wants open.
type plannedFwd struct {
	vm   string
	f    Forward
	auto bool
}

// planForwards decides which forwards should be open, by fwdKey, and why
// listening ports of auto VMs aren't forwarded, by VM and port. Manual
// forwards always win. Among auto forwards, owners (host port -> VM holding
// it now) keep theirs, and new claims go in VM name order.
func planForwards(vms []vmPorts, owners map[int]string) (map[string]plannedFwd, map[string]map[int]string) {
	vms = append([]vmPorts(nil), vms...)
	sort.Slice(vms, func(i, j int) bool { return vms[i].name < vms[j].name })
	want := map[string]plannedFwd{}
	skipped := map[string]map[int]string{}
	skip := func(vm string, port int, format string, a ...any) {
		if skipped[vm] == nil {
			skipped[vm] = map[int]string{}
		}
		skipped[vm][port] = fmt.Sprintf(format, a...)
	}

	manualHost := map[int]string{} // host port -> VM
	for _, v := range vms {
		for _, f := range v.manual {
			want[fwdKey(v.name, f)] = plannedFwd{vm: v.name, f: f}
			if _, ok := manualHost[f.HostPort]; !ok {
				manualHost[f.HostPort] = v.name
			}
		}
	}

	type cand struct {
		vm   string
		port int
	}
	var keep, fresh []cand
	for _, v := range vms {
		if !v.auto {
			continue
		}
		guests := map[int]bool{}
		for _, f := range v.manual {
			guests[f.GuestPort] = true
		}
		for _, p := range v.listening {
			switch {
			case HiddenPort(p) || guests[p]:
				// sshd and DNS, or already forwarded by hand
			case p < 1024:
				skip(v.name, p, "below 1024; forward it with: windevvm ports add HOST:%d", p)
			case manualHost[p] == v.name:
				skip(v.name, p, "localhost:%d is a manual forward to another port", p)
			case manualHost[p] != "":
				skip(v.name, p, "localhost:%d is a manual forward to %s", p, manualHost[p])
			case owners[p] == v.name:
				keep = append(keep, cand{v.name, p})
			default:
				fresh = append(fresh, cand{v.name, p})
			}
		}
	}
	claimed := map[int]string{}
	count := map[string]int{}
	for _, c := range append(keep, fresh...) {
		switch {
		case claimed[c.port] != "":
			skip(c.vm, c.port, "localhost:%d is taken by %s", c.port, claimed[c.port])
		case count[c.vm] >= maxAutoForwards:
			skip(c.vm, c.port, "over the limit of %d auto forwards per VM", maxAutoForwards)
		default:
			claimed[c.port] = c.vm
			count[c.vm]++
			f := Forward{HostPort: c.port, GuestPort: c.port}
			want[fwdKey(c.vm, f)] = plannedFwd{vm: c.vm, f: f, auto: true}
		}
	}
	return want, skipped
}

// syncWatchersLocked runs one watcher per running auto VM and stops the
// rest.
func (s *Server) syncWatchersLocked() {
	if s.sup.watchers == nil {
		s.sup.watchers = map[string]*watcher{}
		s.sup.seen = map[string]seenPorts{}
	}
	for name, w := range s.sup.watchers {
		t, ok := s.sup.targets[name]
		if !ok || !s.wantWatchLocked(t) || t.IP != w.t.IP || t.HostKey != w.t.HostKey {
			w.cancel()
			delete(s.sup.watchers, name)
			delete(s.sup.seen, name)
		}
	}
	for name, t := range s.sup.targets {
		if _, ok := s.sup.watchers[name]; ok || !s.wantWatchLocked(t) {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		w := &watcher{t: t, cancel: cancel}
		s.sup.watchers[name] = w
		s.sup.seen[name] = seenPorts{}
		go s.watch(ctx, w)
	}
}

func (s *Server) wantWatchLocked(t Target) bool {
	return s.WatchPorts != nil && t.AutoPorts && s.runningLocked(t.Name)
}

// watch keeps a port stream open to w's VM until ctx ends, reconnecting
// with backoff.
func (s *Server) watch(ctx context.Context, w *watcher) {
	backoff := watchMinBackoff
	for ctx.Err() == nil {
		if s.watchOnce(ctx, w) {
			backoff = watchMinBackoff
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, watchMaxBackoff)
	}
}

// watchOnce runs one session. It reports whether any sample arrived.
func (s *Server) watchOnce(ctx context.Context, w *watcher) (got bool) {
	ps, err := s.WatchPorts(w.t)
	if err != nil {
		return false
	}
	key := connKey{w.t.IP, ps.LocalPort()}
	s.mu.Lock()
	if s.sup.watchLocal == nil {
		s.sup.watchLocal = map[connKey]time.Time{}
	}
	s.sup.watchLocal[key] = time.Time{} // open
	s.mu.Unlock()
	stale := time.AfterFunc(watchStale, func() { ps.Close() })
	stop := context.AfterFunc(ctx, func() { ps.Close() })
	defer func() {
		stop()
		stale.Stop()
		ps.Close()
		s.mu.Lock()
		s.sup.watchLocal[key] = time.Now()
		s.mu.Unlock()
	}()
	for {
		sample, err := ps.Next()
		if err != nil {
			return got
		}
		got = true
		stale.Reset(watchStale)
		s.mu.Lock()
		if s.sup.watchers[w.t.Name] == w && s.sup.seen[w.t.Name].observe(sample) {
			s.syncForwardsLocked()
		}
		s.mu.Unlock()
	}
}

// countConnsLocked counts connections by VM IP, leaving out the watchers'
// own sessions: those open now, or closed after since (when the
// connections were listed).
func (s *Server) countConnsLocked(conns []Conn, since time.Time) map[string]int {
	out := map[string]int{}
	for _, c := range conns {
		if at, ok := s.sup.watchLocal[connKey{c.RemoteIP, c.LocalPort}]; ok && (at.IsZero() || !at.Before(since)) {
			continue
		}
		out[c.RemoteIP]++
	}
	for k, at := range s.sup.watchLocal {
		if !at.IsZero() && at.Before(since) {
			delete(s.sup.watchLocal, k)
		}
	}
	return out
}

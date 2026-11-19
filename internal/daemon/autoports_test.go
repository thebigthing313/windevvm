package daemon

import (
	"bufio"
	"context"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"windevvm/internal/proxy"
)

const ssSample = `LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*
LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*
LISTEN 0      511        127.0.0.1:5173       0.0.0.0:*
LISTEN 0      511            [::1]:5173          [::]:*
LISTEN 0      4096            [::]:22            [::]:*
LISTEN 0      128                *:8080             *:*
LISTEN 0      128   [::ffff:127.0.0.1]:9000         *:*
garbage line
`

func TestParseListening(t *testing.T) {
	got := ParseListening(ssSample)
	want := []Listening{{22, false}, {53, true}, {5173, true}, {8080, false}, {9000, true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestSampleReader(t *testing.T) {
	r := NewSampleReader(strings.NewReader(ssSample + SampleEnd + "\n" + SampleEnd + "\nLISTEN 0 1 0.0.0.0:3000 0.0.0.0:*\n"))
	s, err := r.Next()
	if err != nil || len(s) != 5 {
		t.Fatalf("first sample = %v, %v", s, err)
	}
	s, err = r.Next()
	if err != nil || len(s) != 0 {
		t.Fatalf("empty sample = %v, %v", s, err)
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("a partial sample at the end: err = %v, want EOF", err)
	}
}

func listening(ports ...int) []Listening {
	var out []Listening
	for _, p := range ports {
		out = append(out, Listening{Port: p})
	}
	return out
}

func TestSeenPortsDropsAfterTwoMisses(t *testing.T) {
	s := seenPorts{}
	if !s.observe(listening(3000, 5173)) {
		t.Fatal("new ports not reported as a change")
	}
	if s.observe(listening(3000)) || !reflect.DeepEqual(s.ports(), []int{3000, 5173}) {
		t.Fatalf("one miss dropped a port: %v", s.ports())
	}
	if s.observe(listening(3000, 5173)) {
		t.Fatal("a port back after one miss counted as a change")
	}
	s.observe(listening(3000))
	if !s.observe(listening(3000)) || !reflect.DeepEqual(s.ports(), []int{3000}) {
		t.Fatalf("two misses didn't drop the port: %v", s.ports())
	}
}

func TestPlanForwards(t *testing.T) {
	vms := []vmPorts{
		{name: "b", auto: true, listening: []int{22, 80, 3000, 5173, 8000, 9000}},
		{name: "a", auto: true, manual: []Forward{{HostPort: 8000, GuestPort: 8001}, {HostPort: 8080, GuestPort: 80}}, listening: []int{80, 3000, 5173, 8000, 8001}},
		{name: "m", manual: []Forward{{HostPort: 9000, GuestPort: 9000}}, listening: []int{4000}},
	}
	// b holds 5173 already; 3000 is new to both, so a (first by name) gets it.
	want, skipped := planForwards(vms, map[int]string{5173: "b"})
	keys := map[string]bool{}
	for k, p := range want {
		keys[k] = p.auto
	}
	wantKeys := map[string]bool{
		"a|8000": false, "a|8080": false, "m|9000": false, // manual, always
		"a|3000": true, "b|5173": true,
	}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("forwards = %v\nwant %v", keys, wantKeys)
	}
	reasons := map[string]string{}
	for vm, ps := range skipped {
		for p, why := range ps {
			reasons[vm+"|"+strconv.Itoa(p)] = why
		}
	}
	for k, sub := range map[string]string{
		"b|80":   "below 1024",
		"b|3000": "taken by a",
		"a|5173": "taken by b",
		"b|8000": "manual forward to a",
		"a|8000": "manual forward to another port",
		"b|9000": "manual forward to m",
	} {
		if !strings.Contains(reasons[k], sub) {
			t.Errorf("%s: reason %q, want it to mention %q", k, reasons[k], sub)
		}
	}
	// a's 80 and 8001 are covered by its manual forwards; b's 22 is sshd;
	// m is manual only.
	for _, k := range []string{"a|80", "a|8001", "b|22", "m|4000"} {
		if reasons[k] != "" {
			t.Errorf("%s: unexpected reason %q", k, reasons[k])
		}
	}
}

func TestPlanForwardsCap(t *testing.T) {
	var ports []int
	for p := 20000; p < 20000+maxAutoForwards+5; p++ {
		ports = append(ports, p)
	}
	want, skipped := planForwards([]vmPorts{{name: "a", auto: true, listening: ports}}, nil)
	if len(want) != maxAutoForwards || len(skipped["a"]) != 5 {
		t.Fatalf("%d forwards, %d skipped", len(want), len(skipped["a"]))
	}
	if !strings.Contains(skipped["a"][20000+maxAutoForwards], "limit") {
		t.Fatalf("reason = %q", skipped["a"][20000+maxAutoForwards])
	}
}

func TestWatcherExcludedFromConnections(t *testing.T) {
	s := &Server{}
	since := time.Now()
	s.sup.watchLocal = map[connKey]time.Time{
		{"10.77.0.10", 50001}: {},                      // open
		{"10.77.0.11", 50002}: since.Add(time.Second),  // closed after the listing started
		{"10.77.0.12", 50003}: since.Add(-time.Minute), // closed long ago: port reused
		{"10.77.0.13", 50004}: {},                      // same port, other VM
	}
	got := s.countConnsLocked([]Conn{
		{RemoteIP: "10.77.0.10", LocalPort: 50001},
		{RemoteIP: "10.77.0.10", LocalPort: 50005}, // a shell
		{RemoteIP: "10.77.0.11", LocalPort: 50002},
		{RemoteIP: "10.77.0.12", LocalPort: 50003},
		{RemoteIP: "10.77.0.14", LocalPort: 50004},
	}, since)
	want := map[string]int{"10.77.0.10": 1, "10.77.0.12": 1, "10.77.0.14": 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("counts = %v, want %v", got, want)
	}
	if _, ok := s.sup.watchLocal[connKey{"10.77.0.12", 50003}]; ok {
		t.Fatal("old watcher connection not pruned")
	}
}

// fakeStream is a port watcher session fed by the test.
type fakeStream struct {
	vm      string
	port    int
	samples chan []Listening
	done    chan struct{}
	once    sync.Once
}

func (f *fakeStream) LocalPort() int { return f.port }

func (f *fakeStream) Next() ([]Listening, error) {
	select {
	case s := <-f.samples:
		return s, nil
	case <-f.done:
		return nil, io.EOF
	}
}

func (f *fakeStream) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}

func (f *fakeStream) closed() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

// send delivers a sample, failing if the watcher isn't reading.
func (f *fakeStream) send(t *testing.T, ports ...int) {
	t.Helper()
	select {
	case f.samples <- listening(ports...):
	case <-time.After(5 * time.Second):
		t.Fatalf("watcher of %s isn't reading", f.vm)
	}
}

type fakeWatch struct {
	opened chan *fakeStream
	port   int
	mu     sync.Mutex
}

func (w *fakeWatch) watch(t Target) (PortStream, error) {
	w.mu.Lock()
	w.port++
	port := w.port
	w.mu.Unlock()
	s := &fakeStream{vm: t.Name, port: port, samples: make(chan []Listening), done: make(chan struct{})}
	w.opened <- s
	return s, nil
}

func (w *fakeWatch) next(t *testing.T) *fakeStream {
	t.Helper()
	select {
	case s := <-w.opened:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no watcher session opened")
		return nil
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting: " + what)
}

func vmStatus(s *Server, name string) VMStatus {
	for _, v := range s.Status().VMs {
		if v.Name == name {
			return v
		}
	}
	return VMStatus{}
}

func TestAutoForwards(t *testing.T) {
	// The "guest" service, on a host port of its own: DialVM maps every
	// guest port to it.
	svc, _ := net.Listen("tcp", "127.0.0.1:0")
	defer svc.Close()
	go func() {
		for {
			c, err := svc.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				l, _ := bufio.NewReader(c).ReadString('\n')
				c.Write([]byte("echo " + l))
			}()
		}
	}()
	port := freePort(t)
	busy, _ := net.Listen("tcp", "127.0.0.1:0") // a Windows program holding a port
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port

	f := &fakeConfig{}
	f.set([]Target{
		{Name: "a", Addr: "127.0.0.1:0", VM: &proxy.VM{Name: "a", Policy: vmWith("a").Policy}, IP: "10.77.0.10", AutoPorts: true, IdleTimeout: 30 * time.Minute},
		{Name: "b", Addr: "127.0.0.1:0", VM: &proxy.VM{Name: "b", Policy: vmWith("b").Policy}, IP: "10.77.0.11", AutoPorts: true},
	}, nil)
	h := &fakeHost{states: map[string]VMState{"a": {Running: true}, "b": {Running: true}}}
	w := &fakeWatch{opened: make(chan *fakeStream, 10), port: 50000}
	s := newServer(t, f)
	defer s.closeAll()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s.Host, s.WatchPorts, s.Now = h, w.watch, func() time.Time { return now }
	s.DialVM = func(tg Target, p int) (net.Conn, error) { return net.Dial("tcp", svc.Addr().String()) }
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	streams := map[string]*fakeStream{}
	for i := 0; i < 2; i++ {
		st := w.next(t)
		streams[st.vm] = st
	}
	a, b := streams["a"], streams["b"]

	a.send(t, 22, port, busyPort)
	eventually(t, "a's auto forward", func() bool { return len(vmStatus(s, "a").Forwards) == 1 })
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hi\n"))
	got, _ := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if got != "echo hi\n" {
		t.Fatalf("got %q", got)
	}
	st := vmStatus(s, "a")
	if st.Forwards[0].String() != "localhost:"+strconv.Itoa(port)+" -> "+strconv.Itoa(port)+" (auto)" || !st.AutoPorts {
		t.Fatalf("status = %+v", st)
	}
	if len(st.Skipped) != 1 || st.Skipped[0].Port != busyPort || !strings.Contains(st.Skipped[0].Reason, "in use on the host") {
		t.Fatalf("skipped = %+v", st.Skipped)
	}

	// b listens on the same port: a keeps it.
	b.send(t, port)
	eventually(t, "b's skip", func() bool { return len(vmStatus(s, "b").Skipped) == 1 })
	if why := vmStatus(s, "b").Skipped[0].Reason; !strings.Contains(why, "taken by a") {
		t.Fatalf("b's reason = %q", why)
	}

	// The watcher's own SSH connection doesn't keep a from idling.
	h.mu.Lock()
	h.extra = []Conn{{RemoteIP: "10.77.0.10", LocalPort: a.port}}
	h.mu.Unlock()
	ctx := context.Background()
	s.tick(ctx)
	now = now.Add(31 * time.Minute)
	s.tick(ctx)
	h.mu.Lock()
	stopped := append([]string(nil), h.stopped...)
	h.mu.Unlock()
	if len(stopped) != 1 || stopped[0] != "a" {
		t.Fatalf("stopped = %v, want a (only its watcher was connected)", stopped)
	}
	// Stopping a ends its watcher and forward, and b, which still listens
	// on the port, takes it over.
	eventually(t, "a's watcher to close", a.closed)
	eventually(t, "b's auto forward", func() bool {
		f := vmStatus(s, "b").Forwards
		return len(f) == 1 && f[0].Auto
	})
	if f := vmStatus(s, "a").Forwards; len(f) != 0 {
		t.Fatalf("a's forwards while stopped = %v", f)
	}

	// Two samples without the port close the forward.
	b.send(t)
	if len(vmStatus(s, "b").Forwards) != 1 {
		t.Fatal("one missed sample closed the forward")
	}
	b.send(t)
	eventually(t, "b's forward to close", func() bool { return len(vmStatus(s, "b").Forwards) == 0 })

	// Switching b to manual ends its watcher.
	f.set([]Target{
		{Name: "a", Addr: "127.0.0.1:0", VM: &proxy.VM{Name: "a", Policy: vmWith("a").Policy}, IP: "10.77.0.10", AutoPorts: true},
		{Name: "b", Addr: "127.0.0.1:0", VM: &proxy.VM{Name: "b", Policy: vmWith("b").Policy}, IP: "10.77.0.11"},
	}, nil)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "b's watcher to close", b.closed)
}

func TestWatcherReconnects(t *testing.T) {
	defer func(a, b time.Duration) { watchMinBackoff, watchMaxBackoff = a, b }(watchMinBackoff, watchMaxBackoff)
	watchMinBackoff, watchMaxBackoff = time.Millisecond, 10*time.Millisecond
	f := &fakeConfig{}
	f.set([]Target{{Name: "a", Addr: "127.0.0.1:0", VM: vmWith("a"), IP: "10.77.0.10", AutoPorts: true}}, nil)
	w := &fakeWatch{opened: make(chan *fakeStream, 10)}
	s := newServer(t, f)
	s.WatchPorts = w.watch // no Host: every VM counts as running
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	first := w.next(t)
	port := freePort(t)
	first.send(t, port)
	first.Close() // the session drops
	second := w.next(t)
	second.send(t, port)
	s.closeAll()
	eventually(t, "shutdown to close the watcher", second.closed)
}

func TestProbeLocalhost(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	if !probeLocalhost(ln.Addr().(*net.TCPAddr).Port) {
		t.Fatal("a 127.0.0.1 listener wasn't seen")
	}
	if probeLocalhost(freePort(t)) {
		t.Fatal("a free port was seen as in use")
	}
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	defer ln6.Close()
	if !probeLocalhost(ln6.Addr().(*net.TCPAddr).Port) {
		t.Fatal("a [::1] listener wasn't seen")
	}
}

// autoServer runs one auto VM "a" with a fake watcher and no Host.
func autoServer(t *testing.T, probe func(int) bool) (*Server, *fakeStream) {
	t.Helper()
	f := &fakeConfig{}
	f.set([]Target{{Name: "a", Addr: "127.0.0.1:0", VM: vmWith("a"), IP: "10.77.0.10", AutoPorts: true}}, nil)
	w := &fakeWatch{opened: make(chan *fakeStream, 10)}
	s := newServer(t, f)
	s.WatchPorts, s.ProbeHost = w.watch, probe
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.closeAll)
	return s, w.next(t)
}

func TestAutoForwardSkipsHostListener(t *testing.T) {
	port := freePort(t)
	s, a := autoServer(t, func(p int) bool { return p == port })
	a.send(t, port)
	eventually(t, "the skip", func() bool { return len(vmStatus(s, "a").Skipped) == 1 })
	if st := vmStatus(s, "a"); len(st.Forwards) != 0 || !strings.Contains(st.Skipped[0].Reason, "in use on the host") {
		t.Fatalf("status = %+v", st)
	}
	if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second); err == nil {
		c.Close()
		t.Fatal("the daemon listens on a port a host program holds")
	}
}

func TestAutoForwardSkipsWhenIPv6Taken(t *testing.T) {
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	defer ln6.Close()
	port := ln6.Addr().(*net.TCPAddr).Port
	// The probe says free, as it would for a listener that doesn't accept
	// in time; the [::1] bind must still catch it.
	s, a := autoServer(t, func(int) bool { return false })
	a.send(t, port)
	eventually(t, "the skip", func() bool { return len(vmStatus(s, "a").Skipped) == 1 })
	if st := vmStatus(s, "a"); len(st.Forwards) != 0 || !strings.Contains(st.Skipped[0].Reason, "in use on the host") {
		t.Fatalf("status = %+v", st)
	}
	if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second); err == nil {
		c.Close()
		t.Fatal("the IPv4 listener was left open")
	}
}

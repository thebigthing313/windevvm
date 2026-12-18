package vm

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"windevvm/internal/config"
	"windevvm/internal/features"
	"windevvm/internal/sshkeys"
)

// setupFeatures sets up what the project's [features] table asks for. It
// runs on every `up` after the network push, since it needs the proxy. A
// failure is a warning: the VM is still usable, and the next `up` tries
// again.
func (m *Manager) setupFeatures(rec *Record) {
	proj, err := config.LoadProject(rec.Project)
	if err != nil {
		m.say("Warning: %v", err)
		return
	}
	if !proj.Features.DockerOn() {
		if proj.Features.Docker == nil {
			if f := features.DockerHint(rec.Project); f != "" {
				m.say("Note: this project has a %s, but Docker isn't set up in its VM. Add this to %s to set it up (docker = false hides this note):\n  [features]\n  docker = true", f, config.ProjectFile)
			}
		}
		return
	}
	if err := m.setupDocker(rec); err != nil {
		m.say("Warning: setting up Docker failed: %v\nThe VM is running; windevvm up tries again.", err)
	}
}

func (m *Manager) setupDocker(rec *Record) error {
	addr, err := ProxyAddr(rec)
	if err != nil {
		return err
	}
	script, err := features.DockerScript("http://"+addr, sshkeys.User)
	if err != nil {
		return err
	}
	c, err := m.SSH.Dial(rec.IP, rec.HostKey, 10*time.Second)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", rec.Name, err)
	}
	defer c.Close()
	out := &markerWriter{w: m.Out, prefix: "  ", marker: features.DockerDone}
	err = sshkeys.Stream(c, "sudo bash -s", strings.NewReader(script), out)
	out.Flush()
	if err == nil && !out.seen {
		err = fmt.Errorf("the setup script stopped early")
	}
	return err
}

// markerWriter copies a script's output to w line by line, indented, except
// for the line that marks success, which it only records.
type markerWriter struct {
	mu     sync.Mutex // ssh copies stdout and stderr in separate goroutines
	w      io.Writer
	prefix string
	marker string
	buf    []byte
	seen   bool
}

func (m *markerWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buf = append(m.buf, p...)
	for {
		i := strings.IndexByte(string(m.buf), '\n')
		if i < 0 {
			break
		}
		m.line(string(m.buf[:i]))
		m.buf = m.buf[i+1:]
	}
	return len(p), nil
}

// Flush writes a last line that has no newline.
func (m *markerWriter) Flush() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.buf) > 0 {
		m.line(string(m.buf))
		m.buf = nil
	}
}

func (m *markerWriter) line(s string) {
	s = strings.TrimRight(s, "\r")
	if s == m.marker {
		m.seen = true
		return
	}
	if strings.TrimSpace(s) != "" {
		io.WriteString(m.w, m.prefix+s+"\n")
	}
}

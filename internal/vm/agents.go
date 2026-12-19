package vm

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"windevvm/internal/agents"
	"windevvm/internal/sshkeys"
)

// AgentStore is the folder holding an agent's imported settings.
func (m *Manager) AgentStore(k agents.Kind) string { return filepath.Join(m.AgentsDir, k.Name) }

// relocateNpm moves the image's global npm packages (the coding agents) out
// of mise's Node on VMs from older images; see agents.RelocateScript. It
// only warns on failure.
func (m *Manager) relocateNpm(rec *Record) {
	if len(m.Cfg.Image.NpmGlobal) == 0 {
		return
	}
	script, err := agents.RelocateScript(m.Cfg.Image.NpmGlobal)
	if err == nil {
		var c *ssh.Client
		if c, err = m.SSH.Dial(rec.IP, rec.HostKey, 10*time.Second); err == nil {
			defer c.Close()
			var out string
			out, err = sshkeys.RunInput(c, "sudo bash -s", script)
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "moved ") {
					m.say("%s", strings.TrimSpace(line))
				}
			}
			if err == nil && !strings.Contains(out, agents.ScriptOK) {
				err = fmt.Errorf("the script stopped early: %s", strings.TrimSpace(out))
			} else if err != nil {
				err = fmt.Errorf("%v %s", err, strings.TrimSpace(out))
			}
		}
	}
	if err != nil {
		m.say("Warning: moving %s out of mise's Node failed: %v", strings.Join(m.Cfg.Image.NpmGlobal, ", "), err)
	}
}

// setupAgents runs on every `up` after the network push: it copies imported
// agent settings into the VM, marks Claude Code's onboarding as done, and
// logs Codex in with the VM's OPENAI_API_KEY placeholder. None of this is
// worth failing `up` over, so problems are warnings.
func (m *Manager) setupAgents(rec *Record) {
	if m.AgentsDir == "" {
		return
	}
	c, err := m.SSH.Dial(rec.IP, rec.HostKey, 10*time.Second)
	if err != nil {
		m.say("Warning: coding agent setup skipped: connect to %s: %v", rec.Name, err)
		return
	}
	defer c.Close()
	for _, k := range agents.Kinds {
		if err := m.pushAgent(c, k); err != nil {
			m.say("Warning: copying your %s settings into %s failed: %v", k.Name, rec.Name, err)
		}
	}
	// After the store push, which may have replaced ~/.codex/AGENTS.md.
	if out, err := sshkeys.RunInput(c, "bash -s", agents.GuideScript()); err != nil || !strings.Contains(out, agents.ScriptOK) {
		m.say("Warning: installing the windevvm guide for coding agents failed: %v %s", err, strings.TrimSpace(out))
	}
	if out, err := sshkeys.RunInput(c, "bash -s", agents.OnboardingScript()); err != nil || !strings.Contains(out, agents.ScriptOK) {
		m.say("Warning: marking Claude Code's first-run setup as done failed: %v %s", err, strings.TrimSpace(out))
	}
	if ph, ok := rec.Placeholders[agents.Codex.Secret]; ok {
		script, err := agents.CodexLoginScript(ph)
		if err == nil {
			var out string
			// A login shell, so codex is on PATH.
			out, err = sshkeys.RunInput(c, "bash -l -s", script)
			switch {
			case err == nil && strings.Contains(out, agents.CodexNotFound):
				err = fmt.Errorf("codex isn't installed in the VM")
			case err != nil || !strings.Contains(out, agents.ScriptOK):
				err = fmt.Errorf("%v %s", err, strings.TrimSpace(out))
			}
		}
		if err != nil {
			m.say("Warning: logging Codex in with $%s failed: %v", agents.Codex.Secret, err)
		}
	}
}

// pushAgent copies the agent's store, if there is one, into the VM.
func (m *Manager) pushAgent(c *ssh.Client, k agents.Kind) error {
	files, err := agents.ReadStore(m.AgentStore(k), k)
	if err != nil || len(files) == 0 {
		return err
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(agents.WriteTar(pw, files)) }()
	var out bytes.Buffer
	if err := sshkeys.Stream(c, agents.PushCommand(k), pr, &out); err != nil {
		pr.CloseWithError(err)
		return fmt.Errorf("%v %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// FetchAgent reads the agent's allowlisted settings files from a running VM.
// rejected lists entries it left out (links, files outside the allowlist).
func (m *Manager) FetchAgent(rec *Record, k agents.Kind) (files []agents.File, rejected []string, err error) {
	c, err := m.SSH.Dial(rec.IP, rec.HostKey, 10*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to %s (is it running?): %w", rec.Name, err)
	}
	defer c.Close()
	stdout, stderr, err := sshkeys.Output(c, "bash -s", agents.FetchScript(k))
	if err != nil {
		return nil, nil, fmt.Errorf("read %s settings from %s: %v %s", k.Name, rec.Name, err, strings.TrimSpace(stderr))
	}
	return agents.ReadTar(bytes.NewReader(stdout), k)
}

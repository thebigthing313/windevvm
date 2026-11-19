package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"

	"windevvm/internal/agents"
	"windevvm/internal/paths"
	"windevvm/internal/secrets"
)

const agentUsage = "usage: windevvm agent [login|logout|import|save] claude|codex"

func cmdAgent(args []string) error {
	if len(args) == 0 {
		return agentStatus()
	}
	sub := args[0]
	name, rest := splitName(args[1:])
	fs := flag.NewFlagSet("agent "+sub, flag.ContinueOnError)
	yes := fs.Bool("y", false, "don't ask for confirmation")
	keepHooks := fs.Bool("keep-hooks", false, "import: keep hooks and statusLine in settings.json")
	vmName := fs.String("vm", "", "save: the VM to read from (default: this project's)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if name == "" {
		name = fs.Arg(0)
	}
	if name == "" {
		return errors.New(agentUsage)
	}
	k, err := agents.Lookup(name)
	if err != nil {
		return err
	}
	switch sub {
	case "login":
		return agentLogin(k)
	case "logout":
		return agentLogout(k, *yes)
	case "import":
		return agentImport(k, *keepHooks, *yes)
	case "save":
		return agentSave(k, *vmName, *yes)
	}
	return fmt.Errorf("unknown agent command %q\n%s", sub, agentUsage)
}

func agentStore(k agents.Kind) string { return filepath.Join(paths.AgentsDir(), k.Name) }

func askYes(prompt string) bool {
	fmt.Print(prompt + " [y/N] ")
	var reply string
	fmt.Scanln(&reply)
	return strings.HasPrefix(strings.ToLower(reply), "y")
}

// agentStatus shows, per agent, whether its credential is stored and given
// to every VM, and what imported settings VMs receive.
func agentStatus() error {
	for i, k := range agents.Kinds {
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("%s\n", k.Name)
		_, err := store().Meta(k.Secret)
		set := err == nil
		if err != nil && !errors.Is(err, secrets.ErrNotFound) {
			return err
		}
		global, err := globalUse().Has(k.Secret)
		if err != nil {
			return err
		}
		switch {
		case set && global:
			fmt.Printf("  login:    %s is stored and every VM gets its placeholder\n", k.Secret)
		case set:
			fmt.Printf("  login:    %s is stored but not used by every VM (windevvm secret use %s --global)\n", k.Secret, k.Secret)
		case global:
			fmt.Printf("  login:    %s is in global use but not stored; VMs can't start their proxy. Run: windevvm agent login %s\n", k.Secret, k.Name)
		default:
			fmt.Printf("  login:    not logged in (windevvm agent login %s)\n", k.Name)
		}
		files, err := agents.ReadStore(agentStore(k), k)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			fmt.Printf("  settings: none imported (windevvm agent import %s)\n", k.Name)
			continue
		}
		fmt.Printf("  settings: %d files from %s, copied to ~/%s in each VM on up:\n", len(files), agentStore(k), k.Home)
		for _, f := range files {
			fmt.Printf("            %s\n", f.Path)
		}
	}
	return nil
}

// agentLogin stores the agent's credential as a secret every VM uses.
func agentLogin(k agents.Kind) error {
	switch k.Name {
	case agents.Claude.Name:
		if exe, err := exec.LookPath("claude"); err == nil {
			fmt.Println("Running `claude setup-token` on this machine. It opens your browser to approve a token")
			fmt.Println("tied to your Claude subscription (valid for about a year) and prints it here.")
			fmt.Println("windevvm then stores it encrypted on this machine; VMs only ever see a placeholder.")
			fmt.Println()
			cmd := exec.Command(exe, "setup-token")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			// Ctrl-C belongs to claude while it runs (see sshInto).
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, os.Interrupt)
			err := cmd.Run()
			signal.Stop(sig)
			if err != nil {
				fmt.Fprintf(os.Stderr, "windevvm: claude setup-token: %v\n", err)
			}
			fmt.Println()
			fmt.Println("Copy the token it printed (it starts with sk-ant-oat) and paste it below.")
		} else {
			fmt.Println("Claude Code isn't installed on this machine. Run `claude setup-token` on any machine")
			fmt.Println("where it is installed, approve it in the browser, and paste the token it prints (it starts with sk-ant-oat) below.")
		}
	case agents.Codex.Name:
		fmt.Println("Paste an OpenAI API key (from platform.openai.com/api-keys). windevvm stores it encrypted")
		fmt.Println("on this machine; VMs only ever see a placeholder, and Codex in each VM is logged in with it on up.")
	}
	raw, err := readValue(k.Secret, "")
	if err != nil {
		return err
	}
	value, warning, err := agents.CheckToken(k, string(raw))
	if err != nil {
		return err
	}
	if warning != "" {
		fmt.Fprintln(os.Stderr, "windevvm: warning:", warning)
	}
	preset := secrets.Presets[k.Preset]
	sec := secrets.Secret{Name: k.Secret, Hosts: preset.Hosts, Value: []byte(value)} // headers only
	if err := store().Set(sec); err != nil {
		return err
	}
	fmt.Printf("Saved %s (encrypted for your Windows user). Injected only into HTTPS requests to: %s\n", k.Secret, strings.Join(sec.Hosts, ", "))
	if _, err := globalUse().Set(true, k.Secret); err != nil {
		return err
	}
	reloadDaemonIfRunning() // the value may have changed
	if err := applyNetworkAll(); err != nil {
		return err
	}
	switch k.Name {
	case agents.Claude.Name:
		fmt.Println("Every VM now has $CLAUDE_CODE_OAUTH_TOKEN; run claude in a new VM shell.")
	case agents.Codex.Name:
		fmt.Println("Every VM now has $OPENAI_API_KEY; Codex is logged in with it on the next windevvm up.")
	}
	return nil
}

// agentLogout takes the agent's credential away from every VM and deletes it.
func agentLogout(k agents.Kind, yes bool) error {
	_, err := store().Meta(k.Secret)
	stored := err == nil
	if err != nil && !errors.Is(err, secrets.ErrNotFound) {
		return err
	}
	global, err := globalUse().Has(k.Secret)
	if err != nil {
		return err
	}
	if !stored && !global {
		fmt.Printf("Not logged in: %s isn't stored.\n", k.Secret)
		return nil
	}
	if !yes && !askYes(fmt.Sprintf("Remove %s from every VM and delete it?", k.Secret)) {
		return errors.New("cancelled")
	}
	if _, err := globalUse().Set(false, k.Secret); err != nil {
		return err
	}
	users, err := secretUsers(k.Secret)
	if err != nil {
		return err
	}
	switch {
	case len(users) > 0:
		fmt.Printf("Removed %s from global use, but kept it: %s still use it (windevvm secret unuse, or [secrets] use in .windevvm.toml).\n", k.Secret, strings.Join(users, ", "))
	case stored:
		if err := store().Remove(k.Secret); err != nil {
			return err
		}
		fmt.Printf("Deleted %s.\n", k.Secret)
	}
	reloadDaemonIfRunning()
	return applyNetworkAll()
}

// agentImport copies the agent's host settings into windevvm's store.
func agentImport(k agents.Kind, keepHooks, yes bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	src := filepath.Join(home, k.Home)
	files, notes, err := agents.Import(home, k, keepHooks)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("nothing to import: none of %s exist in %s", strings.Join(append(append([]string{}, k.Files...), k.Dirs...), ", "), src)
	}
	dir := agentStore(k)
	if agents.Exists(dir) && !yes && !askYes(fmt.Sprintf("Replace the %s settings already imported in %s?", k.Name, dir)) {
		return errors.New("cancelled")
	}
	if err := agents.WriteStore(dir, k, files); err != nil {
		return err
	}
	fmt.Printf("Imported from %s into %s:\n", src, dir)
	for _, f := range files {
		fmt.Printf("  %s\n", f.Path)
	}
	for _, n := range notes {
		fmt.Printf("Note: %s\n", n)
	}
	fmt.Printf("They are copied into ~/%s in each VM on every windevvm up, replacing those files there.\n", k.Home)
	fmt.Printf("Edits made in a VM are overwritten then; keep them with: windevvm agent save %s\n", k.Name)
	return nil
}

// agentSave copies the agent's settings from a VM back into the store,
// after showing what would change.
func agentSave(k agents.Kind, vmName string, yes bool) error {
	m, err := newManager()
	if err != nil {
		return err
	}
	rec, err := resolveVM(m, vmName)
	if err != nil {
		return err
	}
	vmFiles, rejected, err := m.FetchAgent(rec, k)
	if err != nil {
		return err
	}
	for _, r := range rejected {
		fmt.Printf("Skipped %s\n", r)
	}
	vmFiles, droppedHelper, err := agents.PrepareSaved(k, vmFiles)
	if err != nil {
		return err
	}
	if droppedHelper {
		fmt.Println(`Dropped "apiKeyHelper" from settings.json: it runs a command to fetch a credential and is never saved.`)
	}
	dir := agentStore(k)
	stored, err := agents.ReadStore(dir, k)
	if err != nil {
		return err
	}
	d := agents.Diff(stored, vmFiles, "store", rec.Name)
	if d == "" {
		fmt.Printf("The %s store already matches %s.\n", k.Name, rec.Name)
		return nil
	}
	fmt.Print(d)
	// The store goes into every VM, so a VM that slips in a hook would get
	// it run everywhere; make that impossible to miss at the bottom of a
	// long diff.
	risky, err := agents.CommandKeyChanges(stored, vmFiles)
	if err != nil {
		return err
	}
	if len(risky) > 0 {
		fmt.Printf("\nWARNING: settings.json from %s adds or changes %s. These run commands, and after saving\n", rec.Name, strings.Join(risky, ", "))
		fmt.Println("they run in EVERY VM after its next windevvm up. Only save if you made this change yourself.")
	}
	if !yes && !askYes(fmt.Sprintf("Write these changes to %s?", dir)) {
		return errors.New("cancelled")
	}
	if err := agents.WriteStore(dir, k, vmFiles); err != nil {
		return err
	}
	fmt.Printf("Saved. Every VM gets these %s settings on its next windevvm up.\n", k.Name)
	return nil
}

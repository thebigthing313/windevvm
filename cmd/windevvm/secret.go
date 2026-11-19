package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"golang.org/x/term"

	"windevvm/internal/config"
	"windevvm/internal/egress"
	"windevvm/internal/paths"
	"windevvm/internal/protect"
	"windevvm/internal/secrets"
)

func store() *secrets.Store {
	return &secrets.Store{Dir: paths.SecretsDir(), P: protect.Default()}
}

func globalUse() *secrets.GlobalUse {
	return &secrets.GlobalUse{Path: paths.GlobalSecretsPath()}
}

// splitName lets the positional NAME come before or after the flags.
func splitName(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdSecret(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: windevvm secret set|ls|rm|use|unuse")
	}
	switch args[0] {
	case "set":
		return secretSet(args[1:])
	case "ls", "list":
		return secretList()
	case "use":
		return secretUse(args[1:], true)
	case "unuse":
		return secretUse(args[1:], false)
	case "rm", "remove":
		name, rest := splitName(args[1:])
		force := len(rest) == 1 && (rest[0] == "-f" || rest[0] == "--force")
		if name == "" || len(rest) > 0 && !force {
			return errors.New("usage: windevvm secret rm NAME [-f]")
		}
		if users, err := secretUsers(name); err != nil {
			return err
		} else if len(users) > 0 && !force {
			return fmt.Errorf("%s is in use by %s; those VMs would lose all network access until it is set again or no longer used (windevvm secret unuse, or [secrets] use in .windevvm.toml). Use -f to remove it anyway", name, strings.Join(users, ", "))
		}
		global, err := globalUse().Has(name)
		if err != nil {
			return err
		}
		if global && !force {
			return fmt.Errorf("every VM uses %s (windevvm secret use --global); removing it would cut every VM off the network until it is set again. Run windevvm secret unuse %s --global first, or use -f to remove it from both", name, name)
		}
		args = []string{"rm", name}
		if err := store().Remove(args[1]); err != nil {
			return err
		}
		// Unlike a VM's own list, the global list is windevvm's to edit, and
		// leaving the name there would break every VM, so -f cleans it up.
		if global {
			if _, err := globalUse().Set(false, name); err != nil {
				return err
			}
			fmt.Printf("Removed %s from global use.\n", name)
		}
		reloadDaemonIfRunning()
		fmt.Printf("Removed secret %s.\n", args[1])
		return nil
	}
	return fmt.Errorf("unknown secret command %q", args[0])
}

func presetNames() string {
	var names []string
	for n := range secrets.Presets {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func secretSet(args []string) error {
	name, rest := splitName(args)
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	preset := fs.String("preset", "", "use a built-in binding: "+presetNames())
	hosts := fs.String("hosts", "", "comma-separated hosts the secret is injected into")
	in := fs.String("in", "", "comma-separated locations: header (default), url, body")
	fromEnv := fs.String("from-env", "", "read the value from this environment variable instead of prompting")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if name == "" {
		name = fs.Arg(0)
	}
	if name == "" {
		return errors.New("usage: windevvm secret set NAME [--preset P | --hosts h1,h2]")
	}

	sec := secrets.Secret{Name: name, Hosts: splitList(*hosts)}
	var note string
	if *preset != "" {
		p, ok := secrets.Presets[*preset]
		if !ok {
			return fmt.Errorf("unknown preset %q (have %s)", *preset, presetNames())
		}
		if len(sec.Hosts) == 0 {
			sec.Hosts = p.Hosts
		}
		sec.In = p.In
		note = p.Note
	}
	if *in != "" {
		sec.In = nil
		for _, l := range splitList(*in) {
			loc, err := secrets.ParseLocation(l)
			if err != nil {
				return err
			}
			sec.In = append(sec.In, loc)
		}
	}
	if len(sec.Hosts) == 0 {
		return errors.New("say where the secret may be sent with --preset or --hosts")
	}
	if err := sec.Validate(); err != nil {
		return err
	}

	value, err := readValue(name, *fromEnv)
	if err != nil {
		return err
	}
	sec.Value = value
	if err := store().Set(sec); err != nil {
		return err
	}
	reloadDaemonIfRunning()
	fmt.Printf("Saved secret %s (encrypted for your Windows user). Injected only into HTTPS requests to: %s\n", name, strings.Join(sec.Hosts, ", "))
	if note != "" {
		fmt.Println(note)
	}
	return nil
}

func readValue(name, fromEnv string) ([]byte, error) {
	if fromEnv != "" {
		v := os.Getenv(fromEnv)
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty", fromEnv)
		}
		return []byte(v), nil
	}
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprintf(os.Stderr, "Value for %s (input hidden): ", name)
		v, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		if len(v) == 0 {
			return nil, errors.New("empty value")
		}
		return v, nil
	}
	v, err := io.ReadAll(bufio.NewReader(os.Stdin))
	if err != nil {
		return nil, err
	}
	v = []byte(strings.TrimRight(string(v), "\r\n"))
	if len(v) == 0 {
		return nil, errors.New("empty value on stdin")
	}
	return v, nil
}

func secretList() error {
	list, err := store().List()
	if err != nil {
		return err
	}
	global, err := globalUse().Names()
	if err != nil {
		return err
	}
	if len(list) == 0 && len(global) == 0 {
		fmt.Println("No secrets yet. Add one with: windevvm secret set NAME --preset github")
		return nil
	}
	for _, s := range list {
		mark := ""
		if slices.Contains(global, s.Name) {
			mark = "   (every VM)"
		}
		in := "header"
		if len(s.In) > 0 {
			var parts []string
			for _, l := range s.In {
				parts = append(parts, string(l))
			}
			in = strings.Join(parts, ",")
		}
		fmt.Printf("%-24s hosts: %s   in: %s%s\n", s.Name, strings.Join(s.Hosts, ", "), in, mark)
	}
	if len(global) > 0 {
		fmt.Printf("\nUsed by every VM (secret use --global): %s\n", strings.Join(global, ", "))
	} else {
		fmt.Println("\nNo secrets are used by every VM (add one with: windevvm secret use NAME --global).")
	}
	return nil
}

// secretUseGlobal adds secrets to (or removes them from) the list every VM
// uses, then brings every VM in line.
func secretUseGlobal(names []string, use bool) error {
	if use {
		for _, name := range names {
			if _, err := store().Meta(name); err != nil {
				return err
			}
		}
	}
	changed, err := globalUse().Set(use, names...)
	if err != nil {
		return err
	}
	if !changed {
		if use {
			fmt.Printf("Every VM already uses %s.\n", strings.Join(names, ", "))
		} else {
			fmt.Printf("%s isn't used by every VM; nothing to do. A VM's own use is removed with: windevvm secret unuse NAME\n", strings.Join(names, ", "))
		}
		return nil
	}
	if use {
		fmt.Printf("Every VM now gets a placeholder for %s; the proxy swaps in the real value for its hosts.\n", strings.Join(names, ", "))
	} else {
		fmt.Printf("VMs no longer get %s from global use (a VM's own use or .windevvm.toml still applies).\n", strings.Join(names, ", "))
	}
	return applyNetworkAll()
}

// applyNetworkAll pushes the current network configuration into every
// running VM and has the daemon reload. A VM that can't be updated is a
// warning: the change is saved and its next windevvm up applies it.
func applyNetworkAll() error {
	m, err := newManager()
	if err != nil {
		return err
	}
	recs, err := m.Store.All()
	if err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()
	var updated []string
	for _, rec := range recs {
		running, err := m.ApplyNetwork(ctx, rec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "windevvm: warning: %s: %v (its next windevvm up applies the change)\n", rec.Name, err)
			continue
		}
		if running {
			updated = append(updated, rec.Name)
		}
	}
	if len(updated) > 0 {
		fmt.Printf("Updated running VMs: %s. Open a new shell in them to pick up the change.\n", strings.Join(updated, ", "))
	}
	return nil
}

// secretUse exposes secrets to (or hides them from) this project's VM.
func secretUse(args []string, use bool) error {
	args, vmName, global, err := networkFlags(args)
	if err != nil {
		return err
	}
	verb := "use"
	if !use {
		verb = "unuse"
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: windevvm secret %s NAME... [--vm NAME | --global]", verb)
	}
	if global {
		if vmName != "" {
			return errors.New("--global and --vm don't go together")
		}
		return secretUseGlobal(args, use)
	}
	m, err := newManager()
	if err != nil {
		return err
	}
	rec, err := resolveVM(m, vmName)
	if err != nil {
		return err
	}
	proj, err := config.LoadProject(rec.Project)
	if err != nil {
		return err
	}
	inProject := map[string]bool{}
	for _, n := range proj.Secrets.Use {
		inProject[n] = true
	}
	current := map[string]bool{}
	for _, n := range rec.Secrets {
		current[n] = true
	}
	for _, name := range args {
		if use {
			if _, err := store().Meta(name); err != nil {
				return err
			}
			current[name] = true
		} else {
			if inProject[name] {
				return fmt.Errorf("%s is listed under [secrets] use in %s; remove it there", name, rec.Project+`\.windevvm.toml`)
			}
			delete(current, name)
		}
	}
	rec.Secrets = rec.Secrets[:0]
	for n := range current {
		rec.Secrets = append(rec.Secrets, n)
	}
	sort.Strings(rec.Secrets)
	if err := m.Store.Save(rec); err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()
	running, err := m.ApplyNetwork(ctx, rec)
	if err != nil {
		return err
	}
	if use {
		for _, name := range args {
			fmt.Printf("%s: $%s=%s inside the VM; the proxy swaps in the real value for its hosts.\n", rec.Name, name, rec.Placeholders[name])
		}
	} else {
		fmt.Printf("%s no longer has %s.\n", rec.Name, strings.Join(args, ", "))
		for _, name := range args {
			if g, _ := globalUse().Has(name); g {
				fmt.Printf("Note: every VM still gets %s through global use (windevvm secret unuse %s --global).\n", name, name)
			}
		}
	}
	if running {
		fmt.Println("Open a new shell in the VM to pick up the change.")
	}
	return nil
}

// secretUsers lists the VMs that use a secret, through .windevvm.toml or
// windevvm secret use.
func secretUsers(name string) ([]string, error) {
	cfg, err := config.LoadGlobal()
	if err != nil {
		return nil, err
	}
	recs, err := newNet(cfg).Store.All()
	if err != nil {
		return nil, err
	}
	var users []string
	for _, rec := range recs {
		proj, err := config.LoadProject(rec.Project)
		if err != nil {
			proj = config.Project{}
		}
		if slices.Contains(egress.SecretsInUse(proj.Secrets.Use, rec.Secrets), name) {
			users = append(users, rec.Name)
		}
	}
	return users, nil
}

// Package agents moves coding agent settings (Claude Code, Codex) between
// the host, a store under windevvm's data dir, and VMs. It only ever touches
// a fixed allowlist of files per agent, so credentials, history and caches
// never leave the machine they are on.
package agents

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Kind describes one coding agent's settings.
type Kind struct {
	Name string // "claude" or "codex"
	// Home is the settings folder's name under the user's home directory,
	// on the host and in the VM.
	Home string
	// Files are single files directly in Home; Dirs are folders in Home
	// copied with everything below them. Nothing else is ever copied.
	Files []string
	Dirs  []string
	// Secret and Preset are the secret `agent login` stores, and the preset
	// whose hosts it is bound to.
	Secret string
	Preset string
}

var (
	// Claude is Claude Code. Its credentials (.credentials.json), history,
	// projects/, todos/, statsig/, shell snapshots, plugins and ide/ all
	// stay out by not being on the list.
	Claude = Kind{
		Name: "claude", Home: ".claude",
		Files:  []string{"settings.json", "CLAUDE.md"},
		Dirs:   []string{"commands", "agents", "skills"},
		Secret: "CLAUDE_CODE_OAUTH_TOKEN", Preset: "anthropic",
	}
	// Codex is the OpenAI Codex CLI. auth.json stays out.
	Codex = Kind{
		Name: "codex", Home: ".codex",
		Files:  []string{"config.toml", "AGENTS.md"},
		Secret: "OPENAI_API_KEY", Preset: "openai",
	}
	// Kinds are all agents, in display order.
	Kinds = []Kind{Claude, Codex}
)

// Lookup finds an agent by name.
func Lookup(name string) (Kind, error) {
	for _, k := range Kinds {
		if k.Name == name {
			return k, nil
		}
	}
	return Kind{}, fmt.Errorf("unknown agent %q (want claude or codex)", name)
}

// Limits on what is copied, so a runaway skills folder can't fill memory.
const (
	MaxFile  = 4 << 20
	MaxTotal = 64 << 20
)

// Allowed reports whether rel (slash-separated, relative to Home) is in the
// agent's allowlist. It rejects anything that isn't already a clean relative
// path, so "a/../b", "/x" and "C:x" never match.
func (k Kind) Allowed(rel string) bool {
	if rel == "" || path.Clean(rel) != rel || path.IsAbs(rel) || strings.Contains(rel, `\`) || strings.Contains(rel, ":") {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || part == "." || part == "" {
			return false
		}
	}
	for _, f := range k.Files {
		if rel == f {
			return true
		}
	}
	for _, d := range k.Dirs {
		if strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// File is one settings file, Path relative to the agent's Home.
type File struct {
	Path string
	Data []byte
}

// Collect reads the agent's allowlisted files under root. Symlinks and
// anything that isn't a regular file are skipped and reported, as are files
// over MaxFile. A missing root is an empty set.
func Collect(root string, k Kind) (files []File, skipped []string, err error) {
	total := 0
	add := func(rel, p string) error {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			skipped = append(skipped, rel+" (not a regular file)")
			return nil
		}
		if fi.Size() > MaxFile {
			skipped = append(skipped, fmt.Sprintf("%s (larger than %d MB)", rel, MaxFile>>20))
			return nil
		}
		if total += int(fi.Size()); total > MaxTotal {
			return fmt.Errorf("%s: more than %d MB of settings", root, MaxTotal>>20)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files = append(files, File{Path: rel, Data: b})
		return nil
	}
	for _, f := range k.Files {
		if err := add(f, filepath.Join(root, f)); err != nil {
			return nil, nil, err
		}
	}
	for _, d := range k.Dirs {
		dir := filepath.Join(root, d)
		fi, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !fi.IsDir() {
			skipped = append(skipped, d+" (not a folder)")
			continue
		}
		// WalkDir doesn't follow symlinks, and add skips them.
		err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if !k.Allowed(rel) {
				skipped = append(skipped, rel+" (unusual name)")
				return nil
			}
			return add(rel, p)
		})
		if err != nil {
			return nil, nil, err
		}
	}
	sortFiles(files)
	return files, skipped, nil
}

func sortFiles(files []File) {
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
}

// hostOnlySettings are Claude settings.json keys that name host programs
// (hooks and the status line are shell commands, often PowerShell or C:\
// paths; apiKeyHelper prints a credential), so they don't belong in a VM.
var hostOnlySettings = []string{"hooks", "statusLine", "apiKeyHelper"}

// FilterClaudeSettings drops host-only keys from a Claude settings.json,
// keeping the order of the rest. keepHooks keeps hooks and statusLine (but
// never apiKeyHelper). dropped lists the removed keys.
func FilterClaudeSettings(data []byte, keepHooks bool) (out []byte, dropped []string, err error) {
	drop := map[string]bool{"apiKeyHelper": true}
	if !keepHooks {
		drop["hooks"], drop["statusLine"] = true, true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, fmt.Errorf("settings.json: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil, errors.New("settings.json: not a JSON object")
	}
	var b bytes.Buffer
	b.WriteString("{")
	n := 0
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, fmt.Errorf("settings.json: %w", err)
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, nil, fmt.Errorf("settings.json: %w", err)
		}
		if drop[key] {
			dropped = append(dropped, key)
			continue
		}
		var val bytes.Buffer
		if err := json.Indent(&val, raw, "  ", "  "); err != nil {
			return nil, nil, err
		}
		kb, _ := json.Marshal(key)
		if n > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "\n  %s: %s", kb, val.Bytes())
		n++
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, fmt.Errorf("settings.json: %w", err)
	}
	if n > 0 {
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	return b.Bytes(), dropped, nil
}

// Import reads an agent's settings from the host home directory, ready for
// the store. notes says what was dropped or skipped.
func Import(home string, k Kind, keepHooks bool) (files []File, notes []string, err error) {
	files, skipped, err := Collect(filepath.Join(home, k.Home), k)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range skipped {
		notes = append(notes, "skipped "+s)
	}
	if k.Name != Claude.Name {
		return files, notes, nil
	}
	for i, f := range files {
		if f.Path != "settings.json" {
			continue
		}
		out, dropped, err := FilterClaudeSettings(f.Data, keepHooks)
		if err != nil {
			return nil, nil, err
		}
		files[i].Data = out
		for _, d := range dropped {
			notes = append(notes, fmt.Sprintf("dropped %q from settings.json (host-specific)", d))
		}
	}
	return files, notes, nil
}

// WriteStore replaces the store folder dir with files. It writes a fresh
// folder next to it first, so an interrupted write leaves the old store.
func WriteStore(dir string, k Kind, files []File) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".new-"+k.Name+"-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range files {
		if !k.Allowed(f.Path) {
			return fmt.Errorf("refusing to store %s: not a %s settings file", f.Path, k.Name)
		}
		p := filepath.Join(tmp, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			return err
		}
	}
	old := dir + ".old"
	os.RemoveAll(old)
	if err := os.Rename(dir, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		os.Rename(old, dir)
		return err
	}
	return os.RemoveAll(old)
}

// ReadStore returns the store's files (nil if there is no store).
func ReadStore(dir string, k Kind) ([]File, error) {
	files, _, err := Collect(dir, k)
	return files, err
}

// Exists reports whether a store folder exists.
func Exists(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir()
}

// copyLimited reads at most MaxFile+1 bytes so oversize entries are caught.
func copyLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFile {
		return nil, fmt.Errorf("larger than %d MB", MaxFile>>20)
	}
	return b, nil
}

// PrepareSaved readies settings fetched from a VM for the store. A VM is
// less trusted than the host, and the store is pushed into every VM, so
// apiKeyHelper is always dropped from Claude's settings.json (as on import);
// droppedHelper reports whether it was there. windevvm's own guide block is
// taken out of Codex's AGENTS.md, since every `up` adds it back.
func PrepareSaved(k Kind, files []File) (out []File, droppedHelper bool, err error) {
	if k.Name != Claude.Name {
		for _, f := range files {
			if k.Name == Codex.Name && f.Path == "AGENTS.md" {
				data, ok := StripGuide(f.Data)
				if !ok {
					continue
				}
				f.Data = data
			}
			out = append(out, f)
		}
		return out, false, nil
	}
	out = append([]File(nil), files...)
	for i, f := range out {
		if f.Path != "settings.json" {
			continue
		}
		data, dropped, err := FilterClaudeSettings(f.Data, true)
		if err != nil {
			return nil, false, err
		}
		out[i].Data = data
		droppedHelper = len(dropped) > 0
	}
	return out, droppedHelper, nil
}

// CommandKeyChanges lists the settings.json keys that make Claude Code run
// commands (hooks, statusLine, apiKeyHelper) and that are new or different
// in next compared with cur. Saving such a change spreads it to every VM.
func CommandKeyChanges(cur, next []File) ([]string, error) {
	keys := func(files []File) (map[string]string, error) {
		m := map[string]string{}
		for _, f := range files {
			if f.Path != "settings.json" {
				continue
			}
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(f.Data, &obj); err != nil {
				return nil, fmt.Errorf("settings.json: %w", err)
			}
			for _, k := range hostOnlySettings {
				if v, ok := obj[k]; ok {
					var b bytes.Buffer
					if err := json.Compact(&b, v); err != nil {
						return nil, err
					}
					m[k] = b.String()
				}
			}
		}
		return m, nil
	}
	a, err := keys(cur)
	if err != nil {
		return nil, err
	}
	b, err := keys(next)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, k := range hostOnlySettings {
		if v, ok := b[k]; ok && a[k] != v {
			changed = append(changed, k)
		}
	}
	return changed, nil
}

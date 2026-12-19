package agents

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	for rel, want := range map[string]bool{
		"settings.json":             true,
		"CLAUDE.md":                 true,
		"commands/x.md":             true,
		"skills/a/SKILL.md":         true,
		".credentials.json":         false,
		"history.jsonl":             false,
		"projects/p/s.jsonl":        false,
		"commands":                  false,
		"commands/../settings.json": false,
		"/settings.json":            false,
		"./settings.json":           false,
		`commands\x.md`:             false,
		"C:settings.json":           false,
		"commands//x.md":            false,
	} {
		if got := Claude.Allowed(rel); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", rel, got, want)
		}
	}
	if Codex.Allowed("auth.json") || !Codex.Allowed("config.toml") || Codex.Allowed("commands/x.md") {
		t.Error("codex allowlist wrong")
	}
}

const hostSettings = `{
  "model": "opus",
  "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "powershell -File C:\\x.ps1"}]}]},
  "permissions": {"allow": ["Bash(npm test)"]},
  "statusLine": {"type": "command", "command": "C:\\bin\\status.exe"},
  "apiKeyHelper": "C:\\bin\\key.cmd",
  "env": {"FOO": "1"}
}`

func TestFilterClaudeSettings(t *testing.T) {
	out, dropped, err := FilterClaudeSettings([]byte(hostSettings), false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(dropped, ",") != "hooks,statusLine,apiKeyHelper" {
		t.Fatalf("dropped = %v", dropped)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("output isn't JSON: %v\n%s", err, out)
	}
	for _, k := range []string{"hooks", "statusLine", "apiKeyHelper"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s kept", k)
		}
	}
	if m["model"] != "opus" || m["env"] == nil || m["permissions"] == nil {
		t.Errorf("lost keys: %s", out)
	}
	// Key order is kept, so diffs against the store stay readable.
	if strings.Index(string(out), `"model"`) > strings.Index(string(out), `"permissions"`) {
		t.Errorf("order changed:\n%s", out)
	}

	out, dropped, err = FilterClaudeSettings([]byte(hostSettings), true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(dropped, ",") != "apiKeyHelper" || !strings.Contains(string(out), `"hooks"`) || !strings.Contains(string(out), `"statusLine"`) {
		t.Fatalf("keep-hooks: dropped %v\n%s", dropped, out)
	}
	if _, _, err := FilterClaudeSettings([]byte(`[1]`), false); err == nil {
		t.Fatal("non-object accepted")
	}
	if out, _, err := FilterClaudeSettings([]byte(`{}`), false); err != nil || string(out) != "{}\n" {
		t.Fatalf("empty object: %q %v", out, err)
	}
}

func writeFile(t *testing.T, p, data string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestImportSelectsOnlyAllowedFiles(t *testing.T) {
	home := t.TempDir()
	c := filepath.Join(home, ".claude")
	writeFile(t, filepath.Join(c, "settings.json"), hostSettings)
	writeFile(t, filepath.Join(c, "CLAUDE.md"), "be brief\n")
	writeFile(t, filepath.Join(c, "commands", "ship.md"), "ship it\n")
	writeFile(t, filepath.Join(c, "skills", "x", "SKILL.md"), "skill\n")
	for _, never := range []string{
		".credentials.json", "history.jsonl", "projects/p/s.jsonl", "todos/t.json",
		"statsig/s", "shell-snapshots/s.sh", "plugins/cache/x", "ide/1.lock", "keybindings.json",
		"settings.local.json",
	} {
		writeFile(t, filepath.Join(c, filepath.FromSlash(never)), "secret")
	}
	writeFile(t, filepath.Join(home, ".codex", "config.toml"), "model = \"o3\"\n")
	writeFile(t, filepath.Join(home, ".codex", "auth.json"), `{"OPENAI_API_KEY":"sk-real"}`)
	// A symlink inside an allowed folder is skipped (where the OS lets us make one).
	symlinked := os.Symlink(filepath.Join(c, ".credentials.json"), filepath.Join(c, "commands", "creds.md")) == nil

	files, notes, err := Import(home, Claude, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.Path)
		if strings.Contains(string(f.Data), "secret") {
			t.Errorf("%s holds excluded content", f.Path)
		}
	}
	if strings.Join(got, ",") != "CLAUDE.md,commands/ship.md,settings.json,skills/x/SKILL.md" {
		t.Fatalf("imported %v", got)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, `"hooks"`) || !strings.Contains(joined, `"apiKeyHelper"`) {
		t.Errorf("notes don't say what was dropped: %v", notes)
	}
	if symlinked && !strings.Contains(joined, "commands/creds.md") {
		t.Errorf("symlink not reported: %v", notes)
	}

	files, _, err = Import(home, Codex, false)
	if err != nil || len(files) != 1 || files[0].Path != "config.toml" {
		t.Fatalf("codex import: %v %v", files, err)
	}
	if files, _, err := Import(t.TempDir(), Claude, false); err != nil || len(files) != 0 {
		t.Fatalf("missing folder: %v %v", files, err)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agents", "claude")
	files := []File{{"settings.json", []byte("{}\n")}, {"commands/a.md", []byte("a\n")}}
	if err := WriteStore(dir, Claude, files); err != nil {
		t.Fatal(err)
	}
	if err := WriteStore(dir, Claude, files[:1]); err != nil { // replaces, doesn't merge
		t.Fatal(err)
	}
	got, err := ReadStore(dir, Claude)
	if err != nil || len(got) != 1 || got[0].Path != "settings.json" {
		t.Fatalf("store = %v %v", got, err)
	}
	if err := WriteStore(dir, Claude, []File{{".credentials.json", []byte("x")}}); err == nil {
		t.Fatal("stored a file outside the allowlist")
	}
	if got, _ := ReadStore(dir, Claude); len(got) != 1 {
		t.Fatal("failed write damaged the store")
	}
}

type entry struct {
	name, link string
	typ        byte
	data       string
}

func makeTar(t *testing.T, entries ...entry) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: 0o644, Size: int64(len(e.data))}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.data))
		}
	}
	tw.Close()
	return &b
}

func TestReadTarSafety(t *testing.T) {
	files, rejected, err := ReadTar(makeTar(t,
		entry{name: "commands/", typ: tar.TypeDir},
		entry{name: "settings.json", typ: tar.TypeReg, data: "{}"},
		entry{name: "./commands/a.md", typ: tar.TypeReg, data: "a"},
		entry{name: "commands/evil.md", typ: tar.TypeSymlink, link: "/etc/shadow"},
		entry{name: "commands/hard.md", typ: tar.TypeLink, link: "settings.json"},
		entry{name: ".credentials.json", typ: tar.TypeReg, data: "tok"},
		entry{name: "commands/fifo", typ: tar.TypeFifo},
	), Claude)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "commands/a.md" || files[1].Path != "settings.json" {
		t.Fatalf("files = %v", files)
	}
	if len(rejected) != 4 {
		t.Fatalf("rejected = %v", rejected)
	}
	for _, bad := range []string{"/etc/passwd", "../x", "commands/../../x", `..\x`} {
		if _, _, err := ReadTar(makeTar(t, entry{name: bad, typ: tar.TypeReg, data: "x"}), Claude); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if files, _, err := ReadTar(bytes.NewReader(nil), Claude); err != nil || len(files) != 0 {
		t.Fatalf("empty stream: %v %v", files, err)
	}

	// WriteTar's output reads back unchanged.
	var b bytes.Buffer
	in := []File{{"commands/a.md", []byte("a\n")}, {"settings.json", []byte("{}\n")}}
	if err := WriteTar(&b, in); err != nil {
		t.Fatal(err)
	}
	out, rejected, err := ReadTar(&b, Claude)
	if err != nil || len(rejected) != 0 || Diff(in, out, "a", "b") != "" {
		t.Fatalf("round trip: %v %v %v", out, rejected, err)
	}
}

func TestScripts(t *testing.T) {
	ph := "wdvm_ph_OPENAI_API_KEY_0123456789abcdef0123456789abcdef"
	s, err := CodexLoginScript(ph)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"printf '%s\\n' '" + ph + "' | codex login --with-api-key",
		`grep -qF '` + ph + `' "$auth"`,
		`auth="${CODEX_HOME:-$HOME/.codex}/auth.json"`,
		CodexNotFound, ScriptOK,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("codex script lacks %q:\n%s", want, s)
		}
	}
	if _, err := CodexLoginScript("x'; rm -rf ~; '"); err == nil {
		t.Fatal("unsafe placeholder accepted")
	}

	o := OnboardingScript()
	for _, want := range []string{
		`os.path.expanduser("~/.claude.json")`,
		`d["hasCompletedOnboarding"] = True`,
		"json.load(f)", // merges into the existing file
		"os.replace(tmp, p)",
		"isn't a JSON object; left it alone",
		ScriptOK,
	} {
		if !strings.Contains(o, want) {
			t.Errorf("onboarding script lacks %q", want)
		}
	}

	if p := PushCommand(Claude); p != `mkdir -p "$HOME/.claude" && tar -x --no-same-owner -C "$HOME/.claude"` {
		t.Errorf("push command = %s", p)
	}
	f := FetchScript(Claude)
	if !strings.Contains(f, `cd "$HOME/.claude"`) || !strings.Contains(f, "for p in settings.json CLAUDE.md commands agents skills; do") || strings.Contains(f, "credentials") {
		t.Errorf("fetch script:\n%s", f)
	}
}

func TestCheckToken(t *testing.T) {
	v, warn, err := CheckToken(Claude, "  sk-ant-oat01-abc\r\n")
	if err != nil || v != "sk-ant-oat01-abc" || warn != "" {
		t.Fatal(v, warn, err)
	}
	if _, warn, err := CheckToken(Claude, "sk-ant-api03-abc"); err != nil || warn == "" {
		t.Fatal("expected a warning for an API key prefix", err)
	}
	if _, _, err := CheckToken(Claude, "sk-ant oat"); err == nil {
		t.Fatal("inner whitespace accepted")
	}
	if _, _, err := CheckToken(Codex, "   "); err == nil {
		t.Fatal("empty accepted")
	}
	if _, warn, _ := CheckToken(Codex, "sk-proj-abc"); warn != "" {
		t.Fatal("unexpected warning", warn)
	}
}

func TestDiff(t *testing.T) {
	a := []File{{"CLAUDE.md", []byte("one\ntwo\nthree\nfour\nfive\nsix\nseven\nl8\nl9\nl10\n")}, {"commands/old.md", []byte("x")}}
	b := []File{{"CLAUDE.md", []byte("one\ntwo\nthree\nFOUR\nfive\nsix\nseven\nl8\nl9\nl10\neight\n")}, {"commands/new.md", []byte("y\n")}}
	d := Diff(a, b, "store", "vm")
	for _, want := range []string{
		"--- store/CLAUDE.md\n+++ vm/CLAUDE.md\n",
		"@@\n  two\n  three\n- four\n+ FOUR\n  five\n  six\n@@\n  l9\n  l10\n+ eight\n",
		"+ eight\n",
		"removed commands/old.md (only in store)",
		"added commands/new.md (1 lines)",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("diff lacks %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, "  one\n") {
		t.Errorf("too much context:\n%s", d)
	}
	if Diff(a, a, "x", "y") != "" {
		t.Fatal("identical sets differ")
	}
}

func TestSaveCommandKeys(t *testing.T) {
	store := []File{{"settings.json", []byte(`{"model":"opus","statusLine":{"type":"command","command":"x"}}`)}}
	vm := []File{{"settings.json", []byte(`{
  "model": "sonnet",
  "statusLine": {"command": "x", "type": "command"},
  "hooks": {"Stop": []},
  "apiKeyHelper": "/tmp/k.sh"
}`)}}
	got, err := CommandKeyChanges(store, vm)
	if err != nil {
		t.Fatal(err)
	}
	// statusLine only differs in key order, which json.Compact keeps, so it
	// counts as changed; reformatting alone must not.
	if strings.Join(got, ",") != "hooks,statusLine,apiKeyHelper" {
		t.Fatalf("changes = %v", got)
	}
	same := []File{{"settings.json", []byte("{\n  \"statusLine\": {\"type\": \"command\",  \"command\": \"x\"}\n}")}}
	if got, _ := CommandKeyChanges(store, same); len(got) != 0 {
		t.Fatalf("whitespace-only change flagged: %v", got)
	}
	if got, _ := CommandKeyChanges(nil, []File{{"CLAUDE.md", []byte("hooks")}}); len(got) != 0 {
		t.Fatalf("non-settings file flagged: %v", got)
	}

	out, dropped, err := PrepareSaved(Claude, vm)
	if err != nil || !dropped || strings.Contains(string(out[0].Data), "apiKeyHelper") || !strings.Contains(string(out[0].Data), `"hooks"`) {
		t.Fatalf("prepare: dropped=%v err=%v\n%s", dropped, err, out[0].Data)
	}
	if strings.Contains(string(vm[0].Data), "apiKeyHelper") == false {
		t.Fatal("PrepareSaved modified its input")
	}
	got, _ = CommandKeyChanges(store, out)
	if strings.Join(got, ",") != "hooks,statusLine" {
		t.Fatalf("after prepare = %v", got)
	}
}

func TestNpmName(t *testing.T) {
	for spec, want := range map[string]string{
		"@anthropic-ai/claude-code": "@anthropic-ai/claude-code",
		"@openai/codex@0.99.1":      "@openai/codex",
		"typescript":                "typescript",
		"typescript@5":              "typescript",
	} {
		if got, err := NpmName(spec); err != nil || got != want {
			t.Errorf("NpmName(%q) = %q, %v; want %q", spec, got, err, want)
		}
	}
	for _, bad := range []string{"", "../x", "a b", "@scope/", "x;rm -rf /", "git+https://x"} {
		if _, err := NpmName(bad); err == nil {
			t.Errorf("NpmName(%q) accepted", bad)
		}
	}
}

func TestRelocateScript(t *testing.T) {
	s, err := RelocateScript([]string{"@anthropic-ai/claude-code", "@openai/codex@1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"for pkg in @anthropic-ai/claude-code @openai/codex; do", `rm -f "$SHIMS/$cmd"`, "echo " + ScriptOK} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if _, err := RelocateScript([]string{"x; reboot"}); err == nil {
		t.Error("accepted a bad package name")
	}
}

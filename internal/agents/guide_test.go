package agents

import (
	"strings"
	"testing"
)

func TestGuideSafeInScript(t *testing.T) {
	for _, bad := range []string{"WDVM_GUIDE_EOF", "WDVM_EOF", guideBegin, guideEnd} {
		if strings.Contains(Guide, bad) {
			t.Errorf("guide contains %q", bad)
		}
	}
	s := GuideScript()
	if !strings.Contains(s, "# You are inside a windevvm sandbox VM\n") || !strings.Contains(s, GuideClaudePath) || !strings.Contains(s, ScriptOK) {
		t.Fatalf("script:\n%s", s)
	}
	// Codex's project docs default to a 32 KiB budget shared with the
	// user's own AGENTS.md; leave most of it to them.
	if len(Guide) > 8<<10 {
		t.Errorf("guide is %d bytes", len(Guide))
	}
}

func block() string {
	return guideBegin + "\n" + strings.TrimRight(Guide, "\n") + "\n" + guideEnd + "\n"
}

func TestStripGuide(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"mine\n", "mine\n", true},
		{"mine\n\n" + block(), "mine\n", true},
		{"mine  \n\n\n" + block(), "mine\n", true},
		{block(), "", false},
		{"\n" + block(), "", false},
		{"no newline at end", "no newline at end", true},
	} {
		got, ok := StripGuide([]byte(c.in))
		if string(got) != c.want || ok != c.ok {
			t.Errorf("StripGuide(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestPrepareSavedStripsCodexGuide(t *testing.T) {
	in := []File{{"AGENTS.md", []byte("be brief\n\n" + block())}, {"config.toml", []byte("model = \"x\"\n")}}
	out, _, err := PrepareSaved(Codex, in)
	if err != nil || len(out) != 2 || string(out[0].Data) != "be brief\n" || string(out[1].Data) != "model = \"x\"\n" {
		t.Fatalf("got %v %q", err, out)
	}
	if !strings.Contains(string(in[0].Data), guideBegin) {
		t.Fatal("PrepareSaved modified its input")
	}
	out, _, _ = PrepareSaved(Codex, []File{{"AGENTS.md", []byte(block())}})
	if len(out) != 0 {
		t.Fatalf("an AGENTS.md holding only the guide should be dropped, got %q", out)
	}
}

func TestGuideHasNoCR(t *testing.T) {
	if strings.Contains(Guide, "\r") || strings.Contains(GuideScript(), "\r") {
		t.Fatal("CR in the guide; the VM would get CRLF files")
	}
}

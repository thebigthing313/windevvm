package agents

import (
	_ "embed"
	"regexp"
	"strings"
)

// Guide tells a coding agent inside a VM what windevvm changes about its
// environment: files are a clone, the network goes through the proxy,
// secrets are placeholders, ports are forwarded. Every `up` installs it as
// Claude Code's managed CLAUDE.md and as a marked block in Codex's global
// AGENTS.md.
//
//go:embed guide.md
var guideFile string

// Guide is guide.md with LF line endings, whatever the checkout uses.
var Guide = strings.ReplaceAll(guideFile, "\r\n", "\n")

// GuideClaudePath is Claude Code's managed-policy CLAUDE.md on Linux. Claude
// Code loads it in every project, before the user's own ~/.claude/CLAUDE.md,
// so it never collides with the imported settings store.
const GuideClaudePath = "/etc/claude-code/CLAUDE.md"

// Markers around the guide inside ~/.codex/AGENTS.md, which Codex reads as
// its one global instructions file and which the settings store also owns.
const (
	guideBegin = "<!-- BEGIN windevvm -->"
	guideEnd   = "<!-- END windevvm -->"
)

var guideBlockRE = regexp.MustCompile(`(?ms)^` + regexp.QuoteMeta(guideBegin) + `$.*?^` + regexp.QuoteMeta(guideEnd) + `$\n?`)

// StripGuide removes windevvm's block from an AGENTS.md read back from a VM,
// along with the blank lines left behind, so `agent save` never copies the
// guide into the store. ok is false when nothing but the block was there.
func StripGuide(b []byte) (out []byte, ok bool) {
	if !guideBlockRE.Match(b) {
		return b, true
	}
	s := strings.TrimRight(guideBlockRE.ReplaceAllString(string(b), ""), " \t\r\n")
	if s == "" {
		return nil, false
	}
	return []byte(s + "\n"), true
}

// GuideScript, run as the dev user after the settings store is pushed,
// writes the guide to GuideClaudePath (with sudo) and replaces windevvm's
// block in ~/.codex/AGENTS.md, keeping the rest of that file. It writes
// only what changed.
func GuideScript() string {
	guide := strings.TrimRight(Guide, "\n") + "\n"
	return `set -e
g=$(mktemp)
trap 'rm -f "$g"' EXIT
cat > "$g" <<'WDVM_GUIDE_EOF'
` + guide + `WDVM_GUIDE_EOF
if ! cmp -s "$g" ` + GuideClaudePath + ` 2>/dev/null; then
  sudo install -D -m 0644 "$g" ` + GuideClaudePath + `
fi
python3 - "$g" <<'WDVM_EOF'
import os, re, sys
guide = open(sys.argv[1]).read().rstrip("\n")
d = os.path.expanduser("~/.codex")
os.makedirs(d, exist_ok=True)
p = os.path.join(d, "AGENTS.md")
try:
    with open(p) as f:
        cur = f.read()
except FileNotFoundError:
    cur = ""
block_re = re.compile(r"^` + regexp.QuoteMeta(guideBegin) + `$.*?^` + regexp.QuoteMeta(guideEnd) + `$\n?", re.M | re.S)
rest = block_re.sub("", cur).rstrip()
block = "` + guideBegin + `\n" + guide + "\n` + guideEnd + `\n"
new = rest + "\n\n" + block if rest else block
if new != cur:
    tmp = p + ".windevvm-tmp"
    with open(tmp, "w") as f:
        f.write(new)
    os.replace(tmp, p)
print("` + ScriptOK + `")
WDVM_EOF
`
}

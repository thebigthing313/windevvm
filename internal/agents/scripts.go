package agents

import (
	"fmt"
	"regexp"
	"strings"
)

// Markers the VM-side scripts print, so the caller can tell success from
// a shell that printed something unexpected.
const (
	ScriptOK      = "WDVM-AGENT-OK"
	CodexNotFound = "WDVM-CODEX-MISSING"
)

// PushCommand extracts a tar from WriteTar into the agent's Home in the VM,
// run as the dev user. tar overwrites the files it carries and leaves every
// other file alone; it never deletes.
func PushCommand(k Kind) string {
	return fmt.Sprintf(`mkdir -p "$HOME/%[1]s" && tar -x --no-same-owner -C "$HOME/%[1]s"`, k.Home)
}

// FetchScript writes a tar of the agent's allowlisted files in the VM to
// stdout, or nothing if there are none. tar -c archives symlinks as links
// without following them; ReadTar then rejects them.
func FetchScript(k Kind) string {
	names := append(append([]string{}, k.Files...), k.Dirs...)
	return fmt.Sprintf(`set -e
cd "$HOME/%s" 2>/dev/null || exit 0
set --
for p in %s; do
  if [ -e "$p" ] || [ -L "$p" ]; then set -- "$@" "$p"; fi
done
[ $# -gt 0 ] || exit 0
exec tar -c -f - -- "$@"
`, k.Home, strings.Join(names, " "))
}

// OnboardingScript marks Claude Code's first-run screens (theme, login) as
// done in ~/.claude.json, so `claude` with CLAUDE_CODE_OAUTH_TOKEN starts
// straight away. It merges the key into the existing JSON, leaves the file
// alone if it already has it or isn't a JSON object, and writes atomically.
// hasCompletedOnboarding isn't in Claude Code's published settings
// reference; it is the key Claude Code itself writes when onboarding ends.
func OnboardingScript() string {
	return `python3 - <<'WDVM_EOF'
import json, os, sys
p = os.path.expanduser("~/.claude.json")
try:
    with open(p) as f:
        d = json.load(f)
except FileNotFoundError:
    d = {}
except ValueError:
    sys.exit("~/.claude.json isn't valid JSON; left it alone")
if not isinstance(d, dict):
    sys.exit("~/.claude.json isn't a JSON object; left it alone")
if d.get("hasCompletedOnboarding") is not True:
    d["hasCompletedOnboarding"] = True
    tmp = p + ".windevvm-tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
print("` + ScriptOK + `")
WDVM_EOF
`
}

var placeholderRE = regexp.MustCompile(`^wdvm_ph_[A-Za-z0-9_]+$`)

// CodexLoginScript logs Codex in with the VM's OPENAI_API_KEY placeholder
// (`codex login --with-api-key` reads the key from stdin and saves it in
// ~/.codex/auth.json). It does nothing if auth.json already holds this
// placeholder, so it is quiet on every `up` after the first. Run it in a
// login shell, so codex is on PATH.
func CodexLoginScript(placeholder string) (string, error) {
	if !placeholderRE.MatchString(placeholder) {
		return "", fmt.Errorf("bad placeholder %q", placeholder)
	}
	return fmt.Sprintf(`command -v codex >/dev/null 2>&1 || { echo %[2]s; exit 0; }
auth="${CODEX_HOME:-$HOME/.codex}/auth.json"
if [ -f "$auth" ] && grep -qF '%[1]s' "$auth"; then echo %[3]s; exit 0; fi
if ! out=$(printf '%%s\n' '%[1]s' | codex login --with-api-key 2>&1); then
  echo "$out"
  exit 1
fi
echo %[3]s
`, placeholder, CodexNotFound, ScriptOK), nil
}

// npmNameRE is an npm package name, optionally scoped.
var npmNameRE = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)

// NpmName returns the package name of an npm install spec such as
// "@openai/codex@1.2.3", or an error if it isn't a plain registry package.
func NpmName(spec string) (string, error) {
	name := spec
	if i := strings.LastIndex(spec, "@"); i > 0 {
		name = spec[:i]
	}
	if !npmNameRE.MatchString(name) {
		return "", fmt.Errorf("bad npm package %q", spec)
	}
	return name, nil
}

// RelocateScript, run as root, moves npm packages that older base images
// installed globally into mise's Node (Claude Code, Codex) to
// /usr/local/lib/node_modules, with their commands linked in /usr/local/bin.
// Inside mise's Node they only ran while that exact Node version was active:
// a project that pins another version got "claude is not provided by the
// active node", and mise prunes the version once no config names it, which
// would delete them. Each global package carries its own node_modules, so
// moving the folder is enough. The old links and mise's shims for those
// commands go too, because the shims come before /usr/local/bin on PATH. It
// does nothing for packages already in /usr/local, as in new images.
//
// NODES, DEST, BIN and SHIMS are variables only so tests can point them
// elsewhere.
func RelocateScript(specs []string) (string, error) {
	var names []string
	for _, s := range specs {
		n, err := NpmName(s)
		if err != nil {
			return "", err
		}
		names = append(names, n)
	}
	return `set -euo pipefail
NODES=${NODES:-/opt/mise/installs/node} DEST=${DEST:-/usr/local/lib/node_modules}
BIN=${BIN:-/usr/local/bin} SHIMS=${SHIMS:-/opt/mise/shims}
for pkg in ` + strings.Join(names, " ") + `; do
  [ -f "$DEST/$pkg/package.json" ] && continue
  src=
  # Real version folders only (aliases like 26 or lts are links), newest first.
  for n in $(find "$NODES" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -rV); do
    if [ -f "$n/lib/node_modules/$pkg/package.json" ]; then src=$n; break; fi
  done
  [ -n "$src" ] || continue
  mkdir -p "$(dirname "$DEST/$pkg")"
  mv "$src/lib/node_modules/$pkg" "$DEST/$pkg"
  chown -R root:root "$DEST/$pkg"
  jq -r 'if (.bin | type) == "string" then [(.name | split("/") | last), .bin] else (.bin // {} | to_entries[] | [.key, .value]) end | @tsv' "$DEST/$pkg/package.json" |
  while IFS=$'	' read -r cmd rel; do
    case "$cmd" in ''|*/*|.*) continue ;; esac
    chmod +x "$DEST/$pkg/$rel"
    ln -sfn "$DEST/$pkg/${rel#./}" "$BIN/$cmd"
    # The old link now dangles; a shim would shadow the new link.
    if [ -L "$src/bin/$cmd" ] && [ ! -e "$src/bin/$cmd" ]; then rm -f "$src/bin/$cmd"; fi
    rm -f "$SHIMS/$cmd"
    echo "moved $cmd out of Node $(basename "$src") to $BIN" >&2
  done
done
echo ` + ScriptOK + `
`, nil
}

// CheckToken checks a pasted agent credential: surrounding whitespace is
// trimmed, inner whitespace is an error, and an unexpected prefix is only a
// warning, since the formats can change.
func CheckToken(k Kind, v string) (clean, warning string, err error) {
	clean = strings.TrimSpace(v)
	if clean == "" {
		return "", "", fmt.Errorf("empty %s", k.Secret)
	}
	if strings.ContainsAny(clean, " \t\r\n") {
		return "", "", fmt.Errorf("%s contains whitespace; paste it as one line", k.Secret)
	}
	want := map[string]string{Claude.Name: "sk-ant-oat", Codex.Name: "sk-"}[k.Name]
	if want != "" && !strings.HasPrefix(clean, want) {
		warning = fmt.Sprintf("this doesn't start with %s, as %s values usually do; saved anyway", want, k.Secret)
	}
	return clean, warning, nil
}

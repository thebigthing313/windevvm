package vm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"windevvm/internal/config"
	"windevvm/internal/protect"
	"windevvm/internal/secrets"
)

func testNet(t *testing.T) (*Net, *Record) {
	t.Helper()
	root := t.TempDir()
	n := &Net{
		Store:        &Store{Root: filepath.Join(root, "vms")},
		Secrets:      &secrets.Store{Dir: filepath.Join(root, "secrets"), P: protect.Insecure{}},
		GlobalPolicy: filepath.Join(root, "policy"),
	}
	project := filepath.Join(root, "proj")
	os.MkdirAll(project, 0o755)
	rec := &Record{Name: NameFor(project), Project: project, IP: "10.77.0.12"}
	if err := n.Store.Save(rec); err != nil {
		t.Fatal(err)
	}
	return n, rec
}

func TestNetPolicySources(t *testing.T) {
	n, rec := testNet(t)
	os.WriteFile(filepath.Join(rec.Project, ".windevvm.toml"), []byte("[network]\ntier = \"allowlist\"\nallow = [\"*.supabase.co\"]\n"), 0o644)
	os.WriteFile(n.Store.PolicyPath(rec.Name), []byte("db.example.net:5432\n!registry.npmjs.org\n"), 0o644)

	p, err := n.Policy(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(n.GlobalPolicy); err != nil {
		t.Fatal("global policy file not created")
	}
	for host, want := range map[string]bool{
		"pypi.org":           true,  // default global preset
		"x.supabase.co":      true,  // project file
		"registry.npmjs.org": false, // denied by the VM policy
		"api.anthropic.com":  true,  // agent host
		"example.org":        false,
	} {
		if got := p.Decide(host, 443).Allow; got != want {
			t.Errorf("%s: allow=%v want %v", host, got, want)
		}
	}
	if !p.Decide("db.example.net", 5432).Allow {
		t.Error("VM policy port rule not applied")
	}

	rec.Tier = "none"
	p, _ = n.Policy(rec)
	if p.Decide("pypi.org", 443).Allow {
		t.Error("tier override ignored")
	}
}

func TestNetSecrets(t *testing.T) {
	n, rec := testNet(t)
	os.WriteFile(filepath.Join(rec.Project, ".windevvm.toml"), []byte("[secrets]\nuse = [\"GITHUB_TOKEN\"]\n"), 0o644)
	if _, err := n.Setup(rec); err == nil || !strings.Contains(err.Error(), "windevvm secret set GITHUB_TOKEN") {
		t.Fatalf("missing secret: %v", err)
	}
	n.Secrets.Set(secrets.Secret{Name: "GITHUB_TOKEN", Hosts: []string{"github.com"}, Value: []byte("ghp_realvalue123")})
	n.Secrets.Set(secrets.Secret{Name: "EXTRA", Hosts: []string{"api.extra.dev"}, Value: []byte("extra-value-1234")})
	rec.Secrets = []string{"EXTRA"}

	s, err := n.Setup(rec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.InUse, ",") != "EXTRA,GITHUB_TOKEN" {
		t.Fatalf("in use = %v", s.InUse)
	}

	// Without placeholders the proxy injects nothing.
	v, err := n.ProxyVM(rec)
	if err != nil {
		t.Fatal(err)
	}
	if v.Injector.Intercepts("github.com") {
		t.Fatal("bound a secret the VM has no placeholder for")
	}
	if !v.Policy.Decide("api.extra.dev", 443).Allow {
		t.Fatal("bound host not built in")
	}

	rec.Placeholders = map[string]string{"STALE": "wdvm_ph_STALE_00"}
	changed, err := SyncPlaceholders(rec, s.InUse)
	if err != nil || !changed {
		t.Fatal(err, changed)
	}
	if _, ok := rec.Placeholders["STALE"]; ok || len(rec.Placeholders) != 2 {
		t.Fatalf("placeholders = %v", rec.Placeholders)
	}
	before := rec.Placeholders["GITHUB_TOKEN"]
	if changed, _ := SyncPlaceholders(rec, s.InUse); changed || rec.Placeholders["GITHUB_TOKEN"] != before {
		t.Fatal("placeholders must be stable")
	}

	n.Store.Save(rec)
	targets, errs, err := n.Targets()
	if err != nil || len(errs) != 0 || len(targets) != 1 {
		t.Fatal(targets, errs, err)
	}
	tg := targets[0]
	if tg.Addr != "10.77.0.1:18012" || tg.VM.SourceIP.String() != "10.77.0.12" || !tg.VM.Injector.Intercepts("github.com") {
		t.Fatalf("target = %+v", tg)
	}

	// A VM using a deleted secret is reported, not served.
	n.Secrets.Remove("EXTRA")
	_, errs, _ = n.Targets()
	if errs[rec.Name] == nil {
		t.Fatal("expected an error for the missing secret")
	}
}

func TestPortsModePrecedence(t *testing.T) {
	n, rec := testNet(t)
	check := func(want config.PortsMode, from string) {
		t.Helper()
		got, src, err := n.PortsMode(rec)
		if err != nil || got != want || !strings.Contains(src, from) {
			t.Fatalf("mode = %s from %q (%v), want %s from %s", got, src, err, want, from)
		}
		targets, _, err := n.Targets()
		if err != nil || len(targets) != 1 || targets[0].AutoPorts != (want == config.PortsAuto) {
			t.Fatalf("targets = %+v, %v", targets, err)
		}
	}
	check(config.PortsAuto, "default")
	n.GlobalPorts = config.PortsManual
	check(config.PortsManual, "config.toml")
	os.WriteFile(filepath.Join(rec.Project, config.ProjectFile), []byte("ports = \"auto\"\n"), 0o644)
	check(config.PortsAuto, config.ProjectFile)
	rec.PortsMode = config.PortsManual
	if err := n.Store.Save(rec); err != nil {
		t.Fatal(err)
	}
	check(config.PortsManual, "this VM")
}

func TestNetGlobalSecrets(t *testing.T) {
	n, rec := testNet(t)
	n.GlobalSecrets = &secrets.GlobalUse{Path: filepath.Join(t.TempDir(), "global-secrets.json")}
	n.GlobalSecrets.Set(true, "OPENAI_API_KEY")
	if _, err := n.Setup(rec); err == nil || !strings.Contains(err.Error(), "secret unuse OPENAI_API_KEY --global") {
		t.Fatalf("missing global secret: %v", err)
	}
	n.Secrets.Set(secrets.Secret{Name: "OPENAI_API_KEY", Hosts: []string{"api.openai.com"}, Value: []byte("sk-realvalue1234")})
	n.Secrets.Set(secrets.Secret{Name: "GITHUB_TOKEN", Hosts: []string{"github.com"}, Value: []byte("ghp_realvalue123")})
	os.WriteFile(filepath.Join(rec.Project, ".windevvm.toml"), []byte("[secrets]\nuse = [\"GITHUB_TOKEN\"]\n"), 0o644)
	rec.Secrets = []string{"OPENAI_API_KEY"} // also global: no duplicate
	s, err := n.Setup(rec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.InUse, ",") != "GITHUB_TOKEN,OPENAI_API_KEY" {
		t.Fatalf("in use = %v", s.InUse)
	}
}

func TestNetDockerFeature(t *testing.T) {
	n, rec := testNet(t)
	toml := filepath.Join(rec.Project, ".windevvm.toml")
	for _, c := range []struct {
		file  string
		allow bool
	}{
		{"", false},
		{"[features]\ndocker = false\n", false},
		{"[features]\ndocker = true\n", true},
		// Denies still win over a feature's rules.
		{"[features]\ndocker = true\n[network]\nallow = [\"!registry-1.docker.io\"]\n", false},
	} {
		os.WriteFile(toml, []byte(c.file), 0o644)
		p, err := n.Policy(rec)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Decide("registry-1.docker.io", 443).Allow; got != c.allow {
			t.Errorf("%q: Docker Hub allowed=%v, want %v", c.file, got, c.allow)
		}
	}
	// A tier of none ignores the feature's rules like any other allow rule.
	os.WriteFile(toml, []byte("[features]\ndocker = true\n"), 0o644)
	rec.Tier = "none"
	if p, _ := n.Policy(rec); p.Decide("registry-1.docker.io", 443).Allow {
		t.Error("tier none allowed Docker Hub")
	}
}

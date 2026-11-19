package secrets

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestGlobalUse(t *testing.T) {
	g := GlobalUse{Path: filepath.Join(t.TempDir(), "sub", "global-secrets.json")}
	if names, err := g.Names(); err != nil || len(names) != 0 {
		t.Fatal(names, err)
	}
	if changed, err := g.Set(true, "B", "A", "B"); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if changed, _ := g.Set(true, "A"); changed {
		t.Fatal("adding an existing name changed the list")
	}
	names, _ := g.Names()
	if strings.Join(names, ",") != "A,B" {
		t.Fatal(names)
	}
	if has, _ := g.Has("B"); !has {
		t.Fatal("B missing")
	}
	if changed, _ := g.Set(false, "B", "NOPE"); !changed {
		t.Fatal("remove didn't change the list")
	}
	if names, _ := g.Names(); strings.Join(names, ",") != "A" {
		t.Fatal(names)
	}
	if _, err := g.Set(true, "bad-name"); err == nil {
		t.Fatal("bad name accepted")
	}
}

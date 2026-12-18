package features

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockerScript(t *testing.T) {
	s, err := DockerScript("http://10.77.0.1:18012", "dev")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`Environment="HTTP_PROXY=http://10.77.0.1:18012" "HTTPS_PROXY=http://10.77.0.1:18012"`,
		"apt-get install -y -q docker.io docker-compose-v2",
		"usermod -aG docker dev",
		"echo " + DockerDone,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if strings.Contains(s, "{{") {
		t.Error("unfilled placeholder in script")
	}
	for _, bad := range [][2]string{
		{"http://10.77.0.1:18012; rm -rf /", "dev"},
		{"https://10.77.0.1:18012", "dev"},
		{"http://10.77.0.1:18012", "dev; reboot"},
	} {
		if _, err := DockerScript(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %q %q", bad[0], bad[1])
		}
	}
}

func TestDockerHint(t *testing.T) {
	dir := t.TempDir()
	if f := DockerHint(dir); f != "" {
		t.Fatalf("empty dir: %q", f)
	}
	os.Mkdir(filepath.Join(dir, "Dockerfile"), 0o755) // a folder doesn't count
	if f := DockerHint(dir); f != "" {
		t.Fatalf("folder: %q", f)
	}
	os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte("services: {}\n"), 0o644)
	if f := DockerHint(dir); f != "docker-compose.yml" {
		t.Fatalf("got %q", f)
	}
}

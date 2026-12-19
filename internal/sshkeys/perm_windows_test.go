//go:build windows

package sshkeys

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openParent returns a fresh folder whose ACL gives BUILTIN\Users read
// access to everything created in it, the way the Codex app's group gets
// read access across AppData.
func openParent(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.String() + ")(A;OICI;FA;;;SY)(A;OICI;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	// The setup itself: a file written the ordinary way is open to Users.
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if others, err := openTo(plain); err != nil || len(others) != 1 {
		t.Fatalf("a plain file in the test folder is open to %v (%v), want BUILTIN\\Users", others, err)
	}
	return dir
}

// assertPrivate checks that path's DACL is protected and names exactly the
// current user and SYSTEM, each with full control.
func assertPrivate(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("%s: DACL still inherits from its folder", filepath.Base(path))
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("%s: no DACL (%v)", filepath.Base(path), err)
	}
	user, _ := currentUser()
	var who []string
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE:
			t.Errorf("%s: unexpected ACE type %d", filepath.Base(path), ace.Header.AceType)
		case ace.Header.AceFlags&windows.INHERITED_ACE != 0:
			t.Errorf("%s: inherited ACE for %s", filepath.Base(path), accountName(sid))
		case ace.Mask != 0x1f01ff: // FILE_ALL_ACCESS
			t.Errorf("%s: %s has access %#x, want full control", filepath.Base(path), accountName(sid), ace.Mask)
		}
		switch {
		case sid.Equals(user):
			who = append(who, "user")
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			who = append(who, "SYSTEM")
		default:
			who = append(who, accountName(sid))
		}
	}
	slices.Sort(who)
	if !slices.Equal(who, []string{"SYSTEM", "user"}) {
		t.Errorf("%s: DACL grants %v, want only the user and SYSTEM", filepath.Base(path), who)
	}
}

func TestNewKeyIsPrivate(t *testing.T) {
	d := &Dir{Path: filepath.Join(openParent(t), "ssh")}
	key, err := d.KeyPath()
	if err != nil {
		t.Fatal(err)
	}
	assertPrivate(t, key)
	// OpenSSH itself, when it's installed, accepts the key.
	keygen := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh-keygen.exe")
	if _, err := os.Stat(keygen); err == nil {
		if out, err := exec.Command(keygen, "-y", "-f", key).CombinedOutput(); err != nil {
			t.Errorf("ssh-keygen -y refuses the key: %v\n%s", err, out)
		}
	}
}

func TestOpenKeyIsRepairedOnLoad(t *testing.T) {
	d := &Dir{Path: openParent(t)}
	priv, _, err := NewKeyPair("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.keyPath(), []byte(priv), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Signer(); err != nil {
		t.Fatal(err)
	}
	assertPrivate(t, d.keyPath())
}

func TestSyncProtectsConfigAndKnownHosts(t *testing.T) {
	d := &Dir{Path: openParent(t)}
	_, pub, _ := NewKeyPair("vm")
	if err := d.Sync([]Host{{Alias: "wdvm-app-abc123", IP: "10.77.0.10", HostKey: pub}}); err != nil {
		t.Fatal(err)
	}
	assertPrivate(t, d.ConfigPath())
	assertPrivate(t, d.KnownHostsPath())
}

func TestCheckPermissions(t *testing.T) {
	d := &Dir{Path: openParent(t)}
	priv, _, _ := NewKeyPair("test")
	if err := os.WriteFile(d.keyPath(), []byte(priv), 0o600); err != nil {
		t.Fatal(err)
	}
	issues := d.CheckPermissions()
	if len(issues) != 1 || issues[0].Path != d.keyPath() || issues[0].Err != nil ||
		!slices.Equal(issues[0].Others, []string{`BUILTIN\Users`}) {
		t.Fatalf("issues = %+v, want the key, open to BUILTIN\\Users, repaired", issues)
	}
	assertPrivate(t, d.keyPath())
	if issues := d.CheckPermissions(); len(issues) != 0 {
		t.Fatalf("after repair: %+v", issues)
	}
}

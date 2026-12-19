//go:build !windows

package sshkeys

import "os"

// windevvm targets Windows, where ACLs decide who can read the key (see
// perm_windows.go). Elsewhere the file mode is enough.

func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func restrict(path string) ([]string, error) { return nil, nil }

func fixCommand(path string) string { return "chmod 600 " + path }

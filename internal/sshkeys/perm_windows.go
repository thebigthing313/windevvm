//go:build windows

package sshkeys

// OpenSSH for Windows checks a file's ACL where ssh on Unix checks its mode
// bits. It refuses a private key that grants any access to an account other
// than the user, SYSTEM or Administrators ("UNPROTECTED PRIVATE KEY FILE"),
// and an Include'd config that lets one of them write it. os.WriteFile's mode
// does nothing for ACLs: a new file inherits its folder's, and some hosts
// grant other groups read access across AppData (the Codex app does this for
// its CodexSandboxUsers group). OpenSSH doesn't check known_hosts, but it
// decides which host keys are trusted, so it gets the same treatment.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateSD is a protected DACL (no inherited entries) that gives full
// control to the current user and SYSTEM and nobody else. Administrators
// aren't listed: OpenSSH would accept them, but an administrator can take
// ownership of the file anyway, so the entry would only widen who can read
// the key without asking.
func privateSD() (*windows.SECURITY_DESCRIPTOR, error) {
	u, err := currentUser()
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.String() + ")(A;;FA;;;SY)")
}

func currentUser() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("current user: %w", err)
	}
	return tu.User.Sid.Copy()
}

// writePrivate creates path with data, readable by the user and SYSTEM only
// from the moment it exists. It fails if path already exists.
func writePrivate(path string, data []byte) error {
	sd, err := privateSD()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return &fs.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// openTo lists the accounts, other than the user, SYSTEM and Administrators,
// that path's DACL grants any access.
func openTo(path string) ([]string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("read the ACL of %s: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		return []string{"Everyone (the file has no DACL)"}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the ACL of %s: %w", path, err)
	}
	user, err := currentUser()
	if err != nil {
		return nil, err
	}
	var others []string
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return nil, fmt.Errorf("read the ACL of %s: %w", path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				continue
			}
			others = append(others, accountName(sid))
		default:
			// Object and callback ACEs lay out their SID differently. They
			// don't belong on a key file, so treat one as a reason to reset.
			others = append(others, fmt.Sprintf("an ACE of type %d", ace.Header.AceType))
		}
	}
	return others, nil
}

func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil:
		return sid.String()
	case domain != "":
		return domain + `\` + account
	default:
		return account
	}
}

// restrict replaces path's DACL with privateSD's if it grants anyone else
// access. It returns who else had access, or nil if the ACL was already
// fine.
func restrict(path string) (others []string, err error) {
	others, err = openTo(path)
	if err != nil || len(others) == 0 {
		return others, err
	}
	sd, err := privateSD()
	if err != nil {
		return others, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return others, err
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return others, fmt.Errorf("set the ACL of %s: %w", path, err)
	}
	return others, nil
}

// fixCommand is the command that does what restrict does, for when it can't.
func fixCommand(path string) string {
	user := "%USERNAME%"
	if u, err := currentUser(); err == nil {
		user = accountName(u)
	}
	return fmt.Sprintf(`icacls "%s" /inheritance:r /grant:r "%s:F" /grant:r "*S-1-5-18:F"`, path, user)
}

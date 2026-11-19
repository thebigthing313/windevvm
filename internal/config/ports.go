package config

import (
	"fmt"
	"strings"
)

// PortsMode says which ports the daemon forwards to localhost: "auto"
// (every listening TCP port of 1024 or above, plus the ports added with
// windevvm ports add) or "manual" (only those added). The zero value means
// "not set" (inherit).
type PortsMode string

// The port forwarding modes.
const (
	PortsAuto   PortsMode = "auto"
	PortsManual PortsMode = "manual"
)

// ParsePortsMode checks a mode name.
func ParsePortsMode(s string) (PortsMode, error) {
	switch m := PortsMode(strings.ToLower(strings.TrimSpace(s))); m {
	case PortsAuto, PortsManual:
		return m, nil
	}
	return "", fmt.Errorf("bad ports mode %q (use auto or manual)", s)
}

// UnmarshalText implements encoding.TextUnmarshaler for TOML.
func (m *PortsMode) UnmarshalText(b []byte) error {
	v, err := ParsePortsMode(string(b))
	if err != nil {
		return err
	}
	*m = v
	return nil
}

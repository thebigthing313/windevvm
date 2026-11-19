package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

// GlobalUse is the list of secrets every VM gets, kept as a small JSON file
// that only windevvm writes (`secret use NAME --global`, `agent login`).
// It lives beside the secret store rather than in config.toml, because
// config.toml is the user's hand-edited file and rewriting it would drop
// their comments and layout.
type GlobalUse struct {
	Path string
}

type globalFile struct {
	Use []string `json:"use"`
}

// Names returns the globally used secrets, sorted. A missing file is an
// empty list.
func (g GlobalUse) Names() ([]string, error) {
	b, err := os.ReadFile(g.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f globalFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", g.Path, err)
	}
	for _, n := range f.Use {
		if err := ValidateName(n); err != nil {
			return nil, fmt.Errorf("%s: %w", g.Path, err)
		}
	}
	sort.Strings(f.Use)
	return slices.Compact(f.Use), nil
}

// Has reports whether name is in global use.
func (g GlobalUse) Has(name string) (bool, error) {
	names, err := g.Names()
	return slices.Contains(names, name), err
}

// Set adds (use=true) or removes names, reporting whether the list changed.
func (g GlobalUse) Set(use bool, names ...string) (bool, error) {
	cur, err := g.Names()
	if err != nil {
		return false, err
	}
	next := slices.Clone(cur)
	for _, n := range names {
		if err := ValidateName(n); err != nil {
			return false, err
		}
		if use {
			next = append(next, n)
		} else {
			next = slices.DeleteFunc(next, func(s string) bool { return s == n })
		}
	}
	sort.Strings(next)
	next = slices.Compact(next)
	if slices.Equal(cur, next) {
		return false, nil
	}
	b, err := json.MarshalIndent(globalFile{Use: append([]string{}, next...)}, "", "  ")
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(g.Path), 0o700); err != nil {
		return false, err
	}
	return true, writeAtomic(g.Path, append(b, '\n'))
}

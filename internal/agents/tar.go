package agents

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

// WriteTar writes files as a tar stream of plain 0644 files, for extracting
// into the agent's Home in the VM.
func WriteTar(w io.Writer, files []File) error {
	tw := tar.NewWriter(w)
	now := time.Now()
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: f.Path, Mode: 0o644, Size: int64(len(f.Data)),
			Typeflag: tar.TypeReg, ModTime: now, Format: tar.FormatPAX,
		}); err != nil {
			return err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return err
		}
	}
	return tw.Close()
}

// ReadTar reads a tar stream fetched from a VM's agent Home. An absolute
// path or one that climbs out with ".." fails the whole read, since the
// fetch command never produces one. Symlinks, other special entries and
// paths outside the agent's allowlist are left out and listed in rejected.
func ReadTar(r io.Reader, k Kind) (files []File, rejected []string, err error) {
	tr := tar.NewReader(r)
	total := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == "" || name == "." {
			continue
		}
		if path.IsAbs(name) || strings.HasPrefix(h.Name, "/") || strings.Contains(name, `\`) {
			return nil, nil, fmt.Errorf("unsafe path in archive: %q", h.Name)
		}
		for _, part := range strings.Split(name, "/") {
			if part == ".." {
				return nil, nil, fmt.Errorf("unsafe path in archive: %q", h.Name)
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		case tar.TypeSymlink, tar.TypeLink:
			rejected = append(rejected, name+" (link)")
			continue
		default:
			rejected = append(rejected, name+" (not a regular file)")
			continue
		}
		name = strings.TrimSuffix(name, "/")
		if !k.Allowed(name) {
			rejected = append(rejected, name+" (not a "+k.Name+" settings file)")
			continue
		}
		b, err := copyLimited(tr)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		if total += len(b); total > MaxTotal {
			return nil, nil, fmt.Errorf("more than %d MB of settings", MaxTotal>>20)
		}
		files = append(files, File{Path: name, Data: b})
	}
	sortFiles(files)
	return files, rejected, nil
}

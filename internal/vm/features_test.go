package vm

import (
	"strings"
	"testing"
)

func TestMarkerWriter(t *testing.T) {
	var b strings.Builder
	w := &markerWriter{w: &b, prefix: "  ", marker: "DONE"}
	w.Write([]byte("Installing\r\n\nhal"))
	w.Write([]byte("f\nDONE\nlast"))
	w.Flush()
	if b.String() != "  Installing\n  half\n  last\n" || !w.seen {
		t.Fatalf("got %q seen=%v", b.String(), w.seen)
	}
}

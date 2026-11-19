package agents

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Diff describes how files b differ from files a, per file: added, removed,
// or changed with a small line diff. It is empty when they are the same.
// aName and bName label the two sides (e.g. "store" and "VM").
func Diff(a, b []File, aName, bName string) string {
	am, bm := map[string][]byte{}, map[string][]byte{}
	var names []string
	for _, f := range a {
		am[f.Path] = f.Data
		names = append(names, f.Path)
	}
	for _, f := range b {
		if _, ok := am[f.Path]; !ok {
			names = append(names, f.Path)
		}
		bm[f.Path] = f.Data
	}
	sort.Strings(names)
	var out strings.Builder
	for _, n := range names {
		ad, inA := am[n]
		bd, inB := bm[n]
		switch {
		case !inB:
			fmt.Fprintf(&out, "removed %s (only in %s)\n", n, aName)
		case !inA:
			fmt.Fprintf(&out, "added %s (%d lines)\n", n, lineCount(bd))
		case bytes.Equal(ad, bd):
		case !utf8.Valid(ad) || !utf8.Valid(bd):
			fmt.Fprintf(&out, "changed %s (binary)\n", n)
		default:
			fmt.Fprintf(&out, "--- %s/%s\n+++ %s/%s\n", aName, n, bName, n)
			out.WriteString(lineDiff(splitLines(string(ad)), splitLines(string(bd))))
		}
	}
	return out.String()
}

func lineCount(b []byte) int { return len(splitLines(string(b))) }

func splitLines(s string) []string {
	s = strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

const (
	diffContext  = 2
	maxDiffLines = 120
	maxLCSCells  = 4_000_000
)

// lineDiff prints the changed lines of a against b with a little context,
// in hunks marked "@@", capped at maxDiffLines lines.
func lineDiff(a, b []string) string {
	if len(a)*len(b) > maxLCSCells {
		return fmt.Sprintf("  (%d lines -> %d lines; too large to show)\n", len(a), len(b))
	}
	// lcs[i][j] = length of the longest common subsequence of a[i:], b[j:].
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		kind byte // ' ', '-', '+'
		text string
	}
	var ops []op
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			ops = append(ops, op{' ', a[i]})
			i++
			j++
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', a[i]})
			i++
		default:
			ops = append(ops, op{'+', b[j]})
			j++
		}
	}
	// Keep changed lines and diffContext lines around them.
	keep := make([]bool, len(ops))
	for k, o := range ops {
		if o.kind != ' ' {
			for c := max(0, k-diffContext); c <= min(len(ops)-1, k+diffContext); c++ {
				keep[c] = true
			}
		}
	}
	var out strings.Builder
	lines, gap := 0, false
	for k, o := range ops {
		if !keep[k] {
			gap = true
			continue
		}
		if gap || lines == 0 {
			out.WriteString("@@\n")
			gap = false
		}
		if lines++; lines > maxDiffLines {
			out.WriteString("  ... (more changes not shown)\n")
			break
		}
		fmt.Fprintf(&out, "%c %s\n", o.kind, o.text)
	}
	return out.String()
}

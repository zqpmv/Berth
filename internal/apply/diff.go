package apply

import "strings"

// DiffLine is one line of a unified-style diff.
type DiffLine struct {
	Op   byte // ' ', '+', '-'
	Text string
}

// Diff returns a line diff of a → b (LCS; configs are small enough).
// Unchanged runs longer than 2*ctx lines are collapsed to "…".
func Diff(a, b string, ctx int) []DiffLine {
	x := strings.Split(strings.TrimRight(a, "\n"), "\n")
	y := strings.Split(strings.TrimRight(b, "\n"), "\n")
	if a == "" {
		x = nil
	}
	n, m := len(x), len(y)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []DiffLine
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case x[i] == y[j]:
			out = append(out, DiffLine{' ', x[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, DiffLine{'-', x[i]})
			i++
		default:
			out = append(out, DiffLine{'+', y[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, DiffLine{'-', x[i]})
	}
	for ; j < m; j++ {
		out = append(out, DiffLine{'+', y[j]})
	}
	if ctx < 0 {
		return out
	}
	return collapse(out, ctx)
}

func collapse(in []DiffLine, ctx int) []DiffLine {
	keep := make([]bool, len(in))
	for i, l := range in {
		if l.Op != ' ' {
			for k := i - ctx; k <= i+ctx; k++ {
				if k >= 0 && k < len(in) {
					keep[k] = true
				}
			}
		}
	}
	var out []DiffLine
	skipping := false
	for i, l := range in {
		if keep[i] {
			out = append(out, l)
			skipping = false
		} else if !skipping {
			out = append(out, DiffLine{'~', "…"})
			skipping = true
		}
	}
	return out
}

// Changed reports whether a diff contains changes.
func Changed(d []DiffLine) bool {
	for _, l := range d {
		if l.Op == '+' || l.Op == '-' {
			return true
		}
	}
	return false
}

package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The English documents are translations of the Russian ones. This keeps
// them from drifting apart silently: every document has its translation
// with the same headings, tables and code blocks, and every relative link
// in either language leads to a file that exists.
func TestDocsTranslationsInStep(t *testing.T) {
	root := filepath.Join("..", "..")
	pairs := map[string]string{filepath.Join(root, "README.md"): filepath.Join(root, "README.en.md"),
		filepath.Join(root, "CHANGELOG.md"): filepath.Join(root, "CHANGELOG.en.md")}
	ru, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil || len(ru) == 0 {
		t.Fatalf("no documents found: %v", err)
	}
	for _, f := range ru {
		pairs[f] = filepath.Join(root, "docs", "en", filepath.Base(f))
	}
	fence := regexp.MustCompile("(?m)^```")
	cyrillic := regexp.MustCompile(`[А-Яа-яЁё]`)
	shape := func(path string) (headings []int, fences, rows int, code []string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v", err)
		}
		// The Russian README ends with an English summary the translation does not need.
		text, _, _ := strings.Cut(string(raw), "\n## English summary")
		in := false
		var block []string
		for _, l := range strings.Split(text, "\n") {
			if fence.MatchString(l) {
				if in {
					code = append(code, strings.Join(block, "\n"))
					block = nil
				}
				in = !in
				fences++
				continue
			}
			switch {
			case in:
				// Commands must match; comments are translated.
				if c := strings.TrimSpace(l); c != "" && !strings.HasPrefix(c, "#") && !strings.HasPrefix(c, "//") {
					block = append(block, strings.TrimSpace(regexp.MustCompile(`\s+(#|//) .*$`).ReplaceAllString(c, "")))
				}
			case strings.HasPrefix(l, "#"):
				headings = append(headings, len(l)-len(strings.TrimLeft(l, "#")))
			case strings.HasPrefix(l, "|"):
				rows++
			}
		}
		return
	}
	for src, tr := range pairs {
		if _, err := os.Stat(tr); err != nil {
			t.Errorf("%s has no translation %s", src, tr)
			continue
		}
		h1, f1, r1, c1 := shape(src)
		h2, f2, r2, c2 := shape(tr)
		if len(h1) != len(h2) {
			t.Errorf("%s: %d headings, its translation has %d", src, len(h1), len(h2))
		} else {
			for i := range h1 {
				if h1[i] != h2[i] {
					t.Errorf("%s: heading %d is level %d, in the translation level %d", src, i+1, h1[i], h2[i])
					break
				}
			}
		}
		if f1 != f2 || r1 != r2 {
			t.Errorf("%s: %d code fences and %d table rows, its translation has %d and %d", src, f1, r1, f2, r2)
		}
		for i := 0; i < len(c1) && i < len(c2); i++ {
			// Lines with Russian words (diagrams, placeholders) are translated; the rest must be there as is.
			for _, l := range strings.Split(c1[i], "\n") {
				if !cyrillic.MatchString(l) && !strings.Contains("\n"+c2[i]+"\n", "\n"+l+"\n") {
					t.Errorf("%s: code block %d: the translation lacks the line %q", src, i+1, l)
				}
			}
		}
	}

	link := regexp.MustCompile(`\]\(([^)#\s]+)(#[^)]*)?\)`)
	check := func(path string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, m := range link.FindAllStringSubmatch(string(raw), -1) {
			if strings.Contains(m[1], "://") || strings.HasPrefix(m[1], "mailto:") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), m[1])); err != nil {
				t.Errorf("%s links to %s, which does not exist", path, m[1])
			}
		}
	}
	for src, tr := range pairs {
		check(src)
		check(tr)
	}
}

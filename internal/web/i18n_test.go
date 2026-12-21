package web

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestI18nKeys checks that every literal key used in templates and Go code
// exists in both languages.
func TestI18nKeys(t *testing.T) {
	keyRe := regexp.MustCompile(`(?:\.T|T\((?:lang|pickLang\(r\)|"ru"|"en"),) "([a-z_]+\.[a-z0-9_]+)"`)
	used := map[string]bool{}
	scan := func(pattern string) {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range keyRe.FindAllStringSubmatch(string(b), -1) {
				used[m[1]] = true
			}
		}
	}
	for _, p := range []string{"*.go", "../../web/templates/*.html", "../../web/templates/*/*.html"} {
		scan(p)
	}
	var missing []string
	for k := range used {
		for _, lang := range []string{"ru", "en"} {
			if _, ok := messages[lang][k]; !ok {
				missing = append(missing, lang+":"+k)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%d missing i18n keys:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

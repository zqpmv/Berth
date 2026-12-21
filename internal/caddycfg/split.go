package caddycfg

import (
	"fmt"
	"strings"
)

// Item is one top-level entry of a Caddyfile or of a block body: a
// directive line with an optional { block }.
type Item struct {
	Head     string // tokens before the block (may span lines ending with ",")
	Body     string // text inside the braces, without them
	HasBlock bool
	Line     int // 1-based line of the head
}

// Text is the item as Caddyfile text.
func (it Item) Text() string {
	if !it.HasBlock {
		return it.Head
	}
	return it.Head + " {\n" + indent(Dedent(it.Body), "\t") + "\n}"
}

// Dedent trims blank edge lines and removes the common indentation.
func Dedent(s string) string {
	lines := strings.Split(s, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	prefix, first := "", true
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		lead := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		if first {
			prefix, first = lead, false
		}
		for !strings.HasPrefix(lead, prefix) {
			prefix = prefix[:len(prefix)-1]
		}
	}
	for i, l := range lines {
		lines[i] = strings.TrimRight(strings.TrimPrefix(l, prefix), " \t")
	}
	return strings.Join(lines, "\n")
}

// Fields are the head tokens (quotes are kept as written).
func (it Item) Fields() []string { return strings.Fields(it.Head) }

// SplitItems splits Caddyfile text into top-level items, honouring quotes,
// backticks, comments, heredocs and {placeholders}. Comments are dropped
// from heads but kept inside bodies.
func SplitItems(text string) ([]Item, error) {
	var items []Item
	var head strings.Builder
	depth, line, headLine, bodyStart := 0, 1, 0, 0
	flush := func() {
		h := strings.TrimSpace(head.String())
		head.Reset()
		if h != "" {
			items = append(items, Item{Head: h, Line: headLine})
		}
		headLine = 0
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if depth == 0 && headLine == 0 && c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			headLine = line
		}
		switch {
		case c == '\n':
			line++
			if depth == 0 {
				if h := strings.TrimSpace(head.String()); strings.HasSuffix(h, ",") {
					head.WriteByte(' ')
					continue
				}
				flush()
			}
			continue
		case c == '\\' && i+1 < len(text):
			if depth == 0 {
				head.WriteByte(c)
				head.WriteByte(text[i+1])
			}
			i++
			continue
		case c == '"' || c == '`':
			j := i + 1
			for ; j < len(text) && text[j] != c; j++ {
				if text[j] == '\\' && c == '"' {
					j++
				} else if text[j] == '\n' {
					line++
				}
			}
			if depth == 0 {
				head.WriteString(text[i:min(j+1, len(text))])
			}
			i = j
			continue
		case c == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t' || text[i-1] == '\n'):
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
			continue
		case c == '<' && strings.HasPrefix(text[i:], "<<"):
			end := strings.IndexByte(text[i:], '\n')
			marker := ""
			if end > 0 {
				marker = strings.TrimSpace(text[i+2 : i+end])
			}
			if marker != "" && !strings.ContainsAny(marker, " {}") {
				rest := text[i+end+1:]
				j := 0
				for _, l := range strings.SplitAfter(rest, "\n") {
					line++
					j += len(l)
					t := strings.TrimSpace(l)
					if t == marker || strings.HasPrefix(t, marker+" ") {
						break
					}
				}
				if depth == 0 {
					head.WriteString(text[i : i+end+1+j])
				}
				i += end + j
				continue
			}
		case c == '{':
			if k := strings.IndexAny(text[i:], "} \t\n"); k > 0 && text[i+k] == '}' {
				if depth == 0 {
					head.WriteString(text[i : i+k+1])
				}
				i += k
				continue
			}
			depth++
			if depth == 1 {
				bodyStart = i + 1
				if headLine == 0 {
					headLine = line
				}
			}
			continue
		case c == '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("line %d: unexpected }", line)
			}
			if depth == 0 {
				items = append(items, Item{Head: strings.TrimSpace(head.String()), Body: text[bodyStart:i], HasBlock: true, Line: headLine})
				head.Reset()
				headLine = 0
			}
			continue
		}
		if depth == 0 {
			head.WriteByte(c)
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("%d unclosed {", depth)
	}
	flush()
	return items, nil
}

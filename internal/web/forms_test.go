package web_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Every form field a POST handler reads must exist in a form that posts to
// that handler. The check is static: handler bodies are read with go/ast
// (following calls into the package's own helpers), templates as text with
// {{template}} calls expanded. A handler that reads a field no form sends is
// the bug class of the account password form, whose handler compared the new
// password with a "password2" the page never had.
//
// The other direction (a form sends what no handler reads) is not checked:
// indexed fields such as cond_type_3 are read through computed names, which
// a static check cannot follow.
//
// Names built at run time are compared as patterns: p+"level" in Go and
// name="{{$x}}level" in a template both become "*level".

// formFieldsNotInForms lists fields that are read on purpose without a form
// input: "route: field" -> why.
var formFieldsNotInForms = map[string]string{
	"/account/password: code": "reauth asks an account without a password for its 2FA code; the password form is shown only to accounts that have a password",
}

func TestFormsSendWhatHandlersRead(t *testing.T) {
	routes := postRoutes(t)
	reads := handlerReads(t)
	forms := templateForms(t)

	var problems []string
	for _, rt := range routes {
		want := reads[rt.handler]
		have := map[string]bool{"_csrf": true}
		found := false
		for _, f := range forms {
			if actionMatches(rt.pattern, f.action) {
				found = true
				for n := range f.names {
					have[n] = true
				}
			}
		}
		if !found {
			problems = append(problems, rt.pattern+": no form or hx-post in the templates posts here")
			continue
		}
		for _, n := range want {
			if fieldPresent(n, have) || formFieldsNotInForms[rt.pattern+": "+n] != "" {
				continue
			}
			problems = append(problems, rt.pattern+": handler "+rt.handler+" reads \""+n+"\", no form sends it")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("%d form fields are read but never sent:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
}

type postRoute struct{ pattern, handler string }

func postRoutes(t *testing.T) []postRoute {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []postRoute
	for _, m := range regexp.MustCompile(`"POST (/[^"]*)",(?: \w+,)? s\.(\w+)\)`).FindAllStringSubmatch(string(src), -1) {
		out = append(out, postRoute{m[1], m[2]})
	}
	if len(out) < 40 {
		t.Fatalf("only %d POST routes found in server.go: the route pattern has changed", len(out))
	}
	return out
}

// handlerReads maps every function of the package to the form fields it
// reads, itself or through the package functions it hands the request to.
func handlerReads(t *testing.T) map[string][]string {
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	// Accessors read the field named by their second parameter.
	accessors := map[string]bool{}
	{
		for _, file := range files {
			for _, d := range file.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil || fn.Recv != nil || fn.Type.Params.NumFields() < 2 {
					continue
				}
				var params []string
				for _, f := range fn.Type.Params.List {
					for _, n := range f.Names {
						params = append(params, n.Name)
					}
				}
				if len(params) < 2 || params[0] != "r" {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok && len(c.Args) > 0 {
						if sel, ok := c.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "FormValue" || sel.Sel.Name == "FormFile") {
							if id, ok := c.Args[0].(*ast.Ident); ok && id.Name == params[1] {
								accessors[fn.Name.Name] = true
							}
						}
					}
					return true
				})
			}
		}
	}
	if !accessors["trimmed"] {
		t.Fatal("the accessor helpers (trimmed, words...) were not recognised")
	}
	direct := map[string]map[string]bool{}
	calls := map[string]map[string]bool{}
	{
		for _, file := range files {
			for _, d := range file.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				name := fn.Name.Name
				direct[name], calls[name] = map[string]bool{}, map[string]bool{}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.IndexExpr: // r.Form["x"]
						if isRequestForm(x.X) {
							if f := fieldName(x.Index); f != "" {
								direct[name][f] = true
							}
						}
					case *ast.CallExpr:
						callee := ""
						switch f := x.Fun.(type) {
						case *ast.Ident:
							callee = f.Name
						case *ast.SelectorExpr:
							callee = f.Sel.Name
							if isRequestForm(f.X) && len(x.Args) > 0 { // r.Form.Has("x"), r.PostForm.Get("x")
								if n := fieldName(x.Args[0]); n != "" {
									direct[name][n] = true
								}
							}
							if id, ok := f.X.(*ast.Ident); ok && id.Name == "r" && len(x.Args) > 0 &&
								(callee == "FormValue" || callee == "PostFormValue" || callee == "FormFile") {
								if n := fieldName(x.Args[0]); n != "" {
									direct[name][n] = true
								}
							}
						}
						// trimmed(r, "field") and the like: package functions
						// that take the field name as their second argument.
						if len(x.Args) >= 2 && accessors[callee] {
							if id, ok := x.Args[0].(*ast.Ident); ok && id.Name == "r" {
								if n := fieldName(x.Args[1]); n != "" {
									direct[name][n] = true
								}
							}
						}
						for _, a := range x.Args {
							if id, ok := a.(*ast.Ident); ok && id.Name == "r" && callee != "" {
								calls[name][callee] = true
							}
						}
					}
					return true
				})
			}
		}
	}
	out := map[string][]string{}
	for name := range direct {
		seen, all := map[string]bool{}, map[string]bool{}
		var walk func(string)
		walk = func(f string) {
			if seen[f] {
				return
			}
			seen[f] = true
			for n := range direct[f] {
				all[n] = true
			}
			for c := range calls[f] {
				if _, ok := direct[c]; ok {
					walk(c)
				}
			}
		}
		walk(name)
		for n := range all {
			out[name] = append(out[name], n)
		}
		sort.Strings(out[name])
	}
	return out
}

func isRequestForm(e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || (s.Sel.Name != "Form" && s.Sel.Name != "PostForm") {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == "r"
}

// fieldName returns a string literal's value, "*lit" for prefix+"lit", and ""
// for anything else (a name known only at run time).
func fieldName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, _ := strconv.Unquote(x.Value)
			return s
		}
	case *ast.BinaryExpr:
		if lit, ok := x.Y.(*ast.BasicLit); ok && x.Op == token.ADD && lit.Kind == token.STRING {
			s, _ := strconv.Unquote(lit.Value)
			return "*" + s
		}
	}
	return ""
}

type tplForm struct {
	action string
	names  map[string]bool
}

var (
	tplDefine = regexp.MustCompile(`(?s)\{\{-? *define "([^"]+)" *-?\}\}`)
	tplCall   = regexp.MustCompile(`\{\{-? *template "([^"]+)"[^}]*\}\}`)
	tplExpr   = regexp.MustCompile(`\{\{[^}]*\}\}`)
	tplName   = regexp.MustCompile(`\bname="([^"]+)"`)
	tplAction = regexp.MustCompile(`\b(?:action|hx-post|formaction)="([^"]+)"`)
	tplVals   = regexp.MustCompile(`hx-vals='\{([^']*)\}'`)
	tplEither = regexp.MustCompile(`^\{\{if [^}]*\}\}(.*)\{\{else\}\}(.*)\{\{end\}\}$`)
	tplKey    = regexp.MustCompile(`"([a-z0-9_]+)" *:`)
)

// templateForms returns every <form> of every template with the names of its
// fields. A form's actions are its action, its buttons' formaction and every
// hx-post inside it; an hx-post outside a form is a form of its own.
func templateForms(t *testing.T) []tplForm {
	root := filepath.Join("..", "..", "web", "templates")
	var files []string
	for _, g := range []string{"*.html", "pages/*.html", "partials/*.html"} {
		m, _ := filepath.Glob(filepath.Join(root, g))
		files = append(files, m...)
	}
	texts := map[string]string{}
	defs := map[string]string{} // name -> body; page files redefine "content", so those stay per file
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		texts[f] = string(b)
		for name, body := range defineBlocks(string(b)) {
			if name != "content" && name != "title" {
				defs[name] = body
			}
		}
	}
	var expand func(s string, depth int) string
	expand = func(s string, depth int) string {
		if depth > 6 {
			return s
		}
		return tplCall.ReplaceAllStringFunc(s, func(call string) string {
			return expand(defs[tplCall.FindStringSubmatch(call)[1]], depth+1)
		})
	}
	var out []tplForm
	for _, f := range files {
		s := expand(texts[f], 0)
		rest := s
		for {
			i := strings.Index(rest, "<form")
			if i < 0 {
				break
			}
			j := strings.Index(rest[i:], "</form>")
			if j < 0 {
				t.Fatalf("%s: <form> without </form>", path.Base(f))
			}
			out = append(out, formsOf(rest[i:i+j])...)
			rest = rest[i+j:]
		}
		// hx-post outside any form: the element sends its hx-vals and hx-include.
		outside := regexp.MustCompile(`(?s)<form.*?</form>`).ReplaceAllString(s, "")
		for _, tag := range regexp.MustCompile(`<[^>]*hx-post="[^"]+"[^>]*>`).FindAllString(outside, -1) {
			out = append(out, formsOf(tag)...)
		}
	}
	return out
}

func defineBlocks(s string) map[string]string {
	out := map[string]string{}
	locs := tplDefine.FindAllStringSubmatchIndex(s, -1)
	for i, l := range locs {
		end := len(s)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		out[s[l[2]:l[3]]] = s[l[1]:end]
	}
	return out
}

func formsOf(html string) []tplForm {
	names := map[string]bool{}
	for _, m := range tplName.FindAllStringSubmatch(html, -1) {
		names[tplExpr.ReplaceAllString(m[1], "*")] = true
	}
	for _, m := range tplVals.FindAllStringSubmatch(html, -1) {
		for _, k := range tplKey.FindAllStringSubmatch(m[1], -1) {
			names[k[1]] = true
		}
	}
	var out []tplForm
	for _, m := range tplAction.FindAllStringSubmatch(html, -1) {
		// action="{{if .New}}/sites{{else}}/sites/{{.ID}}{{end}}" is two actions.
		alts := []string{m[1]}
		if c := tplEither.FindStringSubmatch(m[1]); c != nil {
			alts = []string{c[1], c[2]}
		}
		for _, a := range alts {
			a = tplExpr.ReplaceAllString(a, "*")
			if i := strings.IndexAny(a, "?#"); i >= 0 {
				a = a[:i]
			}
			out = append(out, tplForm{a, names})
		}
	}
	return out
}

// actionMatches compares a route pattern ("/sites/{id}/delete") with a form
// action in which template expressions became "*".
func actionMatches(pattern, action string) bool {
	p, a := strings.Split(pattern, "/"), strings.Split(action, "/")
	if len(p) != len(a) {
		return false
	}
	for i := range p {
		if p[i] != a[i] && !strings.HasPrefix(p[i], "{") {
			return false
		}
	}
	return true
}

func fieldPresent(want string, have map[string]bool) bool {
	if have[want] {
		return true
	}
	for h := range have {
		if ok, _ := path.Match(h, strings.TrimPrefix(want, "*")); ok && strings.Contains(h, "*") {
			return true
		}
		if strings.HasPrefix(want, "*") && strings.HasSuffix(h, want[1:]) {
			return true
		}
	}
	return false
}

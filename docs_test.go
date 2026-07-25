// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"go/ast"
	"go/build"
	"go/doc"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// This file treats the PUBLIC DOCUMENTATION as a tested artifact, not as cleanup.
//
// The acceptance bar is a cold start: someone handed only this repository and `go doc`
// must be able to build a consumer, a box, an HTTP-over-revln application and a carrier
// adapter without reading any implementation. These tests enforce the mechanical part of
// that — no undocumented exported symbol, no doc link that renders as broken literal
// brackets, no missing runnable example for an entry point — so documentation cannot rot
// silently while the code moves.

// docPackages are the two directories that make up the public API surface, relative to
// the root package directory (where `go test` runs).
var docPackages = []struct{ dir, name string }{
	{".", "revln"},
	{"http", "http"},
}

// parseGoFiles parses the .go files in dir that the CURRENT build context selects,
// so build-tagged variants (errno_unix.go vs errno_plan9.go) do not collide. Only files
// matching wantTest are returned.
//
// go/parser.ParseDir and go/ast.Package are both deprecated, and golang.org/x/tools is
// not an option in a module with zero external dependencies, so the files are gathered
// by hand and handed to the current doc.NewFromFiles.
func parseGoFiles(t *testing.T, dir string, wantTest bool) (*token.FileSet, []*ast.File) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		if strings.HasSuffix(name, "_test.go") != wantTest {
			continue
		}
		// Honour build constraints for the platform we are running on.
		ok, err := build.Default.MatchFile(dir, name)
		if err != nil {
			t.Fatalf("match %s/%s: %v", dir, name, err)
		}
		if !ok {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s/%s: %v", dir, name, err)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		t.Fatalf("no %s .go files found in %s", map[bool]string{true: "test", false: "non-test"}[wantTest], dir)
	}
	return fset, files
}

// loadDoc builds the go/doc view of one package's non-test sources — the exact view
// `go doc` and pkg.go.dev present.
func loadDoc(t *testing.T, dir, name string) (*doc.Package, *token.FileSet) {
	t.Helper()
	fset, files := parseGoFiles(t, dir, false)
	d, err := doc.NewFromFiles(fset, files, "./"+dir, doc.AllDecls)
	if err != nil {
		t.Fatalf("doc %s: %v", dir, err)
	}
	if d.Name != name {
		t.Fatalf("package in %s is %q, want %q", dir, d.Name, name)
	}
	return d, fset
}

// TestEveryExportedSymbolIsDocumented: an undocumented export is invisible in `go doc`
// and forces a reader into the source. There are no exceptions in this repository.
func TestEveryExportedSymbolIsDocumented(t *testing.T) {
	for _, p := range docPackages {
		t.Run(p.name, func(t *testing.T) {
			d, _ := loadDoc(t, p.dir, p.name)

			if strings.TrimSpace(d.Doc) == "" {
				t.Fatalf("package %s has no package documentation", p.name)
			}
			report := func(kind, name, docText string) {
				t.Helper()
				if strings.TrimSpace(docText) == "" {
					t.Errorf("%s %s.%s has no doc comment", kind, p.name, name)
				}
			}
			for _, f := range d.Funcs {
				if ast.IsExported(f.Name) {
					report("func", f.Name, f.Doc)
				}
			}
			for _, v := range d.Vars {
				reportValue(t, p.name, "var", v)
			}
			for _, c := range d.Consts {
				reportValue(t, p.name, "const", c)
			}
			for _, ty := range d.Types {
				if !ast.IsExported(ty.Name) {
					continue // an unexported type is not part of the public surface
				}
				report("type", ty.Name, ty.Doc)
				for _, f := range ty.Funcs {
					if ast.IsExported(f.Name) {
						report("constructor", f.Name, f.Doc)
					}
				}
				for _, m := range ty.Methods {
					if ast.IsExported(m.Name) {
						report("method", ty.Name+"."+m.Name, m.Doc)
					}
				}
				for _, v := range ty.Vars {
					reportValue(t, p.name, "var", v)
				}
				for _, c := range ty.Consts {
					reportValue(t, p.name, "const", c)
				}
				// Exported struct fields and interface methods are part of the API too.
				for name, fieldDoc := range exportedMembers(ty) {
					if strings.TrimSpace(fieldDoc) == "" {
						t.Errorf("field/method %s.%s.%s has no doc comment", p.name, ty.Name, name)
					}
				}
			}
		})
	}
}

// reportValue checks a var/const declaration. A name counts as documented if the
// declaration group carries a comment (which documents every name in it) or if its own
// spec inside a grouped `var (...)` block does.
func reportValue(t *testing.T, pkg, kind string, v *doc.Value) {
	t.Helper()
	if strings.TrimSpace(v.Doc) != "" {
		return // a group comment documents all of its names
	}
	documented := specDocs(v)
	for _, n := range v.Names {
		if ast.IsExported(n) && !documented[n] {
			t.Errorf("%s %s.%s has no doc comment", kind, pkg, n)
		}
	}
}

// specDocs reports which names inside a grouped var/const declaration carry their own
// doc or line comment. go/doc collapses such a group into a single Value with an empty
// Doc, so the per-spec comments have to be read from the AST.
func specDocs(v *doc.Value) map[string]bool {
	out := map[string]bool{}
	if v.Decl == nil {
		return out
	}
	for _, spec := range v.Decl.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		text := ""
		if vs.Doc != nil {
			text += vs.Doc.Text()
		}
		if vs.Comment != nil {
			text += vs.Comment.Text()
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		for _, n := range vs.Names {
			out[n.Name] = true
		}
	}
	return out
}

// exportedMembers returns the exported struct fields / interface methods of a type,
// mapped to their doc comments. A field with neither a doc comment nor a line comment is
// reported as undocumented.
func exportedMembers(ty *doc.Type) map[string]string {
	out := map[string]string{}
	if len(ty.Decl.Specs) == 0 {
		return out
	}
	ts, ok := ty.Decl.Specs[0].(*ast.TypeSpec)
	if !ok {
		return out
	}
	var fields *ast.FieldList
	switch t := ts.Type.(type) {
	case *ast.StructType:
		fields = t.Fields
	case *ast.InterfaceType:
		fields = t.Methods
	default:
		return out
	}
	if fields == nil {
		return out
	}
	for _, f := range fields.List {
		text := ""
		if f.Doc != nil {
			text += f.Doc.Text()
		}
		if f.Comment != nil {
			text += f.Comment.Text()
		}
		for _, n := range f.Names {
			if ast.IsExported(n.Name) {
				out[n.Name] = text
			}
		}
	}
	return out
}

// docLinkRe matches a godoc doc link, e.g. [Listener], [Listener.Close], [net.Conn],
// [*ListenError] or [github.com/x/y].
var docLinkRe = regexp.MustCompile(`\[(\*?[A-Za-z_][\w./]*)\]`)

// TestDocLinksResolve: a doc link to a symbol that does not exist renders as literal
// square brackets on pkg.go.dev and in `go doc`. That is exactly the kind of small rot
// that makes documentation feel untrustworthy, and it is trivially detectable.
func TestDocLinksResolve(t *testing.T) {
	for _, p := range docPackages {
		t.Run(p.name, func(t *testing.T) {
			d, _ := loadDoc(t, p.dir, p.name)
			known := symbolSet(d)

			check := func(where, text string) {
				for _, m := range docLinkRe.FindAllStringSubmatch(text, -1) {
					ref := strings.TrimPrefix(m[1], "*")
					switch {
					case strings.Contains(ref, "/"):
						continue // a package-path link
					case known[ref]:
						continue
					}
					// A qualified reference into another package (net.Conn, revln.Listener)
					// is resolved by go/doc through the file's imports; only same-package
					// references can be verified here.
					if i := strings.Index(ref, "."); i > 0 {
						if prefix := ref[:i]; prefix != p.name && !ast.IsExported(prefix) {
							continue
						}
					}
					t.Errorf("%s: doc link [%s] does not resolve to a symbol in %s", where, m[1], p.name)
				}
			}
			check("package doc", d.Doc)
			for _, f := range d.Funcs {
				check("func "+f.Name, f.Doc)
			}
			for _, v := range d.Vars {
				check("var "+strings.Join(v.Names, ","), v.Doc)
			}
			for _, c := range d.Consts {
				check("const "+strings.Join(c.Names, ","), c.Doc)
			}
			for _, ty := range d.Types {
				if !ast.IsExported(ty.Name) {
					continue
				}
				check("type "+ty.Name, ty.Doc)
				for _, m := range ty.Methods {
					check("method "+ty.Name+"."+m.Name, m.Doc)
				}
				for _, f := range ty.Funcs {
					check("func "+f.Name, f.Doc)
				}
				for name, text := range exportedMembers(ty) {
					check("field "+ty.Name+"."+name, text)
				}
			}
		})
	}
}

// symbolSet collects every name a same-package doc link may legitimately reference.
func symbolSet(d *doc.Package) map[string]bool {
	known := map[string]bool{}
	add := func(names ...string) {
		for _, n := range names {
			known[n] = true
		}
	}
	for _, f := range d.Funcs {
		add(f.Name)
	}
	for _, v := range d.Vars {
		add(v.Names...)
	}
	for _, c := range d.Consts {
		add(c.Names...)
	}
	for _, ty := range d.Types {
		add(ty.Name)
		for _, f := range ty.Funcs {
			add(f.Name)
		}
		for _, m := range ty.Methods {
			add(ty.Name + "." + m.Name)
		}
		for _, v := range ty.Vars {
			add(v.Names...)
		}
		for _, c := range ty.Consts {
			add(c.Names...)
		}
		for name := range exportedMembers(ty) {
			add(ty.Name + "." + name)
		}
	}
	return known
}

// TestEntryPointsHaveRunnableExamples: the cold-start path is "read the examples, copy
// one, adapt it". Every entry point a newcomer needs must therefore have a RUNNABLE
// example — one with an Output comment, so `go test` proves it still works. A compiling
// but never-executed example is documentation that can silently go stale.
func TestEntryPointsHaveRunnableExamples(t *testing.T) {
	required := map[string][]string{
		".": {
			"Example",                // the whole library, both sides
			"Example_httpServer",     // net/http over the returned listener
			"ExampleListen",          // consumer side + error branches
			"ExampleServer_Serve",    // box side + fail-closed policy
			"ExampleListener_Addr",   // ephemeral port resolution
			"ExampleListener_Close",  // net.Listener close semantics
			"ExampleHalfCloser",      // the net.Conn extensions
			"ExampleLoopbackPolicy",  // the safe default policy
			"ExampleBindLoopback",    // building a custom policy
			"Example_sessionFailure", // transport failure vs local close
		},
		"http": {
			"Example",               // the whole adapter, both sides, with auth
			"Example_httpOverRevln", // net/http over the upgraded listener
			"ExampleListen",         // consumer side + the three failure layers
			"ExampleNewHandler",     // box side + cancellation
			"ExampleValidateHeader", // header rules
		},
	}
	for _, p := range docPackages {
		t.Run(p.name, func(t *testing.T) {
			found := runnableExamples(t, p.dir)
			for _, want := range required[p.dir] {
				if !found[want] {
					t.Errorf("missing runnable example %s in package %s "+
						"(it must exist AND have an \"// Output:\" comment)", want, p.name)
				}
			}
		})
	}
}

// runnableExamples returns the names of examples in dir that have an Output comment, and
// are therefore actually executed by `go test`.
func runnableExamples(t *testing.T, dir string) map[string]bool {
	t.Helper()
	_, files := parseGoFiles(t, dir, true)
	found := map[string]bool{}
	for _, f := range files {
		// doc.Examples strips the "Example" prefix from Name; an empty Name is the
		// package-level Example.
		for _, ex := range doc.Examples(f) {
			if ex.Output == "" {
				continue // compiles but is never executed, so it can rot silently
			}
			found["Example"+ex.Name] = true
		}
	}
	return found
}

// TestPackageDocsCoverTheContract: the package docs must actually answer the questions a
// cold-start reader has, not merely exist. These are the sections the acceptance bar
// depends on; the check is deliberately coarse (headings and key terms) so it guards
// structure without freezing prose.
func TestPackageDocsCoverTheContract(t *testing.T) {
	want := map[string][]string{
		"revln": {
			"# Quick start",
			"# Ownership and lifetimes",
			"# Error handling",
			"# Carriers",
			"# Security",
			"net.Listener",
			"revln/http",
		},
		"http": {
			"# Quick start",
			"# Ownership and lifetimes",
			"# Error handling",
			"101 Switching Protocols",
			"http.Server.Shutdown",
			"exported API",
			// The package name deliberately collides with the standard library, so the
			// documented alias is part of the contract, not a stylistic preference.
			`import revhttp "github.com/cwedgwood/revln/http"`,
		},
	}
	for _, p := range docPackages {
		t.Run(p.name, func(t *testing.T) {
			d, _ := loadDoc(t, p.dir, p.name)
			for _, phrase := range want[p.name] {
				if !strings.Contains(d.Doc, phrase) {
					t.Errorf("package %s documentation does not mention %q", p.name, phrase)
				}
			}
		})
	}
}

func TestREADMEAlignsWithPackageDoc(t *testing.T) {
	readmeBytes, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)
	root, _ := loadDoc(t, ".", "revln")
	readmeLower := strings.ToLower(strings.ReplaceAll(readme, "`", ""))
	docLower := strings.ToLower(root.Doc)

	for _, phrase := range []string{
		"remote",
		"port 0",
		"requires go 1.26",
		"authentication",
		"revln/http",
	} {
		if !strings.Contains(readmeLower, phrase) {
			t.Errorf("README does not mention %q", phrase)
		}
		if !strings.Contains(docLower, phrase) {
			t.Errorf("package doc does not mention %q", phrase)
		}
	}

	for _, internal := range []string{
		"compatibility floor",
		"supported floor",
	} {
		if strings.Contains(readme, internal) {
			t.Errorf("README contains internal/historical term %q", internal)
		}
		if strings.Contains(root.Doc, internal) {
			t.Errorf("package doc contains internal/historical term %q", internal)
		}
	}
}

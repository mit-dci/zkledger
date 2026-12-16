// Command keepalive patches a copy of github.com/Nik-U/pbc: it inserts
// `defer runtime.KeepAlive(x)` for the receiver and every pointer (or
// variadic pointer) parameter of each function. The binding frees C memory
// in finalizers but never keeps its objects alive across cgo calls, so the
// garbage collector could free an element while C code still reads it.
//
// Usage: go run ./tools/keepalive <dir>
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func main() {
	dir := os.Args[1]
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	total := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		n, err := patch(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, path, err)
			os.Exit(1)
		}
		total += n
	}
	fmt.Printf("inserted %d KeepAlive calls\n", total)
}

func isPtr(t ast.Expr) bool {
	switch x := t.(type) {
	case *ast.StarExpr:
		return true
	case *ast.Ellipsis:
		_, ok := x.Elt.(*ast.StarExpr)
		return ok
	}
	return false
}

func patch(path string) (int, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		var names []string
		if fd.Recv != nil {
			for _, fl := range fd.Recv.List {
				if isPtr(fl.Type) {
					for _, nm := range fl.Names {
						names = append(names, nm.Name)
					}
				}
			}
		}
		for _, fl := range fd.Type.Params.List {
			if isPtr(fl.Type) {
				for _, nm := range fl.Names {
					if nm.Name != "_" {
						names = append(names, nm.Name)
					}
				}
			}
		}
		if len(names) == 0 || !usesC(fd.Body) {
			continue
		}
		var stmts []ast.Stmt
		for _, nm := range names {
			stmts = append(stmts, &ast.DeferStmt{Call: &ast.CallExpr{
				Fun:  &ast.SelectorExpr{X: ast.NewIdent("runtime"), Sel: ast.NewIdent("KeepAlive")},
				Args: []ast.Expr{ast.NewIdent(nm)},
			}})
			n++
		}
		fd.Body.List = append(stmts, fd.Body.List...)
	}
	if n == 0 {
		return 0, nil
	}
	if !imports(f, "runtime") {
		// After the last import declaration, so the cgo preamble stays
		// attached to import "C".
		last := 0
		for i, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.IMPORT {
				last = i + 1
			}
		}
		im := &ast.GenDecl{Tok: token.IMPORT, TokPos: f.Decls[last].Pos() - 1, Specs: []ast.Spec{
			&ast.ImportSpec{Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote("runtime"), ValuePos: f.Decls[last].Pos() - 1}},
		}}
		f.Decls = append(f.Decls[:last], append([]ast.Decl{im}, f.Decls[last:]...)...)
	}
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, f); err != nil {
		return 0, err
	}
	return n, os.WriteFile(path, buf.Bytes(), 0o644)
}

// usesC reports whether the body calls into C (directly) or calls other
// methods (which may); every function with pointer arguments is patched
// except pure-Go helpers without any call.
func usesC(b *ast.BlockStmt) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if _, ok := n.(*ast.CallExpr); ok {
			found = true
		}
		return !found
	})
	return found
}

func imports(f *ast.File, p string) bool {
	for _, im := range f.Imports {
		if s, _ := strconv.Unquote(im.Path.Value); s == p {
			return true
		}
	}
	return false
}

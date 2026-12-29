package scanner

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strconv"
)

var reGoMajorVersion = regexp.MustCompile("^v[0-9]+$")

type goFlowLowerer struct {
	*flowFile
	fset *token.FileSet
	src  []byte
}

func lowerGoFlow(relPath string, data []byte) *flowFile {
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, relPath, data, parser.SkipObjectResolution|parser.ParseComments)
	if file == nil {
		return nil
	}
	l := &goFlowLowerer{flowFile: newFlowFile(), fset: fset, src: data}
	l.isGo = true
	for _, imp := range file.Imports {
		ref, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := path.Base(ref)
		if reGoMajorVersion.MatchString(local) {
			local = path.Base(path.Dir(ref))
		}
		if imp.Name != nil {
			local = imp.Name.Name
		}
		l.importRef(local, ref)
	}
	for _, group := range file.Comments {
		for _, c := range group.List {
			l.noteExemption(l.line(c), c.Text)
		}
	}
	l.noteRootedFields(file)
	body := flowOf(flowSeq, 1)
	for _, d := range file.Decls {
		if n := l.decl(d); n != nil {
			body.kids = append(body.kids, n)
		}
	}
	return l.finish(body)
}

func (l *goFlowLowerer) line(n ast.Node) int { return l.fset.PositionFor(n.Pos(), false).Line }

func (l *goFlowLowerer) typeText(x ast.Expr) string {
	from, to := l.fset.PositionFor(x.Pos(), false).Offset, l.fset.PositionFor(x.End(), false).Offset
	return string(l.src[min(from, len(l.src)):min(max(from, to), len(l.src))])
}

// noteRootedFields finds struct fields typed *os.Root, unless another struct reuses the name.
func (l *goFlowLowerer) noteRootedFields(file *ast.File) {
	for _, d := range file.Decls {
		gen, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, s := range gen.Specs {
			spec, ok := s.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := spec.Type.(*ast.StructType)
			if !ok {
				continue
			}
			for _, field := range st.Fields.List {
				for _, name := range field.Names {
					rooted, seen := l.rooted[name.Name]
					l.rooted[name.Name] = l.typeText(field.Type) == "*os.Root" && (rooted || !seen)
				}
			}
		}
	}
}

func (l *goFlowLowerer) decl(d ast.Decl) *flowNode {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Body == nil {
			return nil
		}
		fn := l.funcNode(l.line(d), d.Name.Name, d.Type, d.Body)
		fn.decl = true
		return fn
	case *ast.GenDecl:
		out := flowOf(flowSeq, l.line(d))
		for _, s := range d.Specs {
			if vs, ok := s.(*ast.ValueSpec); ok {
				lhs := make([]ast.Expr, len(vs.Names))
				for i, name := range vs.Names {
					lhs[i] = name
				}
				out.kids = append(out.kids, l.assign(l.line(vs), lhs, vs.Values, true))
			}
		}
		return out
	default:
		return nil
	}
}

func (l *goFlowLowerer) funcNode(line int, name string, ft *ast.FuncType, body *ast.BlockStmt) *flowNode {
	var params []flowParam
	for _, field := range ft.Params.List {
		typ := l.typeText(field.Type)
		for _, id := range field.Names {
			params = append(params, flowParam{target: l.expr(id), typ: typ})
		}
	}
	return l.function(line, name, params, func() *flowNode { return l.stmt(body) })
}

func (l *goFlowLowerer) assign(line int, lhs, rhs []ast.Expr, local bool) *flowNode {
	out := flowOf(flowSeq, line)
	if len(lhs) != len(rhs) && len(rhs) == 1 {
		n := flowOf(flowAssign, line, append(l.exprs(lhs), l.expr(rhs[0]))...)
		n.local = local
		l.noteOrigin(n.kids[0], l.provenance(n.kids[len(n.kids)-1]), false)
		return n
	}
	for i, x := range lhs {
		var value *flowNode
		if i < len(rhs) {
			value = l.expr(rhs[i])
		}
		n := flowOf(flowAssign, line, l.expr(x), value)
		n.local = local
		l.noteOrigin(n.kids[0], l.provenance(value), false)
		out.kids = append(out.kids, n)
	}
	if len(out.kids) == 1 {
		return out.kids[0]
	}
	return out
}

// block lowers statements that share one lexical scope.
func (l *goFlowLowerer) block(line int, kids ...*flowNode) *flowNode {
	out := flowOf(flowSeq, line, kids...)
	out.scope = true
	return out
}

func (l *goFlowLowerer) stmts(line int, list []ast.Stmt) *flowNode {
	out := l.block(line)
	for _, s := range list {
		if n := l.stmt(s); n != nil {
			out.kids = append(out.kids, n)
		}
	}
	return out
}

func (l *goFlowLowerer) stmt(s ast.Stmt) *flowNode {
	if s == nil || l.depth > maxFlowDepth {
		return nil
	}
	l.depth++
	defer func() { l.depth-- }()
	line := l.line(s)
	switch s := s.(type) {
	case *ast.BlockStmt:
		if s == nil {
			return nil
		}
		return l.stmts(line, s.List)
	case *ast.ExprStmt:
		return l.expr(s.X)
	case *ast.AssignStmt:
		if s.Tok == token.ADD_ASSIGN {
			return flowOf(flowAssign, line, l.expr(s.Lhs[0]), l.join(line, l.expr(s.Lhs[0]), l.expr(s.Rhs[0])))
		}
		return l.assign(line, s.Lhs, s.Rhs, s.Tok == token.DEFINE)
	case *ast.DeclStmt:
		return l.decl(s.Decl)
	case *ast.IfStmt:
		return l.block(line, l.stmt(s.Init), flowOf(flowIf, line, l.expr(s.Cond), l.stmt(s.Body), l.stmt(s.Else)))
	case *ast.ForStmt:
		return l.block(line, l.stmt(s.Init), flowOf(flowLoop, line, l.expr(s.Cond), flowOf(flowSeq, line, l.stmt(s.Body), l.stmt(s.Post))))
	case *ast.RangeStmt:
		loop := flowOf(flowLoop, line, l.expr(s.X), l.stmt(s.Body), l.expr(s.Value), l.expr(s.Key))
		loop.local = s.Tok == token.DEFINE
		return l.block(line, loop)
	case *ast.SwitchStmt:
		return l.block(line, l.stmt(s.Init), l.switchNode(line, l.expr(s.Tag), s.Body))
	case *ast.TypeSwitchStmt:
		return l.block(line, l.stmt(s.Init), l.stmt(s.Assign), l.switchNode(line, nil, s.Body))
	case *ast.SelectStmt:
		return l.switchNode(line, nil, s.Body)
	case *ast.ReturnStmt:
		return flowOf(flowReturn, line, l.exprs(s.Results)...)
	case *ast.BranchStmt:
		return flowOf(flowExit, line)
	case *ast.DeferStmt:
		return l.expr(s.Call)
	case *ast.GoStmt:
		return l.expr(s.Call)
	case *ast.LabeledStmt:
		return l.stmt(s.Stmt)
	case *ast.SendStmt:
		return flowOf(flowSeq, line, l.expr(s.Chan), l.expr(s.Value))
	default:
		return nil
	}
}

func (l *goFlowLowerer) switchNode(line int, subject *flowNode, body *ast.BlockStmt) *flowNode {
	out := flowOf(flowSwitch, line, subject)
	for _, c := range body.List {
		switch c := c.(type) {
		case *ast.CaseClause:
			conds := l.exprs(c.List)
			for _, cond := range conds {
				l.noteMethod(cond)
			}
			out.kids = append(out.kids, flowOf(flowCase, l.line(c), append([]*flowNode{l.stmts(l.line(c), c.Body)}, conds...)...))
		case *ast.CommClause:
			out.kids = append(out.kids, flowOf(flowCase, l.line(c), l.block(l.line(c), l.stmt(c.Comm), l.stmts(l.line(c), c.Body))))
		}
	}
	return out
}

func (l *goFlowLowerer) exprs(list []ast.Expr) []*flowNode {
	out := make([]*flowNode, 0, len(list))
	for _, x := range list {
		out = append(out, l.expr(x))
	}
	return out
}

func (l *goFlowLowerer) expr(x ast.Expr) *flowNode {
	if x == nil || l.depth > maxFlowDepth {
		return nil
	}
	l.depth++
	defer func() { l.depth-- }()
	line := l.line(x)
	switch x := x.(type) {
	case *ast.Ident:
		switch x.Name {
		case "nil", "true", "false":
			return flowNamed(flowLiteral, line, x.Name)
		}
		return flowNamed(flowName, line, x.Name)
	case *ast.BasicLit:
		if s, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING {
			return flowNamed(flowStr, line, s)
		}
		return flowNamed(flowLiteral, line, x.Value)
	case *ast.SelectorExpr:
		return flowNamed(flowMember, line, x.Sel.Name, l.expr(x.X))
	case *ast.ParenExpr:
		return l.expr(x.X)
	case *ast.StarExpr:
		return flowOf(flowPass, line, l.expr(x.X))
	case *ast.TypeAssertExpr:
		return flowOf(flowPass, line, l.expr(x.X))
	case *ast.IndexExpr:
		return flowOf(flowIndex, line, l.expr(x.X), l.expr(x.Index))
	case *ast.IndexListExpr:
		return l.expr(x.X)
	case *ast.SliceExpr:
		from := ""
		if low, ok := x.Low.(*ast.BasicLit); ok && x.High == nil {
			from = low.Value
		}
		return flowNamed(flowSlice, line, from, l.expr(x.X))
	case *ast.UnaryExpr:
		switch x.Op {
		case token.NOT:
			return flowOf(flowNot, line, l.expr(x.X))
		case token.AND:
			return flowOf(flowAddress, line, l.expr(x.X))
		default:
			return flowOf(flowPass, line, l.expr(x.X))
		}
	case *ast.BinaryExpr:
		return l.binary(line, x)
	case *ast.FuncLit:
		return l.funcNode(line, "", x.Type, x.Body)
	case *ast.KeyValueExpr:
		if id, ok := x.Key.(*ast.Ident); ok {
			return flowNamed(flowKeyword, line, id.Name, l.expr(x.Value))
		}
		key := l.expr(x.Key)
		if name := key.literal(); name != "" {
			return flowNamed(flowKeyword, line, name, l.expr(x.Value))
		}
		return flowOf(flowList, line, key, l.expr(x.Value))
	case *ast.CompositeLit:
		if sel, ok := x.Type.(*ast.SelectorExpr); ok {
			return l.call(line, l.expr(sel), l.exprs(x.Elts))
		}
		return flowOf(flowList, line, l.exprs(x.Elts)...)
	case *ast.CallExpr:
		if _, ok := x.Fun.(*ast.ArrayType); ok && len(x.Args) == 1 {
			return flowOf(flowPass, line, l.expr(x.Args[0]))
		}
		args := l.exprs(x.Args)
		if last := len(args) - 1; x.Ellipsis.IsValid() && last >= 0 {
			args[last] = flowOf(flowSplat, line, args[last])
		}
		return l.call(line, l.expr(x.Fun), args)
	default:
		return nil
	}
}

func (l *goFlowLowerer) binary(line int, x *ast.BinaryExpr) *flowNode {
	a, b := l.expr(x.X), l.expr(x.Y)
	switch x.Op {
	case token.ADD:
		return l.join(line, a, b)
	case token.LAND:
		return flowOf(flowAnd, line, a, b)
	case token.LOR:
		return flowOf(flowOr, line, a, b)
	case token.EQL:
		return l.equal(line, a, b)
	case token.NEQ:
		return flowOf(flowNot, line, l.equal(line, a, b))
	default:
		return flowOf(flowOther, line, a, b)
	}
}

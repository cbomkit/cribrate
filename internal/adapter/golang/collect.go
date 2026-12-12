package golang

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

var predeclared = map[string]bool{
	"bool": true, "byte": true, "rune": true, "string": true, "error": true, "any": true, "comparable": true,
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true, "uintptr": true,
	"float32": true, "float64": true, "complex64": true, "complex128": true,
}

// declared is one exported or unexported named type with its method sources.
type declared struct {
	name      string
	namespace string
	exported  bool
	isStruct  bool
	isIface   bool
	fields    []field
	embeds    []string
}

type field struct {
	name     string
	kind     string
	exported bool
}

type collector struct {
	fset      *token.FileSet
	declared  map[string]*declared
	order     []string
	methods   map[string][]coverage.Member
	functions []coverage.Member
	modules   []string
	aliases   map[string]string
	hierarchy map[string][]string
}

func newCollector() *collector {
	return &collector{fset: token.NewFileSet(), declared: map[string]*declared{}, methods: map[string][]coverage.Member{}, aliases: map[string]string{}, hierarchy: map[string][]string{}}
}

// renderer qualifies identifiers the way the detector's Go parser spells types.
type renderer struct {
	pkg     string
	imports map[string]string
	params  map[string]string
}

func importName(importPath string) string {
	name := path.Base(importPath)
	if strings.HasPrefix(name, "v") && len(name) > 1 && strings.Trim(name[1:], "0123456789") == "" {
		if parent := path.Dir(importPath); parent != "." {
			name = path.Base(parent)
		}
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "go-"), ".go")
	if index := strings.IndexAny(name, ".-"); index > 0 {
		name = name[:index]
	}
	return name
}

// with binds type parameters to their constraints; complex constraints render as any.
func (r renderer) with(list *ast.FieldList) renderer {
	merged := map[string]string{}
	for name, constraint := range r.params {
		merged[name] = constraint
	}
	if list != nil {
		for _, item := range list.List {
			constraint := "any"
			switch item.Type.(type) {
			case *ast.Ident, *ast.SelectorExpr:
				constraint = r.render(item.Type)
			}
			for _, name := range item.Names {
				merged[name.Name] = constraint
			}
		}
	}
	return renderer{pkg: r.pkg, imports: r.imports, params: merged}
}

func (r renderer) bind(names map[string]bool) renderer {
	merged := map[string]string{}
	for name, constraint := range r.params {
		merged[name] = constraint
	}
	for name := range names {
		merged[name] = "any"
	}
	return renderer{pkg: r.pkg, imports: r.imports, params: merged}
}

func (r renderer) render(expression ast.Expr) string {
	switch node := expression.(type) {
	case *ast.Ident:
		if constraint, ok := r.params[node.Name]; ok {
			return constraint
		}
		if predeclared[node.Name] {
			return node.Name
		}
		return r.pkg + "." + node.Name
	case *ast.SelectorExpr:
		if base, ok := node.X.(*ast.Ident); ok {
			if importPath, ok := r.imports[base.Name]; ok {
				return importPath + "." + node.Sel.Name
			}
			return base.Name + "." + node.Sel.Name
		}
		return "any"
	case *ast.StarExpr:
		return "*" + r.render(node.X)
	case *ast.ParenExpr:
		return r.render(node.X)
	case *ast.ArrayType:
		if node.Len == nil {
			return "[]" + r.render(node.Elt)
		}
		length := "..."
		switch value := node.Len.(type) {
		case *ast.BasicLit:
			length = value.Value
		case *ast.Ident:
			length = value.Name
		case *ast.SelectorExpr:
			length = r.render(value)
		}
		return "[" + length + "]" + r.render(node.Elt)
	case *ast.Ellipsis:
		return "..." + r.render(node.Elt)
	case *ast.MapType:
		return "map[" + r.render(node.Key) + "]" + r.render(node.Value)
	case *ast.ChanType:
		switch node.Dir {
		case ast.SEND:
			return "chan<- " + r.render(node.Value)
		case ast.RECV:
			return "<-chan " + r.render(node.Value)
		}
		return "chan " + r.render(node.Value)
	case *ast.FuncType:
		parameters := []string{}
		for _, item := range fieldTypes(node.Params) {
			parameters = append(parameters, r.render(item))
		}
		rendered := "func(" + strings.Join(parameters, ", ") + ")"
		results := fieldTypes(node.Results)
		switch len(results) {
		case 0:
		case 1:
			rendered += " " + r.render(results[0])
		default:
			values := []string{}
			for _, item := range results {
				values = append(values, r.render(item))
			}
			rendered += " (" + strings.Join(values, ", ") + ")"
		}
		return rendered
	case *ast.InterfaceType:
		if node.Methods == nil || len(node.Methods.List) == 0 {
			return "interface{}"
		}
		return "interface{...}"
	case *ast.StructType:
		if node.Fields == nil || len(node.Fields.List) == 0 {
			return "struct{}"
		}
		return "struct{...}"
	case *ast.IndexExpr:
		return r.render(node.X)
	case *ast.IndexListExpr:
		return r.render(node.X)
	}
	return "any"
}

// fieldTypes expands grouped declarations such as (r, s *big.Int) into one type per name.
func fieldTypes(list *ast.FieldList) []ast.Expr {
	types := []ast.Expr{}
	if list == nil {
		return types
	}
	for _, item := range list.List {
		count := len(item.Names)
		if count == 0 {
			count = 1
		}
		for index := 0; index < count; index++ {
			types = append(types, item.Type)
		}
	}
	return types
}

func typeNames(list *ast.FieldList) map[string]bool {
	names := map[string]bool{}
	if list != nil {
		for _, item := range list.List {
			for _, name := range item.Names {
				names[name.Name] = true
			}
		}
	}
	return names
}

// receiver returns the receiver's base type name and the type parameter names it binds.
func receiver(expression ast.Expr) (string, map[string]bool) {
	params := map[string]bool{}
	for {
		switch node := expression.(type) {
		case *ast.StarExpr:
			expression = node.X
		case *ast.ParenExpr:
			expression = node.X
		case *ast.IndexExpr:
			if ident, ok := node.Index.(*ast.Ident); ok {
				params[ident.Name] = true
			}
			expression = node.X
		case *ast.IndexListExpr:
			for _, index := range node.Indices {
				if ident, ok := index.(*ast.Ident); ok {
					params[ident.Name] = true
				}
			}
			expression = node.X
		case *ast.Ident:
			return node.Name, params
		default:
			return "", params
		}
	}
}

func (c *collector) signature(r renderer, owner, declaredBy, name, kind string, function *ast.FuncType, static bool) coverage.Member {
	member := coverage.Member{Owner: owner, DeclaredBy: declaredBy, Name: name, Kind: kind, Static: static, Parameters: []string{}, ReturnType: "void"}
	for _, item := range fieldTypes(function.Params) {
		if ellipsis, ok := item.(*ast.Ellipsis); ok {
			member.Variadic = true
			c.record(r.render(ellipsis.Elt))
			continue
		}
		member.Parameters = append(member.Parameters, c.record(r.render(item)))
	}
	if results := fieldTypes(function.Results); len(results) > 0 {
		member.ReturnType = r.render(results[0])
	}
	c.record(member.ReturnType)
	c.record(declaredBy)
	return member
}

func (c *collector) record(name string) string {
	if _, ok := c.hierarchy[name]; !ok {
		c.hierarchy[name] = []string{}
	}
	return name
}

func (c *collector) add(importPath, directory string, files []string) error {
	c.modules = append(c.modules, importPath)
	c.record(importPath)
	parsed := []*ast.File{}
	for _, name := range files {
		file, err := parser.ParseFile(c.fset, filepath.Join(directory, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse Go source %s: %w", name, err)
		}
		parsed = append(parsed, file)
	}
	for _, file := range parsed {
		imports := map[string]string{}
		for _, spec := range file.Imports {
			value := strings.Trim(spec.Path.Value, "\"`")
			name := importName(value)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if name != "_" && name != "." {
				imports[name] = value
			}
		}
		base := renderer{pkg: importPath, imports: imports, params: map[string]string{}}
		for _, declaration := range file.Decls {
			switch node := declaration.(type) {
			case *ast.FuncDecl:
				c.function(base, importPath, node)
			case *ast.GenDecl:
				c.general(base, importPath, node)
			}
		}
	}
	return nil
}

func (c *collector) function(base renderer, importPath string, node *ast.FuncDecl) {
	if !node.Name.IsExported() {
		return
	}
	if node.Recv == nil || len(node.Recv.List) == 0 {
		r := base.with(node.Type.TypeParams)
		c.functions = append(c.functions, c.signature(r, importPath, importPath, node.Name.Name, "function", node.Type, true))
		return
	}
	name, params := receiver(node.Recv.List[0].Type)
	if name == "" {
		return
	}
	owner := importPath + "." + name
	member := c.signature(base.bind(params), owner, owner, node.Name.Name, "method", node.Type, false)
	c.methods[owner] = append(c.methods[owner], member)
}

func (c *collector) general(base renderer, importPath string, node *ast.GenDecl) {
	switch node.Tok {
	case token.TYPE:
		for _, spec := range node.Specs {
			c.typeSpec(base, importPath, spec.(*ast.TypeSpec))
		}
	case token.VAR:
		for _, spec := range node.Specs {
			value := spec.(*ast.ValueSpec)
			kind := "any"
			if value.Type != nil {
				kind = base.render(value.Type)
			}
			for _, name := range value.Names {
				if name.IsExported() {
					c.functions = append(c.functions, coverage.Member{Owner: importPath, DeclaredBy: importPath, Name: name.Name, Kind: "variable", Static: true, Parameters: []string{}, ReturnType: c.record(kind)})
				}
			}
		}
	}
}

func (c *collector) typeSpec(base renderer, importPath string, spec *ast.TypeSpec) {
	name := importPath + "." + spec.Name.Name
	r := base.with(spec.TypeParams)
	if spec.Assign.IsValid() {
		if spec.Name.IsExported() {
			c.aliases[name] = c.record(r.render(spec.Type))
		}
		return
	}
	entry := &declared{name: name, namespace: importPath, exported: spec.Name.IsExported()}
	switch node := spec.Type.(type) {
	case *ast.StructType:
		entry.isStruct = true
		for _, item := range node.Fields.List {
			kind := r.render(item.Type)
			if len(item.Names) == 0 {
				embedded := strings.TrimPrefix(kind, "*")
				entry.embeds = append(entry.embeds, embedded)
				fieldName := embedded[strings.LastIndex(embedded, ".")+1:]
				entry.fields = append(entry.fields, field{name: fieldName, kind: kind, exported: ast.IsExported(fieldName)})
				continue
			}
			for _, fieldName := range item.Names {
				entry.fields = append(entry.fields, field{name: fieldName.Name, kind: kind, exported: fieldName.IsExported()})
			}
		}
	case *ast.InterfaceType:
		entry.isIface = true
		for _, item := range node.Methods.List {
			function, ok := item.Type.(*ast.FuncType)
			if !ok {
				if len(item.Names) == 0 {
					entry.embeds = append(entry.embeds, r.render(item.Type))
				}
				continue
			}
			for _, method := range item.Names {
				if method.IsExported() {
					c.methods[name] = append(c.methods[name], c.signature(r, name, name, method.Name, "method", function, false))
				}
			}
		}
	}
	if _, ok := c.declared[name]; !ok {
		c.order = append(c.order, name)
	}
	c.declared[name] = entry
}

// promoted collects exported methods reachable through embedded fields, shallowest first.
func (c *collector) promoted(owner string) []coverage.Member {
	seen := map[string]bool{}
	for _, member := range c.methods[owner] {
		seen[member.Name] = true
	}
	result := []coverage.Member{}
	visited := map[string]bool{owner: true}
	level := c.declared[owner].embeds
	for depth := 0; depth < 8 && len(level) > 0; depth++ {
		next := []string{}
		names := map[string]bool{}
		for _, embedded := range level {
			if visited[embedded] {
				continue
			}
			visited[embedded] = true
			for _, member := range c.methods[embedded] {
				if seen[member.Name] || names[member.Name] {
					continue
				}
				names[member.Name] = true
				member.Owner = owner
				result = append(result, member)
			}
			if entry, ok := c.declared[embedded]; ok {
				next = append(next, entry.embeds...)
			}
		}
		for name := range names {
			seen[name] = true
		}
		level = next
	}
	return result
}

func (c *collector) inventory() coverage.Inventory {
	inventory := coverage.Inventory{Types: []coverage.Type{}, Members: []coverage.Member{}, Symbols: []string{}, UniversalTypes: []string{"any", "interface{}"}}
	for _, module := range c.modules {
		inventory.Types = append(inventory.Types, coverage.Type{Name: module, Namespace: module, Module: true})
		inventory.Symbols = append(inventory.Symbols, module)
	}
	inventory.Members = append(inventory.Members, c.functions...)
	for _, name := range c.order {
		entry := c.declared[name]
		if !entry.exported {
			continue
		}
		c.record(name)
		inventory.Types = append(inventory.Types, coverage.Type{Name: name, Namespace: entry.namespace, Interface: entry.isIface})
		inventory.Symbols = append(inventory.Symbols, name)
		inventory.Members = append(inventory.Members, c.methods[name]...)
		inventory.Members = append(inventory.Members, c.promoted(name)...)

		// A composite literal names exported fields, any subset in any order.
		if entry.isStruct {
			constructor := coverage.Member{Owner: name, DeclaredBy: name, Name: "<init>", Kind: "constructor", Parameters: []string{}, ParameterDetails: []coverage.ParameterDetail{}}
			for _, item := range entry.fields {
				if item.exported {
					constructor.Parameters = append(constructor.Parameters, c.record(item.kind))
					constructor.ParameterDetails = append(constructor.ParameterDetails, coverage.ParameterDetail{Name: item.name, Optional: true})
				}
			}
			inventory.Members = append(inventory.Members, constructor)
		}
	}
	for _, member := range inventory.Members {
		c.record(member.DeclaredBy)
	}
	if len(c.aliases) > 0 {
		inventory.Aliases = c.aliases
	}
	inventory.Hierarchy = c.hierarchy
	sort.Slice(inventory.Types, func(i, j int) bool { return inventory.Types[i].Name < inventory.Types[j].Name })
	sort.Strings(inventory.Symbols)
	sort.SliceStable(inventory.Members, func(i, j int) bool {
		left, right := inventory.Members[i], inventory.Members[j]
		if left.Owner != right.Owner {
			return left.Owner < right.Owner
		}
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		return strings.Join(left.Parameters, ",") < strings.Join(right.Parameters, ",")
	})
	return inventory
}

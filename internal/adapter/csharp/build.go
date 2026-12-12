package csharp

import (
	"sort"
	"strings"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/csharp/metadata"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

// builder collects public types and flattens inherited members onto each owner.
type builder struct {
	types     map[string]*metadata.TypeDef
	inspected []*metadata.TypeDef
	hierarchy map[string][]string
}

func newBuilder(inspected, support []*metadata.Assembly) *builder {
	b := &builder{types: map[string]*metadata.TypeDef{}, hierarchy: map[string][]string{}}
	for _, assembly := range append(append([]*metadata.Assembly{}, support...), inspected...) {
		for index := range assembly.Types {
			definition := &assembly.Types[index]
			b.types[definition.FullName] = definition
		}
	}
	for _, assembly := range inspected {
		for index := range assembly.Types {
			b.inspected = append(b.inspected, &assembly.Types[index])
		}
	}
	return b
}

// visible requires the type and every enclosing type to be public.
func (b *builder) visible(definition *metadata.TypeDef) bool {
	for current := definition; current != nil; {
		if !current.IsPublic() {
			return false
		}
		if current.Enclosing == "" {
			return true
		}
		current = b.types[current.Enclosing]
	}
	return false
}

func (b *builder) record(name string) string {
	if _, ok := b.hierarchy[name]; ok {
		return name
	}
	b.hierarchy[name] = []string{}
	parents := []string{}
	if definition, ok := b.types[name]; ok {
		if definition.Extends != "" {
			parents = append(parents, definition.Extends)
		}
		parents = append(parents, definition.Interfaces...)
		if definition.IsInterface() {
			parents = append(parents, "System.Object")
		}
	} else if element, ok := strings.CutSuffix(name, "[]"); ok {
		b.record(element)
		parents = append(parents, "System.Array")
	}
	unique := []string{}
	for _, parent := range parents {
		if parent != name && !contains(unique, parent) && !b.reaches(parent, name) {
			unique = append(unique, parent)
		}
	}
	b.hierarchy[name] = unique
	for _, parent := range unique {
		b.record(parent)
	}
	return name
}

// reaches guards the recorded hierarchy against cycles in malformed metadata.
func (b *builder) reaches(from, target string) bool {
	seen := map[string]bool{}
	var walk func(string) bool
	walk = func(name string) bool {
		if name == target {
			return true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		for _, parent := range b.hierarchy[name] {
			if walk(parent) {
				return true
			}
		}
		return false
	}
	return walk(from)
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func isEnum(definition *metadata.TypeDef) bool {
	return definition.Extends == "System.Enum"
}

func isDelegate(definition *metadata.TypeDef) bool {
	return definition.Extends == "System.MulticastDelegate" || definition.Extends == "System.Delegate"
}

// isStaticClass identifies C# static classes, which are abstract and sealed in metadata.
func isStaticClass(definition *metadata.TypeDef) bool {
	return definition.IsAbstract() && definition.IsSealed() && !definition.IsInterface()
}

// ancestors lists base classes, then interfaces for interface owners, nearest first.
func (b *builder) ancestors(definition *metadata.TypeDef) []*metadata.TypeDef {
	result := []*metadata.TypeDef{}
	seen := map[string]bool{definition.FullName: true}
	if definition.IsInterface() {
		pending := append([]string{}, definition.Interfaces...)
		for len(pending) > 0 {
			name := pending[0]
			pending = pending[1:]
			if seen[name] {
				continue
			}
			seen[name] = true
			if parent, ok := b.types[name]; ok {
				result = append(result, parent)
				pending = append(pending, parent.Interfaces...)
			}
		}
		return result
	}
	for name := definition.Extends; name != "" && !seen[name]; {
		seen[name] = true
		parent, ok := b.types[name]
		if !ok {
			break
		}
		result = append(result, parent)
		name = parent.Extends
	}
	return result
}

func callable(method metadata.MethodDef) bool {
	if !method.IsPublic() || method.Name == ".cctor" {
		return false
	}
	if strings.Contains(method.Name, ".") && method.Name != ".ctor" {
		return false
	}
	if method.IsSpecialName() && method.Name != ".ctor" && !strings.HasPrefix(method.Name, "set_") && !strings.HasPrefix(method.Name, "get_") {
		return false
	}
	return true
}

func methodKey(method metadata.MethodDef) string {
	types := []string{}
	for _, parameter := range method.Parameters {
		types = append(types, parameter.Type)
	}
	return method.Name + "(" + strings.Join(types, ",") + ")"
}

func (b *builder) member(owner, declaredBy string, method metadata.MethodDef, abstractOwner bool) coverage.Member {
	member := coverage.Member{Owner: owner, DeclaredBy: b.record(declaredBy), Name: method.Name, Kind: "method", Static: method.IsStatic(), Parameters: []string{}, ParameterDetails: []coverage.ParameterDetail{}}
	if method.Name == ".ctor" {
		member.Name, member.Kind, member.Static = "<init>", "constructor", false
		if abstractOwner {
			member.Exclusion = "Abstract types cannot be constructed directly"
		}
	} else {
		member.ReturnType = b.record(method.ReturnType)
	}
	for _, parameter := range method.Parameters {
		if parameter.ParamArray {
			member.Variadic = true
		}
		member.Parameters = append(member.Parameters, b.record(parameter.Type))
		member.ParameterDetails = append(member.ParameterDetails, coverage.ParameterDetail{Name: parameter.Name, Optional: parameter.Optional || parameter.ParamArray})
	}
	return member
}

func (b *builder) build(namespaces []coverage.Namespace) coverage.Inventory {
	inventory := coverage.Inventory{Types: []coverage.Type{}, Members: []coverage.Member{}, Symbols: []string{}, UniversalTypes: []string{"System.Object"}}
	symbols := map[string]bool{}
	for _, definition := range b.inspected {
		if definition.Name != "<Module>" {
			symbols[definition.FullName] = true
		}
	}
	for _, definition := range b.inspected {
		if !b.visible(definition) || isDelegate(definition) {
			continue
		}
		inside := false
		for _, scope := range namespaces {
			inside = inside || coverage.MatchesNamespace(definition.Namespace, scope, ".")
		}
		if !inside {
			continue
		}
		owner := b.record(definition.FullName)
		abstract := definition.IsAbstract() && !definition.IsInterface()
		inventory.Types = append(inventory.Types, coverage.Type{Name: owner, Namespace: definition.Namespace, Abstract: abstract, Interface: definition.IsInterface(), Enum: isEnum(definition)})

		// Overrides and hiding keep the most derived declaration of each signature.
		seen := map[string]bool{}
		sources := append([]*metadata.TypeDef{definition}, b.ancestors(definition)...)
		for depth, source := range sources {
			for _, method := range source.Methods {
				if !callable(method) || method.Name == ".ctor" && depth > 0 {
					continue
				}
				// Inherited statics are reachable through a derived name but are written, and
				// detected, on their declaring type, such as Aes.Create rather than AesCng.Create.
				if method.IsStatic() && depth > 0 {
					continue
				}
				if source.FullName == "System.Object" && method.Name != ".ctor" {
					continue
				}
				key := methodKey(method)
				if seen[key] {
					continue
				}
				seen[key] = true
				if method.Name == ".ctor" && isStaticClass(definition) {
					continue
				}
				inventory.Members = append(inventory.Members, b.member(owner, source.FullName, method, abstract))
			}
		}
	}
	for _, definition := range b.inspected {
		if symbols[definition.FullName] {
			inventory.Symbols = append(inventory.Symbols, definition.FullName)
		}
	}
	sort.Strings(inventory.Symbols)
	inventory.Hierarchy = b.hierarchy
	sort.Slice(inventory.Types, func(i, j int) bool { return inventory.Types[i].Name < inventory.Types[j].Name })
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

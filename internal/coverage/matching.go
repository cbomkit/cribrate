package coverage

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
)

func IsType(actual, expected string, hierarchy map[string][]string, exact bool) bool {
	// Follow erased ancestry while protecting callers from cyclic unvalidated data.
	seen := map[string]bool{}
	var match func(string, string) bool
	match = func(actual, expected string) bool {
		if actual == expected || expected == "*" {
			return true
		}
		if exact {
			return false
		}
		key := actual + "\x00" + expected
		if seen[key] {
			return false
		}
		seen[key] = true
		if strings.HasSuffix(actual, "[]") && strings.HasSuffix(expected, "[]") {
			return match(strings.TrimSuffix(actual, "[]"), strings.TrimSuffix(expected, "[]"))
		}
		for _, parent := range hierarchy[actual] {
			if match(parent, expected) {
				return true
			}
		}
		return false
	}
	return match(actual, expected)
}

// matcher compares rules and declarations in the detector's normalized name space.
type matcher struct {
	semantics Semantics
	hierarchy map[string][]string
	canonical map[string]string
	aliases   map[string][]string
	results   map[string][]string
	factories map[string]map[string][]string // module -> parameter child rule -> result types
	anyTypes  map[string]bool
}

func newMatcher(inventory Inventory) *matcher {
	semantics := SemanticsFor(inventory.Language)
	m := &matcher{semantics: semantics, hierarchy: map[string][]string{}, canonical: map[string]string{}, aliases: map[string][]string{}, results: map[string][]string{}, anyTypes: map[string]bool{}}

	// Colliding normalized names, such as C# simple names, share their ancestry.
	for name, parents := range inventory.Hierarchy {
		key := m.normalize(name)
		for _, parent := range parents {
			if parent := m.normalize(parent); parent != key && !slices.Contains(m.hierarchy[key], parent) {
				m.hierarchy[key] = append(m.hierarchy[key], parent)
			}
		}
		if _, ok := m.hierarchy[key]; !ok {
			m.hierarchy[key] = []string{}
		}
	}
	for alias, target := range inventory.Aliases {
		alias, target = m.normalize(alias), m.normalize(target)
		m.canonical[alias] = target
		m.aliases[target] = append(m.aliases[target], alias)
	}
	for _, names := range m.aliases {
		sort.Strings(names)
	}
	if semantics.FunctionResultOwners {
		for _, member := range inventory.Members {
			if member.Kind == "constructor" || member.ReturnType == "" {
				continue
			}
			key := m.normalize(member.Owner + "." + member.Name)
			for _, result := range Alternatives(member.ReturnType) {
				if result := m.normalize(result); !slices.Contains(m.results[key], result) {
					m.results[key] = append(m.results[key], result)
				}
			}
		}
	}
	for _, name := range semantics.AnyTypes {
		m.anyTypes[name] = true
	}
	return m
}

func (m *matcher) normalize(name string) string {
	return m.semantics.normalize(name)
}

// packagePath returns a Go owner's import path: the package itself, or a type's package.
func (m *matcher) packagePath(owner string) string {
	if m.semantics.Language != "go" {
		return ""
	}
	owner = strings.TrimLeft(owner, "*[]")
	if index := strings.LastIndex(owner, "/"); index >= 0 {
		if dot := strings.Index(owner[index:], "."); dot >= 0 {
			return owner[:index+dot]
		}
	}
	return owner
}

// distinctPackages mirrors the Go detector, which compares two import paths in full:
// crypto/hkdf and golang.org/x/crypto/hkdf are different packages despite one name.
// A rule owner without a path, such as ecdh.Curve, still matches by package name.
func (m *matcher) distinctPackages(path, ruleOwner string) bool {
	if path == "" || !strings.Contains(ruleOwner, "/") {
		return false
	}
	return m.packagePath(ruleOwner) != path
}

// ownerKey ignores Go pointer receivers, which the detector's rules list in both forms.
func (m *matcher) ownerKey(name string) string {
	name = m.normalize(name)
	if m.semantics.Language == "go" && len(name) > 1 {
		name = strings.TrimPrefix(name, "*")
	}
	return name
}

func (m *matcher) identities(name string) []string {
	return append([]string{name}, m.aliases[name]...)
}

func (m *matcher) resolve(name string) string {
	if target, ok := m.canonical[name]; ok {
		return target
	}
	return name
}

func (m *matcher) wildcard(expected string) (string, bool) {
	if m.semantics.PrefixWildcards && strings.HasSuffix(expected, ".*") {
		return strings.TrimSuffix(expected, "*"), true
	}
	return "", false
}

// isType reports whether actual can be supplied where expected is declared.
func (m *matcher) isType(actual, expected string, exact bool) bool {
	if expected == "*" || actual == expected {
		return true
	}
	if prefix, ok := m.wildcard(expected); ok {
		for _, identity := range m.identities(actual) {
			if strings.HasPrefix(identity, prefix) {
				return true
			}
		}
		return false
	}
	expected = m.resolve(expected)
	if actual == expected {
		return true
	}
	return !exact && IsType(actual, expected, m.hierarchy, false)
}

// narrower reports whether some type matching expected can be passed for declared.
func (m *matcher) narrower(expected, declared string) bool {
	if prefix, ok := m.wildcard(expected); ok {
		for name := range m.hierarchy {
			if strings.HasPrefix(name, prefix) && IsType(name, declared, m.hierarchy, false) {
				return true
			}
		}
		return false
	}
	return IsType(m.resolve(expected), declared, m.hierarchy, false)
}

// A Python module is not a class. Only an independently matching function
// reached through the argument's own child rule can supply a concrete type.
// Build the index before using it so cyclic rules cannot justify themselves.
func (m *matcher) factoryResults(inventory Inventory, rules map[string]Rule) map[string]map[string][]string {
	results := map[string]map[string][]string{}
	for _, owner := range inventory.Types {
		if owner.Module {
			results[owner.Name] = map[string][]string{}
		}
	}
	for _, rule := range rules {
		for _, parameter := range rule.Parameters {
			children := results[parameter.Type]
			if children == nil {
				continue
			}
			for _, child := range parameter.Children {
				if slices.Contains(rules[child].Owners, parameter.Type) {
					children[child] = nil
				}
			}
		}
	}

	for _, member := range inventory.Members {
		children := results[member.Owner]
		if len(children) == 0 || member.Kind != "function" || member.Exclusion != "" || member.ReturnType == "" {
			continue
		}
		forms := m.callForms(member)
		for child := range children {
			if m.signature(member, forms, rules[child]) != "compatible" {
				continue
			}
			for _, result := range Alternatives(member.ReturnType) {
				if result != "None" && !m.anyTypes[result] && !slices.Contains(inventory.UniversalTypes, result) {
					children[child] = append(children[child], m.resolve(result))
				}
			}
		}
	}
	return results
}

func (m *matcher) parameter(declared string, parameter Parameter) string {
	expected := m.normalize(parameter.Type)
	if expected == "*" {
		return "compatible"
	}
	alternatives := Alternatives(declared)
	factories := m.factories[expected]
	for _, alternative := range alternatives {
		alternative = m.normalize(alternative)
		if m.anyTypes[alternative] || m.isType(alternative, expected, parameter.Exact) || m.semantics.sameCategory(alternative, expected) {
			return "compatible"
		}
		if len(factories) == 0 {
			continue
		}
		for _, child := range parameter.Children {
			for _, result := range factories[child] {
				if m.isType(result, alternative, parameter.Exact) {
					return "compatible"
				}
			}
		}
	}

	// A narrower rule parameter can describe only some callers of the broader API.
	for _, alternative := range alternatives {
		if m.narrower(expected, m.normalize(alternative)) {
			if m.semantics.NarrowArguments {
				return "compatible"
			}
			return "review"
		}
	}
	clashes := true
	for _, alternative := range alternatives {
		clashes = clashes && m.semantics.categoryClash(m.normalize(alternative), expected)
	}
	if !clashes && m.semantics.UnrelatedArguments == "review" {
		return "review"
	}
	return ""
}

// callForm is one way source code can name a declaration.
type callForm struct {
	name   string
	owners []string
	// path is the declaring package's import path where the language compares paths.
	path string
}

func (m *matcher) callForms(member Member) []callForm {
	if m.semantics.GlobalOwner != "" {
		if member.Kind != "function" {
			return nil
		}
		return []callForm{{name: member.Name, owners: []string{m.semantics.GlobalOwner}}}
	}
	owners := m.identities(m.ownerKey(member.Owner))
	if m.semantics.ClassCallConstructors && member.Kind != "constructor" && member.DeclaredBy != member.Owner {
		owners = append(owners, m.identities(m.ownerKey(member.DeclaredBy))...)
	}
	forms := []callForm{{name: member.Name, owners: owners, path: m.packagePath(member.Owner)}}

	// Python constructs classes by calling Module.ClassName, so rules name the module.
	if m.semantics.ClassCallConstructors && member.Kind == "constructor" {
		for _, identity := range m.identities(m.ownerKey(member.Owner)) {
			if index := strings.LastIndex(identity, "."); index > 0 {
				forms = append(forms, callForm{name: identity[index+1:], owners: []string{identity[:index]}})
			}
		}
	}
	return forms
}

func (m *matcher) ownerMatches(form callForm, rule Rule) bool {
	for _, raw := range rule.Owners {
		expected := m.ownerKey(raw)
		if expected == "*" {
			return true
		}
		if m.distinctPackages(form.path, raw) {
			continue
		}
		for _, owner := range form.owners {
			if m.semantics.OwnerHierarchy && m.isType(owner, expected, rule.ExactOwner) {
				return true
			}
			if !m.semantics.OwnerHierarchy && m.isType(owner, expected, true) {
				return true
			}
		}

		// Python tracks a value produced by a function under that function's qualified name.
		for _, result := range m.results[expected] {
			for _, owner := range form.owners {
				if m.isType(owner, result, false) {
					return true
				}
			}
		}
	}
	return false
}

func arity(member Member) (int, int) {
	if len(member.ParameterDetails) != len(member.Parameters) {
		return len(member.Parameters), len(member.Parameters)
	}
	required := 0
	for _, detail := range member.ParameterDetails {
		if !detail.Optional {
			required++
		}
	}
	return required, len(member.Parameters)
}

func accepts(member Member, count int) bool {
	// A positional call can omit optional keywords, but cannot supply required ones.
	for index, detail := range member.ParameterDetails {
		if detail.KeywordOnly && (!detail.Optional || count > index && !member.Variadic) {
			return false
		}
	}
	required, total := arity(member)
	return count >= required && (member.Variadic || count <= total)
}

func (m *matcher) signature(member Member, forms []callForm, rule Rule) string {
	// Establish name and receiver compatibility before checking arguments.
	matched := false
	for _, form := range forms {
		if (slices.Contains(rule.Names, "*") || slices.Contains(rule.Names, form.name)) && m.ownerMatches(form, rule) {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	if rule.ArgumentMode == "any" {
		return "compatible"
	}
	if m.semantics.ArityOnly {
		if !accepts(member, len(rule.Parameters)) {
			return ""
		}
		if rule.NamedParameters || slices.ContainsFunc(rule.Parameters, func(p Parameter) bool { return p.Type != "*" }) {
			return "review"
		}
		return "compatible"
	}
	if member.VariadicKeywords && len(member.Parameters) == 0 && len(rule.Parameters) == 0 {
		return "review"
	}
	if rule.NamedParameters {
		if !m.semantics.NamedBinding {
			return "review"
		}
		return m.bindNamed(member, rule)
	}
	if m.semantics.FieldConstructors && member.Kind == "constructor" && len(rule.Parameters) > 0 {
		return m.fields(member, rule)
	}
	if !accepts(member, len(rule.Parameters)) {
		return ""
	}
	result := "compatible"
	for index, parameter := range rule.Parameters {
		if index >= len(member.Parameters) || index < len(member.ParameterDetails) && member.ParameterDetails[index].KeywordOnly {
			continue
		}
		switch m.parameter(member.Parameters[index], parameter) {
		case "":
			return ""
		case "review":
			result = "review"
		}
	}
	return result
}

// bindNamed mirrors detector argument binders: keywords bind by name, others by position.
func (m *matcher) bindNamed(member Member, rule Rule) string {
	required := 0
	for _, parameter := range rule.Parameters {
		if parameter.Name == nil || !parameter.Optional {
			required++
		}
	}
	if m.semantics.NamedArity {
		memberRequired, memberTotal := arity(member)
		low, high := max(required, memberRequired), len(rule.Parameters)
		if !member.Variadic {
			high = min(high, memberTotal)
		}
		if low > high {
			return ""
		}
	}
	details := member.ParameterDetails
	if len(details) != len(member.Parameters) {
		details = make([]ParameterDetail, len(member.Parameters))
	}
	used := map[int]bool{}
	result := "compatible"
	for index, parameter := range rule.Parameters {
		slot := -1
		if parameter.Name != nil {
			for position, detail := range details {
				if detail.Name == *parameter.Name {
					slot = position
					break
				}
			}
			// **kwargs proves that the call accepts keywords, not which ones
			// the implementation handles. Never bind these to a positional slot.
			if slot < 0 && member.VariadicKeywords {
				result = "review"
				continue
			}
		}
		if slot < 0 && index < len(details) && !details[index].KeywordOnly {
			slot = index
		}
		mandatory := parameter.Name == nil || !parameter.Optional
		status := ""
		if slot >= 0 && !used[slot] {
			status = m.parameter(member.Parameters[slot], parameter)
		}

		// Arguments past the declared list bind to a params array or variadic tail.
		if slot < 0 && member.Variadic && index >= len(details) && len(member.Parameters) > 0 {
			last := member.Parameters[len(member.Parameters)-1]
			status = m.parameter(strings.TrimSuffix(last, "[]"), parameter)
			if status == "" {
				status = m.parameter(last, parameter)
			}
			if status != "" {
				if status == "review" && mandatory {
					result = "review"
				}
				continue
			}
		}

		// Optional parameters never block detection: binders skip them when absent or mistyped.
		if !mandatory {
			if status == "compatible" {
				used[slot] = true
			}
			continue
		}
		if status == "" {
			return ""
		}
		used[slot] = true
		if status == "review" {
			result = "review"
		}
	}
	return result
}

// fields mirrors Go composite literals, which match when they set any named rule field.
func (m *matcher) fields(member Member, rule Rule) string {
	for _, parameter := range rule.Parameters {
		if parameter.Type == "*" {
			return "compatible"
		}
		for _, detail := range member.ParameterDetails {
			if detail.Name == parameter.Type {
				return "compatible"
			}
		}
	}
	return ""
}

// resolved reports whether a rule owner names something in the inventory.
func (m *matcher) resolved(owner string, symbols map[string]bool) bool {
	if m.semantics.GlobalOwner != "" {
		return owner == "*" || owner == m.semantics.GlobalOwner
	}
	owner = m.ownerKey(owner)
	if owner == "*" || symbols[owner] || len(m.results[owner]) > 0 {
		return true
	}
	if _, ok := m.hierarchy[m.resolve(owner)]; ok {
		return true
	}
	if prefix, ok := m.wildcard(owner); ok {
		for name := range m.hierarchy {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		}
	}
	return false
}

func Signature(member Member) string {
	parameters := member.Parameters
	// Overloads may have the same types but accept different keyword names.
	hasKeywords := slices.ContainsFunc(member.ParameterDetails, func(p ParameterDetail) bool { return p.KeywordOnly })
	if hasKeywords && len(member.ParameterDetails) == len(parameters) {
		parameters = slices.Clone(parameters)
		for index, detail := range member.ParameterDetails {
			if detail.KeywordOnly && detail.Name != "" {
				parameters[index] = detail.Name + ": " + parameters[index]
			}
		}
	}
	if member.VariadicKeywords {
		parameters = append(slices.Clip(parameters), "**kwargs")
	}
	if member.Variadic && len(member.Headers) > 0 {
		parameters = append(slices.Clip(parameters), "...")
	}
	return member.Owner + "#" + member.Name + "(" + strings.Join(parameters, ", ") + ")"
}

// Unmatched lists inventory members without rule evidence, for scope review without rules.
func Unmatched(inventory Inventory) []MatchedMember {
	return Compare(inventory, Selection{})
}

type visit struct {
	Rule   string
	Scope  []string
	Path   []Edge
	Review bool
}

func Compare(inventory Inventory, selection Selection) []MatchedMember {
	// Deduplicate reflection entries without losing first-seen candidate order.
	members := []MatchedMember{}
	positions := map[string]int{}
	for _, member := range inventory.Members {
		key := Signature(member)
		entry := MatchedMember{Member: member, Signature: key, Matches: []Match{}, Status: "missing", Verification: "untested"}
		if member.Exclusion != "" {
			entry.Status = "excluded"
		}
		if position, ok := positions[key]; ok {
			members[position] = entry
		} else {
			positions[key] = len(members)
			members = append(members, entry)
		}
	}
	m := newMatcher(inventory)
	forms := make([][]callForm, len(members))
	byName := map[string][]int{}
	all := []int{}
	for index, member := range members {
		forms[index] = m.callForms(member.Member)
		names := map[string]bool{}
		for _, form := range forms[index] {
			if !names[form.name] {
				names[form.name] = true
				byName[form.name] = append(byName[form.name], index)
			}
		}
		all = append(all, index)
	}

	// Each traversal carries the receiver scope and a witness path from its root.
	rules := map[string]Rule{}
	for _, rule := range selection.Rules {
		rules[rule.ID] = rule
	}
	if m.semantics.ModuleFactoryArguments {
		m.factories = m.factoryResults(inventory, rules)
	}
	pending := []visit{}
	for _, root := range selection.Roots {
		pending = append(pending, visit{Rule: root, Path: []Edge{}})
	}
	visited := map[string]bool{}
	for cursor := 0; cursor < len(pending); cursor++ {
		current := pending[cursor]
		state, _ := json.Marshal(struct {
			Rule   string
			Scope  []string
			Review bool
		}{current.Rule, current.Scope, current.Review})
		if visited[string(state)] {
			continue
		}
		visited[string(state)] = true
		rule := rules[current.Rule]
		candidates := all
		if !slices.Contains(rule.Names, "*") {
			seen := map[int]bool{}
			candidates = []int{}
			for _, name := range rule.Names {
				for _, index := range byName[name] {
					if !seen[index] {
						seen[index] = true
						candidates = append(candidates, index)
					}
				}
			}
			sort.Ints(candidates)
		}

		// Preserve first-match group order so uncertain branches retain stable witnesses.
		scopes := map[bool]map[string]bool{}
		groups := []bool{}
		for _, index := range candidates {
			member := &members[index]
			if current.Scope != nil && !m.inScope(member.Owner, current.Scope) {
				continue
			}
			compatibility := m.signature(member.Member, forms[index], rule)
			if compatibility == "" || member.Status == "excluded" {
				continue
			}
			needsReview := compatibility == "review" || current.Review
			if scopes[needsReview] == nil {
				scopes[needsReview] = map[string]bool{}
				groups = append(groups, needsReview)
			}
			for _, receiver := range m.receivers(member.Member) {
				scopes[needsReview][receiver] = true
			}
			status := "direct"
			if len(current.Path) > 0 {
				status = "contextual"
			}
			if needsReview {
				status = "review"
			}
			member.Matches = append(member.Matches, Match{Rule: rule.ID, Status: status, Path: current.Path})
		}

		// Receiver edges retain matched receivers; parameter edges switch receiver types.
		for _, needsReview := range groups {
			var receiverScope []string
			if m.semantics.ReceiverScope != "" {
				receiverScope = sortedKeys(scopes[needsReview])
			}
			for _, child := range rule.Children {
				path := append(append([]Edge{}, current.Path...), Edge{Rule: rule.ID, Via: "receiver"})
				pending = append(pending, visit{Rule: child, Scope: receiverScope, Path: path, Review: needsReview})
			}
			for index, parameter := range rule.Parameters {
				if len(parameter.Children) == 0 {
					continue
				}
				var scope []string
				if m.semantics.ParameterScope {
					scope = []string{}
					expected := m.normalize(parameter.Type)
					for owner := range inventory.Hierarchy {
						if m.isType(m.normalize(owner), expected, parameter.Exact) {
							scope = append(scope, owner)
						}
					}
					sort.Strings(scope)
				}
				for _, child := range parameter.Children {
					position := index
					path := append(append([]Edge{}, current.Path...), Edge{Rule: rule.ID, Via: "parameter", Index: &position})
					pending = append(pending, visit{Rule: child, Scope: scope, Path: path, Review: needsReview})
				}
			}
		}
	}

	// Prefer direct declarations while keeping contextual and uncertain evidence attached.
	priority := map[string]int{"direct": 0, "contextual": 1, "review": 2, "missing": 3}
	for index := range members {
		for _, match := range members[index].Matches {
			if priority[match.Status] < priority[members[index].Status] {
				members[index].Status = match.Status
			}
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Signature < members[j].Signature })
	return members
}

// receivers lists the types on which follow-up calls of a matched member can occur.
func (m *matcher) receivers(member Member) []string {
	if m.semantics.ReceiverScope != "result" || member.Kind == "constructor" {
		return []string{member.Owner}
	}
	return Alternatives(member.ReturnType)
}

// inScope accepts an owner in a receiver scope. A factory's declared result admits
// subtypes, since Aes.Create returns an AesCng or another implementation at runtime.
func (m *matcher) inScope(owner string, scope []string) bool {
	if slices.Contains(scope, owner) {
		return true
	}
	if m.semantics.ReceiverScope != "result" {
		return false
	}
	for _, receiver := range scope {
		if IsType(m.normalize(owner), m.normalize(receiver), m.hierarchy, false) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

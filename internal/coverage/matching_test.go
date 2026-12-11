package coverage

import (
	"reflect"
	"testing"
)

func constructor(owner string, parameters ...string) Member {
	return Member{Owner: owner, DeclaredBy: owner, Name: "<init>", Parameters: append([]string{}, parameters...), Kind: "constructor"}
}

func method(owner, name string, parameters ...string) Member {
	member := constructor(owner, parameters...)
	member.Name, member.Kind = name, "method"
	return member
}

func declaration(id, owner, name string, parameters ...string) Rule {
	rule := Rule{ID: id, Owners: []string{owner}, Names: []string{name}, ArgumentMode: "ordered", Parameters: []Parameter{}, Children: []string{}}
	for _, parameter := range parameters {
		rule.Parameters = append(rule.Parameters, Parameter{Type: parameter, Children: []string{}})
	}
	return rule
}

func TestDependencyMatching(t *testing.T) {
	root := declaration("root", "Cipher", "<init>")
	child := declaration("child", "*", "init")
	tests := []struct {
		name      string
		members   []Member
		rules     []Rule
		hierarchy map[string][]string
		want      []string
	}{
		{"ordered zero arguments", []Member{constructor("Cipher"), constructor("Cipher", "int")}, []Rule{root}, nil, []string{"direct", "missing"}},
		{"any arguments", []Member{constructor("Cipher"), constructor("Cipher", "int")}, []Rule{withRule(root, func(r *Rule) { r.ArgumentMode = "any" })}, nil, []string{"direct", "direct"}},
		{"inherited owner", []Member{constructor("Child")}, []Rule{root}, map[string][]string{"Child": {"Cipher"}}, []string{"direct"}},
		{"exact owner", []Member{constructor("Child")}, []Rule{withRule(root, func(r *Rule) { r.ExactOwner = true })}, map[string][]string{"Child": {"Cipher"}}, []string{"missing"}},
		{"scoped receiver dependency", []Member{constructor("Cipher"), method("Cipher", "init"), method("Unrelated", "init")}, []Rule{withRule(root, func(r *Rule) { r.Children = []string{"child"} }), child}, nil, []string{"direct", "contextual", "missing"}},
		{"missing parent", []Member{method("Cipher", "init")}, []Rule{withRule(root, func(r *Rule) { r.Children = []string{"child"} }), child}, nil, []string{"missing"}},
		{"parameter changes receiver", []Member{constructor("Cipher", "Parameters"), constructor("Parameters"), constructor("Unrelated")}, []Rule{withRule(declaration("root", "Cipher", "<init>", "Parameters"), func(r *Rule) { r.Parameters[0].Children = []string{"child"} }), declaration("child", "*", "<init>")}, nil, []string{"direct", "contextual", "missing"}},
		{"narrow parameter propagates review", []Member{constructor("Cipher", "Base"), method("Cipher", "init")}, []Rule{withRule(declaration("root", "Cipher", "<init>", "Specific"), func(r *Rule) { r.Children = []string{"child"} }), child}, map[string][]string{"Specific": {"Base"}}, []string{"review", "review"}},
		{"named binding needs review", []Member{constructor("Cipher")}, []Rule{withRule(root, func(r *Rule) { r.NamedParameters = true })}, nil, []string{"review"}},
		{"abstract constructor excluded", []Member{withMember(constructor("Cipher"), func(m *Member) { m.Exclusion = "Abstract type" })}, []Rule{root}, nil, []string{"excluded"}},
		{"exact parameter mismatch needs review", []Member{constructor("Cipher", "Base")}, []Rule{withRule(declaration("root", "Cipher", "<init>", "Specific"), func(r *Rule) { r.Parameters[0].Exact = true })}, map[string][]string{"Specific": {"Base"}}, []string{"review"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hierarchy := map[string][]string{}
			for _, member := range test.members {
				hierarchy[member.Owner] = []string{}
			}
			for name, parents := range test.hierarchy {
				hierarchy[name] = parents
			}
			result := Compare(Inventory{Members: test.members, Hierarchy: hierarchy}, Selection{Roots: []string{"root"}, Rules: test.rules})
			statuses := []string{}
			for _, member := range result {
				statuses = append(statuses, member.Status)
			}
			if !reflect.DeepEqual(statuses, test.want) {
				t.Fatalf("got %v, want %v", statuses, test.want)
			}
			if test.name == "scoped receiver dependency" && !reflect.DeepEqual(result[1].Matches[0].Path, []Edge{{Rule: "root", Via: "receiver"}}) {
				t.Fatalf("incorrect witness path: %+v", result[1].Matches)
			}
		})
	}
}

func withRule(rule Rule, change func(*Rule)) Rule           { change(&rule); return rule }
func withMember(member Member, change func(*Member)) Member { change(&member); return member }

func TestCyclesAndDuplicateSignatures(t *testing.T) {
	root, child := declaration("root", "Cipher", "<init>"), declaration("child", "Cipher", "<init>")
	root.Children, child.Children = []string{"child"}, []string{"root"}
	result := Compare(Inventory{Members: []Member{constructor("Cipher"), constructor("Cipher")}}, Selection{Rules: []Rule{root, child}, Roots: []string{"root", "child"}})
	if len(result) != 1 || result[0].Status != "direct" || len(result[0].Matches) > 8 {
		t.Fatalf("cycle duplicated declarations: %+v", result)
	}
	if Summarize(result)["eligible"] != 1 {
		t.Fatal("duplicate member entered denominator")
	}
}

func TestTypesAndEmptySummary(t *testing.T) {
	hierarchy := map[string][]string{"Child": {"Base"}, "Cycle": {"Cycle"}}
	if !IsType("Child[]", "Base[]", hierarchy, false) || IsType("Child[]", "Base[]", hierarchy, true) || IsType("int[]", "long[]", hierarchy, false) || IsType("Cycle", "Absent", hierarchy, false) {
		t.Fatal("incorrect array, exact, or cyclic ancestry result")
	}
	if value := Summarize(nil)["declarationPercent"].(*float64); value != nil {
		t.Fatal("empty denominator must return null")
	}
}

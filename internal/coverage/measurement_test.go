package coverage

import (
	"reflect"
	"testing"
)

func fixtureProfile() Profile {
	return Profile{SchemaVersion: 1, Name: "Fixture", Library: "example", Language: "java",
		Packages: []Namespace{{Name: "lib.digests"}}, Families: map[string][]string{"Digest": {"Digest"}},
		FactoryMethods: []FactoryMethod{{Name: "newInstance"}}, SupportingContracts: []string{"Parameters"},
		ExplicitTypes: map[string]ExplicitType{}, ExcludedTypes: map[string]Exclusion{}, Notes: []string{},
	}
}

func fixtureInventory(members []MatchedMember) Inventory {
	owners := map[string]bool{}
	for _, member := range members {
		owners[member.Owner] = true
	}
	result := Inventory{NamespaceSeparator: ".", Hierarchy: map[string][]string{}}
	for _, owner := range sortedKeys(owners) {
		namespace := "lib.digests"
		if owner == "lib.digests.nested.Xof" {
			namespace = "lib.digests.nested"
		}
		if owner == "lib.digeststuff.Other" {
			namespace = "lib.digeststuff"
		}
		result.Types = append(result.Types, Type{Name: owner, Namespace: namespace})
		result.Hierarchy[owner] = []string{"Digest"}
	}
	return result
}

func scored(member Member, status string) MatchedMember {
	return MatchedMember{Member: member, Signature: Signature(member), Status: status, Matches: []Match{}, Verification: "untested"}
}

func TestAlgorithmScoring(t *testing.T) {
	owner := "lib.digests.SHA256"
	factory := withMember(method(owner, "newInstance"), func(m *Member) { m.Static, m.ReturnType = true, owner })
	tests := []struct {
		name        string
		entries     []MatchedMember
		status      string
		entryCount  int
		recognition float64
	}{
		{"overloads count once and lifecycle omitted", []MatchedMember{scored(constructor(owner), "direct"), scored(constructor(owner, "int"), "direct"), scored(method(owner, "update"), "missing"), scored(method(owner, "reset"), "missing")}, "complete", 2, 100},
		{"missing factory leaves partial gap", []MatchedMember{scored(constructor(owner), "direct"), scored(factory, "missing")}, "partial", 2, 100},
		{"operation cannot replace creation", []MatchedMember{scored(constructor(owner), "missing"), scored(method(owner, "update"), "direct")}, "missing", 1, 0},
		{"uncertain creation", []MatchedMember{scored(constructor(owner), "review")}, "review", 1, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := MeasureAlgorithms(fixtureInventory(test.entries), test.entries, fixtureProfile())
			if result.Summary.Eligible != 1 || *result.Summary.RecognitionPercent != test.recognition || result.Types[0].Status != test.status || result.Types[0].TotalEntryPoints != test.entryCount {
				t.Fatalf("unexpected result: %+v", result)
			}
		})
	}
}

func TestPackageBoundaries(t *testing.T) {
	entries := []MatchedMember{scored(constructor("lib.digests.SHA256"), "direct"), scored(constructor("lib.digests.nested.Xof"), "direct"), scored(constructor("lib.digeststuff.Other"), "direct")}
	profile := fixtureProfile()
	if got := MeasureAlgorithms(fixtureInventory(entries), entries, profile).Summary.Eligible; got != 1 {
		t.Fatalf("exact scope includes %d types", got)
	}
	profile.Packages[0].Recursive = true
	if got := MeasureAlgorithms(fixtureInventory(entries), entries, profile).Summary.Eligible; got != 2 {
		t.Fatalf("recursive scope includes %d types", got)
	}
	if !MatchesNamespace("crypto/hash/sha", Namespace{Name: "crypto/hash", Recursive: true}, "/") || MatchesNamespace("crypto/hashes", Namespace{Name: "crypto/hash", Recursive: true}, "/") {
		t.Fatal("ecosystem namespace boundaries are incorrect")
	}
}

func TestStaticAPIAndBuilders(t *testing.T) {
	profile := fixtureProfile()
	profile.ExplicitTypes["lib.digests.SCrypt"] = ExplicitType{Family: "Password hashing", Methods: []Method{{Name: "generate"}}, Reason: "Static API"}
	static := withMember(method("lib.digests.SCrypt", "generate"), func(m *Member) { m.Static, m.ReturnType = true, "byte[]" })
	entries := []MatchedMember{scored(static, "missing")}
	if got := MeasureAlgorithms(fixtureInventory(entries), entries, profile).Summary.Missing; got != 1 {
		t.Fatal("explicit static API was omitted")
	}

	// Both builders supply evidence while the implementation enters the denominator once.
	profile.ExplicitTypes["lib.digests.Processor"] = ExplicitType{Family: "Key agreement", CreationTypes: []string{"lib.digests.BuilderA", "lib.digests.BuilderB"}, Reason: "Party builders"}
	profile.ExcludedTypes = map[string]Exclusion{"lib.digests.BuilderA": {Reason: "Counted under Processor"}, "lib.digests.BuilderB": {Reason: "Counted under Processor"}}
	entries = []MatchedMember{scored(method("lib.digests.Processor", "process"), "missing"), scored(constructor("lib.digests.BuilderA"), "missing"), scored(constructor("lib.digests.BuilderB"), "direct")}
	result := MeasureAlgorithms(fixtureInventory(entries), entries, profile)
	if result.Summary.Eligible != 1 || result.Types[0].Status != "partial" || result.Types[0].MatchedEntryPoints != 1 || result.Types[0].TotalEntryPoints != 2 {
		t.Fatalf("incorrect builder weighting: %+v", result)
	}
}

func TestUnclassifiedAndExcludedAudit(t *testing.T) {
	entries := []MatchedMember{scored(constructor("lib.digests.Helper"), "missing"), scored(constructor("lib.digests.NewAlgorithm"), "missing"), scored(constructor("lib.digests.Params"), "missing")}
	inventory, profile := fixtureInventory(entries), fixtureProfile()
	inventory.Hierarchy = map[string][]string{"lib.digests.Helper": {}, "lib.digests.NewAlgorithm": {}, "lib.digests.Params": {"Parameters"}}
	profile.ExcludedTypes["lib.digests.Helper"] = Exclusion{Reason: "Encoding helper"}
	result := MeasureAlgorithms(inventory, entries, profile)
	if result.Summary.Eligible != 0 || result.Summary.RecognitionPercent != nil || !result.Provisional || result.Unclassified != 1 {
		t.Fatalf("unknown types must remain visible: %+v", result)
	}
	statuses := []string{}
	for _, entry := range result.Selection {
		statuses = append(statuses, entry.Status)
	}
	if !reflect.DeepEqual(statuses, []string{"excluded", "unclassified", "excluded"}) {
		t.Fatalf("unexpected decisions: %v", statuses)
	}
}

func TestReportGapsContainCreationAPIs(t *testing.T) {
	a, b := "lib.digests.A", "lib.digests.B"
	members := []Member{constructor(a), withMember(method(a, "newInstance"), func(m *Member) { m.Static, m.ReturnType = true, a }), method(a, "reset"), constructor(b)}
	scoredMembers := []MatchedMember{}
	for _, member := range members {
		scoredMembers = append(scoredMembers, scored(member, "missing"))
	}
	inventory := fixtureInventory(scoredMembers)
	inventory.Members = members
	inventory.Symbols = []string{a, b}
	report := BuildReport(inventory, Selection{Rules: []Rule{declaration("root", a, "<init>")}, Roots: []string{"root"}}, fixtureProfile(), nil)
	if *report.CoveragePercent != 50 || len(report.Gaps.Missing) != 1 || report.Gaps.Missing[0].Name != b || len(report.Gaps.Partial) != 1 || report.Gaps.Partial[0].Name != a {
		t.Fatalf("incorrect algorithm gaps: %+v", report.Gaps)
	}
	if entries := report.Gaps.Partial[0].EntryPoints; len(entries) != 1 || entries[0].Name != "newInstance" {
		t.Fatalf("lifecycle calls entered gaps: %+v", entries)
	}
}

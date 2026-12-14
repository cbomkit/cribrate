package coverage

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	ordered := []string{"1.0-rc1", "1.0", "1.0.0.post1", "1.2", "1.10", "1.85.2", "2", "v2.0.1"}
	for index := 1; index < len(ordered); index++ {
		if order, err := CompareVersions(ordered[index-1], ordered[index]); err != nil || order != -1 {
			t.Fatalf("%s < %s: got %d, %v", ordered[index-1], ordered[index], order, err)
		}
	}
	for _, pair := range [][2]string{{"1.81", "1.81.0"}, {"v0.45.0", "0.45"}, {"go1.24", "1.24.0"}, {"1.0+build", "1.0"}, {"01.08", "1.8"}} {
		if order, err := CompareVersions(pair[0], pair[1]); err != nil || order != 0 {
			t.Fatalf("%s == %s: got %d, %v", pair[0], pair[1], order, err)
		}
	}
	if _, err := CompareVersions("latest", "1.0"); err == nil {
		t.Fatal("non-numeric version accepted")
	}
}

func TestBounds(t *testing.T) {
	order := versionOrder{}
	bounds := Bounds{Since: "1.84", Until: "1.86"}
	for version, want := range map[string]bool{"1.83": false, "1.84": true, "1.84.0": true, "1.85.2": true, "1.86": false, "1.86-rc1": true} {
		if got, err := order.includes(bounds, version); err != nil || got != want {
			t.Fatalf("%s: got %v, %v", version, got, err)
		}
	}
	if err := order.validate(Bounds{Since: "2.0", Until: "1.0"}, "x"); err == nil || !strings.Contains(err.Error(), "must precede") {
		t.Fatalf("inverted bounds accepted: %v", err)
	}
	if err := order.validate(Bounds{Since: "next"}, "x"); err == nil {
		t.Fatal("malformed bound accepted")
	}
}

func TestOpenSSLPatchOrdering(t *testing.T) {
	profile := Profile{
		Language: "cpp", Library: "openssl",
		ReviewedVersions: []string{"1.1.1w", "1.1.0l", "1.1.1", "1.1.0"},
		Packages:         []Namespace{{Name: "include/openssl/evp.h", Bounds: Bounds{Since: "1.1.1", Until: "1.1.1w"}}},
	}
	if err := ValidateProfile(profile); err != nil {
		t.Fatal(err)
	}
	review := profile.Review("1.1.1a")
	if review.Reviewed || review.Nearest != "1.1.1" || !reflect.DeepEqual(review.ReviewedVersions, []string{"1.1.0", "1.1.0l", "1.1.1", "1.1.1w"}) {
		t.Fatalf("patch review: %+v", review)
	}
	bounds := &profile.Packages[0].Bounds
	tag := LibraryTag{Library: &profile.Library, Since: &bounds.Since, Until: &bounds.Until}
	set := "Digest"
	manifest := Manifest{
		Language: "cpp", Roots: []string{"digest"},
		RuleSets: []RuleSet{{ID: set, Versions: &tag}},
		Rules:    []Rule{{ID: "digest", DeclaringRuleSet: &set}},
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]int{"1.1.0l": 0, "1.1.1": 1, "1.1.1a": 1, "1.1.1v": 1, "1.1.1w": 0, "3.0.0": 0} {
		selected, err := SelectRules(manifest, "openssl", v)
		if err != nil || selected.SelectedRules != want || len(profile.ForVersion(v).Packages) != want {
			t.Fatalf("%s: expected %d rule and profile decisions, got %+v and %v: %v", v, want, selected, profile.ForVersion(v).Packages, err)
		}
	}
	bounds.Since, bounds.Until = "1.1.1a", "1.1.1"
	if ValidateProfile(profile) == nil || validateManifest(manifest) == nil {
		t.Fatal("inverted patch range accepted")
	}
	// A bare letter remains a pre-release for other libraries and languages.
	for _, other := range []Profile{{Language: "cpp", Library: "other"}, {Language: "python", Library: "openssl"}} {
		other.Packages = profile.Packages
		if err := ValidateProfile(other); err != nil || len(other.ForVersion("1.1.1a").Packages) != 1 {
			t.Fatalf("OpenSSL ordering leaked into %s/%s: %v", other.Language, other.Library, err)
		}
	}
}

func TestBoundedDecisionsJSON(t *testing.T) {
	// Unbounded decisions keep their compact string form; bounded ones use objects.
	input := `{"excludedTypes": {"a.Helper": "Helper", "a.Old": {"reason": "Removed", "until": "1.84"}},
		"factoryMethods": ["getInstance", {"name": "create", "since": "2.0"}],
		"explicitTypes": {"a.Hash": {"family": "Digest", "reason": "Hash", "methods": ["digest", {"name": "digestOnce", "since": "1.84"}]}}}`
	var profile Profile
	if err := json.Unmarshal([]byte(input), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.ExcludedTypes["a.Old"].Until != "1.84" || profile.ExcludedTypes["a.Helper"].Reason != "Helper" || profile.FactoryMethods[1].Since != "2.0" || profile.ExplicitTypes["a.Hash"].Methods[1].Since != "1.84" {
		t.Fatalf("decoded %+v", profile)
	}
	data, err := json.Marshal(struct {
		ExcludedTypes  map[string]Exclusion `json:"excludedTypes"`
		FactoryMethods []FactoryMethod      `json:"factoryMethods"`
		Methods        []Method             `json:"methods"`
	}{profile.ExcludedTypes, profile.FactoryMethods, profile.ExplicitTypes["a.Hash"].Methods})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"excludedTypes":{"a.Helper":"Helper","a.Old":{"reason":"Removed","until":"1.84"}},"factoryMethods":["getInstance",{"name":"create","since":"2.0"}],"methods":["digest",{"name":"digestOnce","since":"1.84"}]}`
	if string(data) != want {
		t.Fatalf("encoded %s", data)
	}
}

func versionedProfile() Profile {
	profile := fixtureProfile()
	profile.ReviewedVersions = []string{"1.84", "1.81", "2.0"}
	profile.Packages = []Namespace{{Name: "lib.digests"}, {Name: "lib.pqc", Bounds: Bounds{Since: "1.84"}}}
	profile.ExplicitTypes = map[string]ExplicitType{
		"lib.digests.New":    {Family: "Digest", Reason: "Added", Bounds: Bounds{Since: "1.84"}},
		"lib.digests.SHA256": {Family: "Digest", Reason: "Hash", Methods: []Method{{Name: "digest"}, {Name: "digestOnce", Bounds: Bounds{Since: "1.84"}}}},
	}
	profile.ExcludedTypes = map[string]Exclusion{"lib.digests.Old": {Reason: "Removed", Bounds: Bounds{Until: "1.84"}}, "lib.digests.Helper": {Reason: "Helper"}}
	profile.FactoryMethods = []FactoryMethod{{Name: "newInstance"}, {Name: "create", Bounds: Bounds{Since: "2.0"}}}
	return profile
}

func TestProfileForVersion(t *testing.T) {
	profile := versionedProfile()
	early, late := profile.ForVersion("1.81"), profile.ForVersion("1.85")
	if len(early.Packages) != 1 || len(late.Packages) != 2 {
		t.Fatalf("packages: %v / %v", early.Packages, late.Packages)
	}
	if _, ok := early.ExplicitTypes["lib.digests.New"]; ok {
		t.Fatal("future selection applied to an earlier release")
	}
	if _, ok := late.ExcludedTypes["lib.digests.Old"]; ok {
		t.Fatal("past exclusion applied to a later release")
	}
	if _, ok := late.ExcludedTypes["lib.digests.Helper"]; !ok {
		t.Fatal("unbounded exclusion dropped")
	}
	if !reflect.DeepEqual(late.factoryNames(), []string{"newInstance"}) || !reflect.DeepEqual(profile.ForVersion("2.1").factoryNames(), []string{"newInstance", "create"}) {
		t.Fatal("bounded factory methods")
	}
	if got := early.ExplicitTypes["lib.digests.SHA256"].MethodNames(); !reflect.DeepEqual(got, []string{"digest"}) {
		t.Fatalf("methods before their release: %v", got)
	}
	if got := late.ExplicitTypes["lib.digests.SHA256"].MethodNames(); !reflect.DeepEqual(got, []string{"digest", "digestOnce"}) {
		t.Fatalf("methods from their release: %v", got)
	}
	if len(profile.ExplicitTypes) != 2 || len(profile.Packages) != 2 || len(profile.ExplicitTypes["lib.digests.SHA256"].Methods) != 2 {
		t.Fatal("resolution mutated the profile")
	}
	if err := ValidateProfile(profile); err != nil {
		t.Fatal(err)
	}
	profile.ExcludedTypes["lib.digests.Bad"] = Exclusion{Reason: "x", Bounds: Bounds{Since: "1.9", Until: "1.2"}}
	if err := ValidateProfile(profile); err == nil || !strings.Contains(err.Error(), "lib.digests.Bad") {
		t.Fatalf("inverted bounds accepted: %v", err)
	}
	delete(profile.ExcludedTypes, "lib.digests.Bad")
	profile.ExplicitTypes["lib.digests.SHA256"] = ExplicitType{Family: "Digest", Reason: "Hash", Methods: []Method{{Name: "digest", Bounds: Bounds{Since: "2.0", Until: "1.84"}}}}
	if err := ValidateProfile(profile); err == nil || !strings.Contains(err.Error(), "method digest") {
		t.Fatalf("inverted method bounds accepted: %v", err)
	}
}

func TestProfileReview(t *testing.T) {
	profile := versionedProfile()
	tests := []struct {
		version, nearest string
		reviewed         bool
	}{
		{"1.84.0", "1.84", true}, {"1.82", "1.81", false}, {"1.80", "1.81", false}, {"3.0", "2.0", false},
	}
	for _, test := range tests {
		review := profile.Review(test.version)
		if review.Reviewed != test.reviewed || review.Nearest != test.nearest {
			t.Fatalf("%s: %+v", test.version, review)
		}
	}
	if review := profile.Review("1.82"); !reflect.DeepEqual(review.ReviewedVersions, []string{"1.81", "1.84", "2.0"}) {
		t.Fatalf("reviewed versions not ordered: %v", review.ReviewedVersions)
	}
	if review := (Profile{}).Review("1.0"); review.Reviewed || review.Nearest != "" {
		t.Fatalf("profile without reviews: %+v", review)
	}
}

func TestDetectDrift(t *testing.T) {
	// The release adds an unclassified type and drops a selected and an excluded type.
	inventory := fixtureInventory([]MatchedMember{scored(constructor("lib.digests.SHA256"), "direct"), scored(constructor("lib.digests.Unknown"), "missing")})
	inventory.Hierarchy["lib.digests.Unknown"] = []string{}
	inventory.Hierarchy["Digest"] = []string{}
	inventory.Members = []Member{constructor("lib.digests.SHA256"), constructor("lib.digests.Unknown"), method("lib.digests.SHA256", "update")}
	profile := fixtureProfile()
	profile.Packages = append(profile.Packages, Namespace{Name: "lib.gone"})
	profile.ExplicitTypes = map[string]ExplicitType{
		"lib.digests.SHA256":  {Family: "Digest", Reason: "Hash", Methods: []Method{{Name: "digestOnce"}}},
		"lib.digests.Removed": {Family: "Digest", Reason: "Removed later"},
	}
	profile.ExcludedTypes = map[string]Exclusion{"lib.digests.Dropped": {Reason: "Helper"}}
	profile.Families["Absent"] = []string{"lib.AbsentContract"}
	result := MeasureAlgorithms(inventory, Unmatched(inventory), profile)
	drift := result.Drift
	want := Drift{
		Unclassified: []string{"lib.digests.Unknown"}, AbsentExplicitTypes: []string{"lib.digests.Removed"}, AbsentExcludedTypes: []string{"lib.digests.Dropped"},
		EmptyPackages: []string{"lib.gone"}, UnusedFactoryMethods: []string{"newInstance"}, UnmatchedContracts: []string{"Parameters", "lib.AbsentContract"},
		MissingMethods: map[string][]string{"lib.digests.SHA256": {"digestOnce"}}, Count: 8,
	}
	if !reflect.DeepEqual(drift, want) {
		t.Fatalf("got %+v\nwant %+v", drift, want)
	}

	// Explicit selection does not depend on contracts, so absent contracts are not drift.
	profile.TypeSelection = "explicit"
	if drift := MeasureAlgorithms(inventory, Unmatched(inventory), profile).Drift; len(drift.UnmatchedContracts) != 0 {
		t.Fatalf("explicit profile reported contracts: %v", drift.UnmatchedContracts)
	}
}

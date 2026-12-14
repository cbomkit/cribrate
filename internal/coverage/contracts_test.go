package coverage

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func fixtureDocument(t *testing.T, kind string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", kind+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func validateFixture(document map[string]any, kind string) error {
	data, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return Validate(data, kind)
}

func TestManifestContract(t *testing.T) {
	tests := []struct {
		name          string
		change        func(map[string]any)
		errorContains string
	}{
		{"valid", func(d map[string]any) {}, ""},
		{"empty cpp owners", func(d map[string]any) {
			d["language"] = "cpp"
			d["rules"].([]any)[0].(map[string]any)["owners"] = []string{}
		}, ""},
		{"empty java owners", func(d map[string]any) {
			d["rules"].([]any)[0].(map[string]any)["owners"] = []string{}
		}, "rule-manifest"},
		{"unknown reference", func(d map[string]any) { d["roots"] = []string{"absent"} }, "unknown rule references"},
		{"duplicate rule", func(d map[string]any) { rules := d["rules"].([]any); d["rules"] = append(rules, rules[0]) }, "duplicate rule IDs"},
		{"duplicate set", func(d map[string]any) { sets := d["ruleSets"].([]any); d["ruleSets"] = append(sets, sets[0]) }, "duplicate rule-set IDs"},
		{"unknown declaring set", func(d map[string]any) { d["rules"].([]any)[0].(map[string]any)["declaringRuleSet"] = "Absent" }, "unknown declaring rule set"},
		{"missing declaring set", func(d map[string]any) { delete(d["rules"].([]any)[0].(map[string]any), "declaringRuleSet") }, "re-export with a sonar-cryptography"},
		{"one rule without declaring set", func(d map[string]any) {
			rules := d["rules"].([]any)
			extra := map[string]any{"id": "extra", "owners": []string{"*"}, "names": []string{"init"}, "exactOwner": false, "argumentMode": "any", "parameters": []any{}, "namedParameters": false, "children": []string{}}
			d["rules"] = append(rules, extra)
		}, "rule-manifest"},
		{"platform set", func(d map[string]any) {
			d["ruleSets"].([]any)[0].(map[string]any)["versions"] = map[string]any{"library": "go", "platform": true, "since": "1.24", "until": nil, "note": "added"}
		}, ""},
		{"set without versions rejected", func(d map[string]any) { delete(d["ruleSets"].([]any)[0].(map[string]any), "versions") }, "re-export with a sonar-cryptography that tags platform rule sets"},
		{"versions without platform flag rejected", func(d map[string]any) {
			delete(d["ruleSets"].([]any)[0].(map[string]any)["versions"].(map[string]any), "platform")
		}, "re-export with a sonar-cryptography that tags platform rule sets"},
		{"id both library and platform rejected", func(d map[string]any) {
			sets := d["ruleSets"].([]any)
			other := map[string]any{"id": "PlatformExampleRules", "versions": map[string]any{"library": "example", "platform": true, "since": nil, "until": nil, "note": ""}}
			d["ruleSets"] = append(sets, other)
		}, `declares "example" as a platform, another set as a library`},
		{"go-style bound", func(d map[string]any) {
			d["ruleSets"].([]any)[0].(map[string]any)["versions"] = map[string]any{"library": "example", "platform": false, "since": "v0.31.0", "until": nil, "note": ""}
		}, ""},
		{"qualified version rejected", func(d map[string]any) {
			d["ruleSets"].([]any)[0].(map[string]any)["versions"] = map[string]any{"library": "example", "platform": false, "since": "1.81-rc1", "until": nil, "note": ""}
		}, "rule-manifest"},
		{"inverted range rejected", func(d map[string]any) {
			d["ruleSets"].([]any)[0].(map[string]any)["versions"] = map[string]any{"library": "example", "platform": false, "since": "2.0", "until": "1.0", "note": ""}
		}, "must precede"},
		{"library catalogue rejected", func(d map[string]any) {
			d["libraries"] = []any{map[string]any{"id": "example", "adapter": "java", "artifact": nil}}
			d["libraryRoots"] = map[string]any{"example": []string{"constructor"}}
		}, "carries a library catalogue"},
		{"rule bundle rejected", func(d map[string]any) { d["rules"].([]any)[0].(map[string]any)["bundle"] = "Bc" }, "rule-manifest"},
		{"unknown schema field", func(d map[string]any) { d["typo"] = true }, "rule-manifest"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := fixtureDocument(t, "rule-manifest")
			test.change(document)
			err := validateFixture(document, "rule-manifest")
			if test.errorContains == "" && err != nil || test.errorContains != "" && (err == nil || !strings.Contains(err.Error(), test.errorContains)) {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

// taggedFixture builds a module whose roots belong to four rule sets: a set of the
// platform "jdk", a bounded set of "example", a set of another library, and a set of
// "jdk" from release 17. A helper rule declared by the bounded set is reachable both
// from the platform root and from the example root.
func taggedFixture() Manifest {
	set := func(id string, versions *LibraryTag) RuleSet { return RuleSet{ID: id, Versions: versions} }
	text := func(value string) *string { return &value }
	rule := func(id, declaring string, children ...string) Rule {
		value := declaration(id, "*", "<init>")
		value.DeclaringRuleSet, value.Children = text(declaring), children
		return value
	}
	platform := rule("platform-root", "Platform", "bounded-helper")
	bounded := rule("bounded-root", "Example184", "bounded-helper")
	bounded.Parameters = []Parameter{{Type: "*", Children: []string{"parameter-helper"}}}
	return Manifest{
		SchemaVersion: 1, Language: "java", Roots: []string{"platform-root", "bounded-root", "other-root", "platform17-root"},
		RuleSets: []RuleSet{
			set("Platform", &LibraryTag{Library: text("jdk"), Platform: true}),
			set("Example184", &LibraryTag{Library: text("example"), Since: text("1.84"), Note: "added"}),
			set("Other", &LibraryTag{Library: text("other")}),
			set("Platform17", &LibraryTag{Library: text("jdk"), Platform: true, Since: text("17"), Note: "added"}),
		},
		Rules: []Rule{platform, bounded, rule("other-root", "Other"), rule("bounded-helper", "Example184"), rule("parameter-helper", "Platform"), rule("platform17-root", "Platform17")},
	}
}

func ruleIDs(selection Selection) []string {
	ids := []string{}
	for _, rule := range selection.Rules {
		ids = append(ids, rule.ID)
	}
	return ids
}

func TestTagSelection(t *testing.T) {
	manifest := taggedFixture()
	tests := []struct {
		library, version string
		rules, roots     []string
		dropped          map[string]int
	}{
		// In range: platform and bounded rules run; other libraries never run, and the
		// platform's bounded set runs because the selection does not name the platform.
		{"example", "1.85", []string{"platform-root", "bounded-root", "bounded-helper", "parameter-helper", "platform17-root"}, []string{"platform-root", "bounded-root", "platform17-root"}, map[string]int{"Other": 1}},
		// Below the range: the bounded root and helper are cut, even when reached from a platform rule.
		{"example", "1.81", []string{"platform-root", "platform17-root"}, []string{"platform-root", "platform17-root"}, map[string]int{"Example184": 2, "Other": 1}},
		// Naming the platform selects its sets by their range, and no library's.
		{"jdk", "21", []string{"platform-root", "platform17-root"}, []string{"platform-root", "platform17-root"}, map[string]int{"Example184": 2, "Other": 1}},
		{"jdk", "11", []string{"platform-root"}, []string{"platform-root"}, map[string]int{"Example184": 2, "Other": 1, "Platform17": 1}},
	}
	for _, test := range tests {
		selection, err := SelectRules(manifest, test.library, test.version)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(ruleIDs(selection), test.rules) || !reflect.DeepEqual(selection.Roots, test.roots) || !reflect.DeepEqual(selection.Dropped, test.dropped) {
			t.Fatalf("%s@%s: rules %v roots %v dropped %v", test.library, test.version, ruleIDs(selection), selection.Roots, selection.Dropped)
		}
		if !selection.VersionAware || selection.SelectedRules != len(test.rules) {
			t.Fatalf("%s@%s: %+v", test.library, test.version, selection)
		}
	}

	// Edges to deselected rules are removed so matching cannot follow them.
	selection, _ := SelectRules(manifest, "example", "1.81")
	if children := selection.Rules[0].Children; len(children) != 0 {
		t.Fatalf("edge to a deselected rule kept: %v", children)
	}
	if _, err := SelectRules(manifest, "example", "latest"); err == nil {
		t.Fatal("non-numeric release accepted")
	}
}

func TestCPPProfileRejectsCreationTypes(t *testing.T) {
	profile := fixtureDocument(t, "openssl-tls")
	ssl := profile["explicitTypes"].(map[string]any)["libssl"].(map[string]any)
	ssl["creationTypes"] = []string{"libcrypto"}
	if err := validateFixture(profile, "scope-profile"); err == nil || !strings.Contains(err.Error(), "creationTypes") {
		t.Fatalf("libssl cannot count libcrypto entry points: %v", err)
	}
}

func TestProfileLibraryRequiresTag(t *testing.T) {
	manifest := taggedFixture()
	profile := Profile{Library: "example", Artifact: &Artifact{Ecosystem: "maven", Coordinates: "com.example:crypto"}}
	library, err := ProfileLibrary(manifest, profile)
	if err != nil || library.Adapter != "java" || library.Artifact.Coordinates != "com.example:crypto" {
		t.Fatalf("library: %+v %v", library, err)
	}
	profile.Adapter = "python"
	if library, _ := ProfileLibrary(manifest, profile); library.Adapter != "python" {
		t.Fatalf("adapter override: %+v", library)
	}
	profile.Library = "jdk"
	if _, err := ProfileLibrary(manifest, profile); err != nil {
		t.Fatalf("platform library rejected: %v", err)
	}
	// "platform" was the reserved id for untagged sets; platforms now name their id
	profile.Library = "platform"
	if _, err := ProfileLibrary(manifest, profile); err == nil || !strings.Contains(err.Error(), "known libraries: example, jdk, other") {
		t.Fatalf("untagged library accepted: %v", err)
	}
}

func TestInventoryContract(t *testing.T) {
	tests := []struct {
		name   string
		change func(map[string]any)
		want   string
	}{
		{"valid", func(d map[string]any) {}, ""},
		{"new schema version", func(d map[string]any) { d["schemaVersion"] = 5 }, "api-inventory"},
		{"v4 field on v3", func(d map[string]any) {
			d["schemaVersion"] = 3
			d["members"].([]any)[0].(map[string]any)["headers"] = []string{"include/openssl/evp.h"}
		}, "api-inventory"},
		{"v3 field on v2", func(d map[string]any) {
			d["schemaVersion"] = 2
			d["members"].([]any)[0].(map[string]any)["variadicKeywords"] = true
		}, "api-inventory"},
		{"v2 field on v1", func(d map[string]any) { d["directMembers"] = []any{} }, "api-inventory"},
		{"unknown direct owner", func(d map[string]any) {
			d["schemaVersion"] = 2
			d["directMembers"] = []any{map[string]any{"owner": "Other", "declaredBy": "Other", "name": "new", "kind": "function", "static": true, "returnType": "bytes", "parameters": []any{}}}
		}, "unknown public owner"},
		{"invalid checksum", func(d map[string]any) { d["artifactSha256"] = "not-a-checksum" }, "api-inventory"},
		{"missing namespace", func(d map[string]any) { delete(d["types"].([]any)[0].(map[string]any), "namespace") }, "api-inventory"},
		{"unknown member owner", func(d map[string]any) { d["members"].([]any)[0].(map[string]any)["owner"] = "Other" }, "unknown public owner"},
		{"missing callable type ancestry", func(d map[string]any) { d["members"].([]any)[0].(map[string]any)["parameters"] = []string{"Missing"} }, "callable type missing from hierarchy"},
		{"method lacks factory metadata", func(d map[string]any) { d["members"].([]any)[0].(map[string]any)["kind"] = "method" }, "api-inventory"},
		{"duplicate type", func(d map[string]any) { entries := d["types"].([]any); d["types"] = append(entries, entries[0]) }, "duplicate inventory type"},
		{"missing hierarchy parent", func(d map[string]any) { d["hierarchy"] = map[string]any{"example.Cipher": []string{"Missing"}} }, "missing parent"},
		{"cyclic hierarchy", func(d map[string]any) { d["hierarchy"] = map[string]any{"example.Cipher": []string{"example.Cipher"}} }, "hierarchy cycle"},
		{"type outside inspected scope", func(d map[string]any) {
			d["namespaces"] = []any{map[string]any{"name": "unrelated", "recursive": true}}
		}, "outside inspected namespaces"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := fixtureDocument(t, "api-inventory")
			test.change(document)
			err := validateFixture(document, "api-inventory")
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestVersionNormalization(t *testing.T) {
	for _, value := range []string{"1.81", "1.81.0", "01.081.000"} {
		if result, err := NormalizeVersion(value); err != nil || result != "1.81" {
			t.Fatalf("%q -> %q, %v", value, result, err)
		}
	}
	for _, value := range []string{"", "1.81-rc1", "../1.81", ".1", "1..2"} {
		if _, err := NormalizeVersion(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestAtomicPublication(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "report.json")
	if err := WriteJSON(destination, map[string]int{"old": 1}); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(destination, func(writer io.Writer) error { _, _ = writer.Write([]byte("incomplete")); return errors.New("failed") }); err == nil {
		t.Fatal("failed publication succeeded")
	}
	content, err := os.ReadFile(destination)
	if err != nil || !strings.Contains(string(content), "old") {
		t.Fatal("previous report was damaged")
	}
	if err := WriteJSON(destination, map[string]int{"new": 2}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary publication file leaked")
	}
}

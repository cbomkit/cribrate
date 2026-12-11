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
		{"unknown reference", func(d map[string]any) { d["roots"] = []string{"absent"} }, "unknown rule references"},
		{"duplicate rule", func(d map[string]any) { rules := d["rules"].([]any); d["rules"] = append(rules, rules[0]) }, "duplicate rule IDs"},
		{"duplicate set", func(d map[string]any) { sets := d["ruleSets"].([]any); d["ruleSets"] = append(sets, sets[0]) }, "duplicate rule-set IDs"},
		{"unknown declaring set", func(d map[string]any) { d["rules"].([]any)[0].(map[string]any)["declaringRuleSet"] = "Absent" }, "unknown declaring rule set"},
		{"future version metadata", func(d map[string]any) {
			d["ruleSets"].([]any)[0].(map[string]any)["versions"] = map[string]any{"library": "example", "since": "9.0", "until": nil, "note": "future"}
		}, ""},
		{"qualified version rejected", func(d map[string]any) {
			d["ruleSets"].([]any)[0].(map[string]any)["versions"] = map[string]any{"library": "example", "since": "1.81-rc1", "until": nil, "note": "future"}
		}, "rule-manifest"},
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

			// Reserved annotation metadata must not activate version filtering during this port.
			if test.errorContains == "" {
				data, _ := json.Marshal(document)
				var manifest Manifest
				if err := json.Unmarshal(data, &manifest); err != nil {
					t.Fatal(err)
				}
				selected, err := SelectRules(manifest, "example", "1.81")
				if err != nil || len(selected.Rules) != 1 || selected.VersionAware {
					t.Fatalf("annotation changed current selection policy: %+v, %v", selected, err)
				}
			}
		})
	}
}

func moduleFixture(t *testing.T) map[string]any {
	document := fixtureDocument(t, "rule-manifest")
	library := document["library"]
	delete(document, "library")
	document["libraries"] = []any{library, map[string]any{"id": "other", "adapter": "java", "artifact": nil}}
	document["roots"] = []string{"constructor", "other-root"}
	document["libraryRoots"] = map[string]any{"example": []string{"constructor"}, "other": []string{"other-root"}}
	root := document["rules"].([]any)[0].(map[string]any)
	root["children"] = []string{"receiver-helper"}
	root["parameters"] = []any{map[string]any{"type": "*", "exact": false, "children": []string{"parameter-helper"}}}
	rules := []any{root}
	for _, id := range []string{"other-root", "receiver-helper", "parameter-helper"} {
		rules = append(rules, declaration(id, "*", "<init>"))
	}
	helper := rules[2].(Rule)
	helper.Children, helper.Bundle = []string{"constructor"}, "Other"
	rules[2] = helper
	document["rules"] = rules
	return document
}

func TestModuleSelectionAndMapping(t *testing.T) {
	tests := []struct {
		name   string
		change func(map[string]any)
		want   string
	}{
		{"valid", func(d map[string]any) {}, ""},
		{"unmapped root", func(d map[string]any) { d["libraryRoots"].(map[string]any)["other"] = []string{} }, "every module root"},
		{"helper promoted to root", func(d map[string]any) { d["libraryRoots"].(map[string]any)["other"] = []string{"receiver-helper"} }, "declared module roots"},
		{"duplicate libraries", func(d map[string]any) {
			libraries := d["libraries"].([]any)
			d["libraries"] = append(libraries, libraries[0])
		}, "duplicate library IDs"},
		{"shared root", func(d map[string]any) {
			d["libraryRoots"].(map[string]any)["other"] = []string{"other-root", "constructor"}
		}, "exactly one library"},
		{"unknown library mapping", func(d map[string]any) { d["libraryRoots"].(map[string]any)["unknown"] = []string{} }, "match the declared libraries"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := moduleFixture(t)
			test.change(document)
			err := validateFixture(document, "rule-manifest")
			if test.want != "" {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("expected %q, got %v", test.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(document)
			var manifest Manifest
			if err := json.Unmarshal(data, &manifest); err != nil {
				t.Fatal(err)
			}
			selected, err := SelectRules(manifest, "example", "1.81")
			if err != nil {
				t.Fatal(err)
			}
			ids := []string{}
			for _, rule := range selected.Rules {
				ids = append(ids, rule.ID)
			}
			if !reflect.DeepEqual(ids, []string{"constructor", "receiver-helper", "parameter-helper"}) || selected.VersionAware || !reflect.DeepEqual(selected.Roots, []string{"constructor"}) {
				t.Fatalf("incorrect library closure: %+v", selected)
			}
			if _, err := SelectRules(manifest, "absent", "1.81"); err == nil {
				t.Fatal("unknown library accepted")
			}
		})
	}
}

func TestInventoryContract(t *testing.T) {
	tests := []struct {
		name   string
		change func(map[string]any)
		want   string
	}{
		{"valid", func(d map[string]any) {}, ""},
		{"new schema version", func(d map[string]any) { d["schemaVersion"] = 2 }, "api-inventory"},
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

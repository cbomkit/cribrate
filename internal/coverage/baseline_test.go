package coverage

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func measurement(profile, version string, types map[string]TypeCoverage) BaselineMeasurement {
	result := BaselineMeasurement{Profile: profile, Version: version, Library: "example", Language: "java", Types: types}
	for _, entries := range types {
		result.EntryPoints += len(entries.Covered) + len(entries.Uncovered)
		result.CoveredEntryPoints += len(entries.Covered)
	}
	return result
}

func TestCompareBaselinesClassifiesChanges(t *testing.T) {
	previous := Baseline{SchemaVersion: 1, ToolVersion: "1", Measurements: []BaselineMeasurement{
		measurement("p", "1.0", map[string]TypeCoverage{
			"A": {Covered: []string{"<init>()"}, Uncovered: []string{"<init>(int)"}},
			"B": {Covered: []string{"<init>()"}, Uncovered: []string{}},
		}),
		measurement("p", "2.0", map[string]TypeCoverage{"A": {Covered: []string{"<init>()"}, Uncovered: []string{}}}),
		measurement("gone", "1.0", map[string]TypeCoverage{}),
	}}
	current := Baseline{SchemaVersion: 1, ToolVersion: "2", Measurements: []BaselineMeasurement{
		// A lost <init>(), gained <init>(int); B left the scope and C entered it.
		measurement("p", "1.0", map[string]TypeCoverage{
			"A": {Covered: []string{"<init>(int)"}, Uncovered: []string{"<init>()"}},
			"C": {Covered: []string{}, Uncovered: []string{"<init>()"}},
		}),
		measurement("p", "2.0", map[string]TypeCoverage{"A": {Covered: []string{"<init>()", "<init>(int)"}, Uncovered: []string{}}}),
		measurement("p", "10.0", map[string]TypeCoverage{}),
	}}
	comparison := CompareBaselines(previous, current)
	if comparison.Status != StatusRegressed || comparison.Lost != 1 || comparison.Gained != 1 || comparison.BaselineToolVersion != "1" {
		t.Fatalf("overall: %+v", comparison)
	}
	byID := map[string]MeasurementComparison{}
	ids := []string{}
	for _, entry := range comparison.Measurements {
		byID[entry.ID] = entry
		ids = append(ids, entry.ID)
	}
	if strings.Join(ids, " ") != "gone@1.0 p@1.0 p@2.0 p@10.0" {
		t.Fatalf("order: %v", ids)
	}
	regressed := byID["p@1.0"]
	if regressed.Status != StatusRegressed || regressed.Lost[0] != (EntryPoint{"A", "<init>()"}) || regressed.Gained[0] != (EntryPoint{"A", "<init>(int)"}) {
		t.Fatalf("regressed: %+v", regressed)
	}
	if len(regressed.ScopeRemoved) != 1 || regressed.ScopeRemoved[0].Type != "B" || len(regressed.ScopeAdded) != 1 || regressed.ScopeAdded[0].Type != "C" {
		t.Fatalf("scope: %+v", regressed)
	}

	// A newly scored entry point that is covered counts as scope, not as a gain.
	if scoped := byID["p@2.0"]; scoped.Status != StatusChanged || len(scoped.Gained) != 0 || len(scoped.ScopeAdded) != 1 {
		t.Fatalf("scope addition: %+v", scoped)
	}
	if byID["p@10.0"].Status != StatusAdded || byID["p@10.0"].Baseline != nil || byID["gone@1.0"].Status != StatusRemoved || byID["gone@1.0"].Current != nil {
		t.Fatalf("added or removed: %+v %+v", byID["p@10.0"], byID["gone@1.0"])
	}

	// Without losses a gain dominates, and identical suites are unchanged.
	if status := CompareBaselines(previous, previous).Status; status != StatusUnchanged {
		t.Fatalf("identical suites: %s", status)
	}
	improved := Baseline{Measurements: []BaselineMeasurement{measurement("p", "2.0", map[string]TypeCoverage{"A": {Covered: []string{"<init>()"}, Uncovered: []string{}}})}}
	better := Baseline{Measurements: []BaselineMeasurement{measurement("p", "2.0", map[string]TypeCoverage{"A": {Covered: []string{"<init>()"}, Uncovered: []string{}}}), measurement("q", "1", nil)}}
	if status := CompareBaselines(improved, better).Status; status != StatusChanged {
		t.Fatalf("added measurement: %s", status)
	}
}

func TestBaselineEncodingIsStableAndValid(t *testing.T) {
	percent := 50.0
	baseline := Baseline{Schema: BaselineSchema, SchemaVersion: 1, ToolVersion: "0.5.0", Measurements: []BaselineMeasurement{
		measurement("p", "1.0", map[string]TypeCoverage{
			"b.B": {Covered: []string{}, Uncovered: []string{"<init>()"}},
			"a.A": {Covered: []string{"<init>(java.util.List<T>)"}, Uncovered: []string{}},
		}),
		measurement("q", "1.0", map[string]TypeCoverage{}),
	}}
	baseline.Measurements[0].CoveragePercent = &percent
	data, err := MarshalBaseline(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(data, "coverage-baseline"); err != nil {
		t.Fatalf("encoding violates the schema: %v\n%s", err, data)
	}

	// One line per type with sorted keys keeps diffs readable; signatures stay unescaped.
	text := string(data)
	if !strings.Contains(text, "\n        \"a.A\": {\"covered\":[\"<init>(java.util.List<T>)\"],\"uncovered\":[]},\n        \"b.B\"") {
		t.Fatalf("type lines:\n%s", text)
	}
	if !strings.Contains(text, "\"types\": {}\n    }\n  ]\n}\n") {
		t.Fatalf("empty types:\n%s", text)
	}
	var decoded Baseline
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	again, _ := MarshalBaseline(decoded)
	if !bytes.Equal(data, again) {
		t.Fatalf("encoding is not stable:\n%s\n%s", data, again)
	}

	// Duplicate measurements make comparisons ambiguous and are rejected.
	baseline.Measurements = append(baseline.Measurements, baseline.Measurements[1])
	data, _ = MarshalBaseline(baseline)
	if err := Validate(data, "coverage-baseline"); err == nil || !strings.Contains(err.Error(), "duplicate measurement q@1.0") {
		t.Fatalf("duplicate accepted: %v", err)
	}
}

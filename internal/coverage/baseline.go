package coverage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
)

const BaselineSchema = "urn:cbomkit:cribrate:coverage-baseline:1"

// Baseline records the coverage of a profile suite so later detector revisions can be
// compared with it. It holds no detector revisions, checksums, or timestamps: identical
// coverage produces identical bytes, so a committed baseline changes only when coverage
// or the measuring cribrate version does.
type Baseline struct {
	Schema        string                `json:"$schema,omitempty"`
	SchemaVersion int                   `json:"schemaVersion"`
	ToolVersion   string                `json:"toolVersion"`
	Measurements  []BaselineMeasurement `json:"measurements"`
}

// CoverageSummary holds the headline counts of one measurement.
type CoverageSummary struct {
	CoveragePercent    *float64 `json:"coveragePercent"`
	CompletePercent    *float64 `json:"completePercent"`
	Eligible           int      `json:"eligible"`
	Recognized         int      `json:"recognized"`
	Complete           int      `json:"complete"`
	EntryPoints        int      `json:"entryPoints"`
	CoveredEntryPoints int      `json:"coveredEntryPoints"`
	Unclassified       int      `json:"unclassified"`
	// Drift counts profile decisions the release invalidates, including unclassified types.
	Drift int `json:"drift"`
}

// BaselineMeasurement is the coverage of one profile at one library release.
type BaselineMeasurement struct {
	Profile  string `json:"profile"`
	Version  string `json:"version"`
	Library  string `json:"library"`
	Language string `json:"language"`
	CoverageSummary
	// Types maps each scored implementation to its covered and uncovered entry points.
	Types map[string]TypeCoverage `json:"types"`
}

// ID names a measurement as profile@version.
func (m BaselineMeasurement) ID() string {
	return m.Profile + "@" + m.Version
}

// TypeCoverage lists entry points by signature. Entry points owned by the type itself
// omit the owner, so "AESEngine#<init>()" is written "<init>()".
type TypeCoverage struct {
	Covered   []string `json:"covered"`
	Uncovered []string `json:"uncovered"`
}

// SnapshotMeasurement reduces the report of one profile release to the coverage a
// baseline records.
func SnapshotMeasurement(profile, version string, report Report) BaselineMeasurement {
	summary := report.Algorithms.Summary
	measurement := BaselineMeasurement{
		Profile: profile, Version: version, Library: report.RuleSelection.Library,
		Language: report.Algorithms.Profile.Language, Types: map[string]TypeCoverage{},
		CoverageSummary: CoverageSummary{
			CoveragePercent: summary.RecognitionPercent, CompletePercent: summary.CompletePercent,
			Eligible: summary.Eligible, Recognized: summary.Recognized, Complete: summary.Complete,
			Unclassified: report.Algorithms.Unclassified, Drift: report.Algorithms.Drift.Count,
		},
	}
	for _, algorithm := range report.Algorithms.Types {
		entries := TypeCoverage{Covered: []string{}, Uncovered: []string{}}
		for _, entry := range algorithm.EntryPoints {
			label := strings.TrimPrefix(entry.Signature, algorithm.Name+"#")
			if entry.Status == "direct" || entry.Status == "contextual" {
				entries.Covered = append(entries.Covered, label)
			} else {
				entries.Uncovered = append(entries.Uncovered, label)
			}
		}
		entries.Covered, entries.Uncovered = uniqueSorted(entries.Covered), uniqueSorted(entries.Uncovered)
		measurement.EntryPoints += len(entries.Covered) + len(entries.Uncovered)
		measurement.CoveredEntryPoints += len(entries.Covered)
		measurement.Types[algorithm.Name] = entries
	}
	return measurement
}

func uniqueSorted(values []string) []string {
	sort.Strings(values)
	result := []string{}
	for index, value := range values {
		if index == 0 || value != values[index-1] {
			result = append(result, value)
		}
	}
	return result
}

// SortMeasurements orders measurements by profile and then by release.
func SortMeasurements(measurements []BaselineMeasurement) {
	sort.SliceStable(measurements, func(i, j int) bool {
		a, b := measurements[i], measurements[j]
		if a.Profile != b.Profile {
			return a.Profile < b.Profile
		}
		left, errA := orderFor(a.Language, a.Library).parse(a.Version)
		right, errB := orderFor(b.Language, b.Library).parse(b.Version)
		if errA != nil || errB != nil {
			return a.Version < b.Version
		}
		return left.compare(right) < 0
	})
}

// LoadBaseline validates and decodes a baseline document.
func LoadBaseline(path string) (Baseline, error) {
	var baseline Baseline
	if _, err := Load(path, "coverage-baseline", &baseline); err != nil {
		return Baseline{}, err
	}
	return baseline, nil
}

func validateBaseline(baseline Baseline) error {
	seen := map[string]bool{}
	for _, measurement := range baseline.Measurements {
		if seen[measurement.ID()] {
			return fmt.Errorf("duplicate measurement %s", measurement.ID())
		}
		seen[measurement.ID()] = true
	}
	return nil
}

// MarshalBaseline writes one line per type so baseline diffs show coverage changes by
// implementation. HTML escaping is disabled to keep signatures such as <init> readable.
func MarshalBaseline(baseline Baseline) ([]byte, error) {
	encode := func(value any, prefix, indent string) (string, error) {
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent(prefix, indent)
		if err := encoder.Encode(value); err != nil {
			return "", err
		}
		return strings.TrimSuffix(buffer.String(), "\n"), nil
	}
	var output strings.Builder
	schema, err := encode(baseline.Schema, "", "")
	if err != nil {
		return nil, err
	}
	tool, err := encode(baseline.ToolVersion, "", "")
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(&output, "{\n  \"$schema\": %s,\n  \"schemaVersion\": %d,\n  \"toolVersion\": %s,\n  \"measurements\": [", schema, baseline.SchemaVersion, tool)
	for index, measurement := range baseline.Measurements {
		if index > 0 {
			output.WriteString(",")
		}

		// Types is the last field, so the indented header ends with its empty object.
		types := measurement.Types
		measurement.Types = map[string]TypeCoverage{}
		encoded, err := encode(measurement, "    ", "  ")
		if err != nil {
			return nil, err
		}
		header, ok := strings.CutSuffix(encoded, "\n      \"types\": {}\n    }")
		if !ok {
			return nil, fmt.Errorf("baseline measurement %s: unexpected encoding", measurement.ID())
		}
		output.WriteString("\n    " + header + "\n      \"types\": {")
		for position, name := range sortedKeys(types) {
			key, err := encode(name, "", "")
			if err != nil {
				return nil, err
			}
			value, err := encode(types[name], "", "")
			if err != nil {
				return nil, err
			}
			if position > 0 {
				output.WriteString(",")
			}
			output.WriteString("\n        " + key + ": " + value)
		}
		if len(types) > 0 {
			output.WriteString("\n      ")
		}
		output.WriteString("}\n    }")
	}
	if len(baseline.Measurements) > 0 {
		output.WriteString("\n  ")
	}
	output.WriteString("]\n}\n")
	return []byte(output.String()), nil
}

// WriteBaseline publishes a baseline atomically.
func WriteBaseline(path string, baseline Baseline) error {
	data, err := MarshalBaseline(baseline)
	if err != nil {
		return err
	}
	return WriteAtomic(path, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	})
}

// Comparison statuses, from most to least severe.
const (
	StatusRegressed = "regressed"
	StatusImproved  = "improved"
	StatusChanged   = "changed"
	StatusAdded     = "added"
	StatusRemoved   = "removed"
	StatusUnchanged = "unchanged"
)

// EntryPoint identifies one entry point of a scored implementation.
type EntryPoint struct {
	Type       string `json:"type"`
	EntryPoint string `json:"entryPoint"`
}

// MeasurementComparison compares one profile release with its baseline record.
type MeasurementComparison struct {
	ID       string           `json:"id"`
	Profile  string           `json:"profile"`
	Version  string           `json:"version"`
	Status   string           `json:"status"`
	Baseline *CoverageSummary `json:"baseline"`
	Current  *CoverageSummary `json:"current"`
	// Lost entry points were covered and are still in scope, but no rule matches them now.
	Lost []EntryPoint `json:"lost"`
	// Gained entry points were in scope without a matching rule and are covered now.
	Gained []EntryPoint `json:"gained"`
	// ScopeAdded and ScopeRemoved entry points entered or left the profile's scope; they
	// follow from profile edits and are never regressions.
	ScopeAdded   []EntryPoint `json:"scopeAdded"`
	ScopeRemoved []EntryPoint `json:"scopeRemoved"`
}

// Comparison is the result of comparing a measured suite with a baseline.
type Comparison struct {
	SchemaVersion int `json:"schemaVersion"`
	// Status is the most severe measurement status: regressed, improved, changed, or unchanged.
	Status string `json:"status"`
	// ToolVersion and BaselineToolVersion name the cribrate releases of both sides, since
	// a changed matcher can change coverage without a detector change.
	ToolVersion         string                  `json:"toolVersion"`
	BaselineToolVersion string                  `json:"baselineToolVersion"`
	Lost                int                     `json:"lost"`
	Gained              int                     `json:"gained"`
	Measurements        []MeasurementComparison `json:"measurements"`
}

// CompareBaselines classifies every change between a baseline and a new measurement.
// Only covered entry points that remain in scope and lose their match are regressions,
// so profile scope edits change the percentage without failing a check.
func CompareBaselines(previous, current Baseline) Comparison {
	before := map[string]BaselineMeasurement{}
	for _, measurement := range previous.Measurements {
		before[measurement.ID()] = measurement
	}
	after := map[string]BaselineMeasurement{}
	for _, measurement := range current.Measurements {
		after[measurement.ID()] = measurement
	}
	all := append(append([]BaselineMeasurement{}, current.Measurements...), previous.Measurements...)
	SortMeasurements(all)

	comparison := Comparison{SchemaVersion: 1, Status: StatusUnchanged, ToolVersion: current.ToolVersion,
		BaselineToolVersion: previous.ToolVersion, Measurements: []MeasurementComparison{}}
	visited := map[string]bool{}
	for _, measurement := range all {
		id := measurement.ID()
		if visited[id] {
			continue
		}
		visited[id] = true
		old, hadOld := before[id]
		recent, hasRecent := after[id]
		result := MeasurementComparison{ID: id, Profile: measurement.Profile, Version: measurement.Version,
			Lost: []EntryPoint{}, Gained: []EntryPoint{}, ScopeAdded: []EntryPoint{}, ScopeRemoved: []EntryPoint{}}
		if hadOld {
			summary := old.CoverageSummary
			result.Baseline = &summary
		}
		if hasRecent {
			summary := recent.CoverageSummary
			result.Current = &summary
		}
		switch {
		case !hadOld:
			result.Status = StatusAdded
		case !hasRecent:
			result.Status = StatusRemoved
		default:
			compareTypes(old.Types, recent.Types, &result)
			switch {
			case len(result.Lost) > 0:
				result.Status = StatusRegressed
			case len(result.Gained) > 0:
				result.Status = StatusImproved
			case len(result.ScopeAdded) > 0 || len(result.ScopeRemoved) > 0 || !reflect.DeepEqual(old, recent):
				result.Status = StatusChanged
			default:
				result.Status = StatusUnchanged
			}
		}
		comparison.Lost += len(result.Lost)
		comparison.Gained += len(result.Gained)
		comparison.Status = mostSevere(comparison.Status, result.Status)
		comparison.Measurements = append(comparison.Measurements, result)
	}
	return comparison
}

func compareTypes(before, after map[string]TypeCoverage, result *MeasurementComparison) {
	names := map[string]bool{}
	for name := range before {
		names[name] = true
	}
	for name := range after {
		names[name] = true
	}
	for _, name := range sortedKeys(names) {
		old, recent := entryStates(before[name]), entryStates(after[name])
		for _, entry := range sortedKeys(old) {
			state, inScope := recent[entry]
			switch {
			case !inScope:
				result.ScopeRemoved = append(result.ScopeRemoved, EntryPoint{name, entry})
			case old[entry] && !state:
				result.Lost = append(result.Lost, EntryPoint{name, entry})
			case !old[entry] && state:
				result.Gained = append(result.Gained, EntryPoint{name, entry})
			}
		}
		for _, entry := range sortedKeys(recent) {
			if _, ok := old[entry]; !ok {
				result.ScopeAdded = append(result.ScopeAdded, EntryPoint{name, entry})
			}
		}
	}
}

// entryStates maps each in-scope entry point to whether a rule covers it.
func entryStates(coverage TypeCoverage) map[string]bool {
	states := map[string]bool{}
	for _, entry := range coverage.Uncovered {
		states[entry] = false
	}
	for _, entry := range coverage.Covered {
		states[entry] = true
	}
	return states
}

func mostSevere(left, right string) string {
	rank := map[string]int{StatusUnchanged: 0, StatusAdded: 1, StatusRemoved: 1, StatusChanged: 1, StatusImproved: 2, StatusRegressed: 3}
	if rank[right] > rank[left] {
		if rank[right] == 1 {
			return StatusChanged
		}
		return right
	}
	return left
}

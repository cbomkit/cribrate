package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cbomkit/cribrate/internal/coverage"
)

// CheckOptions selects the rule manifests, profile suite, and baseline of a check.
type CheckOptions struct {
	// Rules and Profiles list JSON files or directories of JSON files.
	Rules    []string
	Profiles []string
	Baseline string
	// Update rewrites Baseline with the measurement. Only an update may start from a
	// missing or unreadable baseline; a gating check needs one to compare with.
	Update bool
	// Save receives the measured baseline without changing Baseline.
	Save string
	// Output receives the comparison JSON and Reports a full report per measurement.
	Output  string
	Reports string
	Cache   string
}

// CheckResult holds the measured suite and its comparison with the baseline.
type CheckResult struct {
	Measured   coverage.Baseline
	Comparison coverage.Comparison
	// Saved names the baseline file that was created or changed, if any.
	Saved string
	// Current reports whether the encoded baseline already equals the measurement.
	Current bool
}

type suiteProfile struct {
	id       string
	path     string
	profile  coverage.Profile
	bytes    []byte
	manifest *suiteManifest
}

type suiteManifest struct {
	path     string
	manifest coverage.Manifest
	bytes    []byte
}

// Check measures every reviewed release of every profile and compares the result with
// a committed baseline. Measurement failures abort the check, since a partial suite
// cannot show whether coverage regressed.
func Check(ctx context.Context, options CheckOptions, log io.Writer) (CheckResult, error) {
	if err := separateDestinations(options); err != nil {
		return CheckResult{}, err
	}
	manifests, err := loadManifests(options.Rules)
	if err != nil {
		return CheckResult{}, err
	}
	profiles, err := loadSuite(options.Profiles, manifests)
	if err != nil {
		return CheckResult{}, err
	}

	// A gating check without a valid baseline must fail, or deleting the baseline in a
	// pull request would hide any loss. An update records a new one regardless.
	previous := coverage.Baseline{SchemaVersion: 1, Measurements: []coverage.BaselineMeasurement{}}
	existing, err := os.ReadFile(options.Baseline)
	switch {
	case err == nil:
		loaded, loadErr := coverage.LoadBaseline(options.Baseline)
		switch {
		case loadErr == nil:
			previous = loaded
		case options.Update:
			fmt.Fprintf(log, "Baseline %s is invalid and will be replaced: %v\n", options.Baseline, loadErr)
		default:
			return CheckResult{}, loadErr
		}
	case !os.IsNotExist(err):
		return CheckResult{}, err
	case options.Update:
		fmt.Fprintf(log, "Baseline %s does not exist; every measurement is new\n", options.Baseline)
	default:
		return CheckResult{}, fmt.Errorf("baseline %s does not exist; create it with --update", options.Baseline)
	}

	// Measure profiles and releases in a stable order so logs and reports are comparable.
	measured := coverage.Baseline{Schema: coverage.BaselineSchema, SchemaVersion: 1, ToolVersion: Version, Measurements: []coverage.BaselineMeasurement{}}
	for _, entry := range profiles {
		versions := append([]string{}, entry.profile.ReviewedVersions...)
		sort.SliceStable(versions, func(i, j int) bool {
			order, _ := coverage.CompareVersions(versions[i], versions[j])
			return order < 0
		})
		for _, version := range versions {
			fmt.Fprintf(log, "Measuring %s@%s\n", entry.id, version)
			loaded := inputs{manifest: entry.manifest.manifest, ruleBytes: entry.manifest.bytes, profile: entry.profile, profileBytes: entry.bytes}
			inspected, err := inspect(ctx, loaded, Options{Version: version, Cache: options.Cache}, log)
			if err != nil {
				return CheckResult{}, fmt.Errorf("measure %s@%s: %w", entry.id, version, err)
			}
			report := buildReport(inspected, version)
			if options.Reports != "" {
				if err := coverage.WriteJSON(filepath.Join(options.Reports, entry.id+"@"+version+".json"), report); err != nil {
					return CheckResult{}, err
				}
			}
			measured.Measurements = append(measured.Measurements, coverage.SnapshotMeasurement(entry.id, version, report))
		}
	}
	coverage.SortMeasurements(measured.Measurements)

	data, err := coverage.MarshalBaseline(measured)
	if err != nil {
		return CheckResult{}, err
	}
	result := CheckResult{Measured: measured, Comparison: coverage.CompareBaselines(previous, measured), Current: bytes.Equal(data, existing)}
	if options.Output != "" {
		if err := coverage.WriteJSON(options.Output, result.Comparison); err != nil {
			return CheckResult{}, err
		}
	}
	destination := options.Save
	if options.Update {
		destination = options.Baseline
	}
	if destination != "" {
		current, err := os.ReadFile(destination)
		if err != nil && !os.IsNotExist(err) {
			return CheckResult{}, err
		}
		if !bytes.Equal(data, current) {
			if err := coverage.WriteBaseline(destination, measured); err != nil {
				return CheckResult{}, err
			}
			result.Saved = destination
		}
	}
	return result, nil
}

// separateDestinations keeps every output away from the baseline it is compared with,
// so only --update can change the committed baseline.
func separateDestinations(options CheckOptions) error {
	if options.Update && options.Save != "" {
		return fmt.Errorf("--update and --save are mutually exclusive")
	}
	baseline, err := canonicalPath(options.Baseline)
	if err != nil {
		return err
	}
	for flag, path := range map[string]string{"--save": options.Save, "--output": options.Output} {
		if path == "" {
			continue
		}
		destination, err := canonicalPath(path)
		if err != nil {
			return err
		}
		if destination == baseline {
			return fmt.Errorf("%s must not overwrite --baseline; use --update to record the baseline", flag)
		}
	}
	return nil
}

// SamePath reports whether two paths name the same file, resolving symlinks.
func SamePath(left, right string) (bool, error) {
	a, err := canonicalPath(left)
	if err != nil {
		return false, err
	}
	b, err := canonicalPath(right)
	return a == b, err
}

// jsonFiles expands directories to the JSON files they directly contain.
func jsonFiles(paths []string) ([]string, error) {
	files := []string{}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		matches, err := filepath.Glob(filepath.Join(path, "*.json"))
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("directory %s contains no .json files", path)
		}
		sort.Strings(matches)
		files = append(files, matches...)
	}
	return files, nil
}

// loadManifests validates rule manifests and indexes them by language.
func loadManifests(paths []string) (map[string]*suiteManifest, error) {
	files, err := jsonFiles(paths)
	if err != nil {
		return nil, err
	}
	manifests := map[string]*suiteManifest{}
	for _, file := range files {
		manifest, data, err := loadManifest(file)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if other, ok := manifests[manifest.Language]; ok {
			return nil, fmt.Errorf("rule manifests %s and %s both export language %s", other.path, file, manifest.Language)
		}
		manifests[manifest.Language] = &suiteManifest{path: file, manifest: manifest, bytes: data}
	}
	return manifests, nil
}

// loadSuite validates profiles, names each by its file, and pairs it with its manifest.
func loadSuite(paths []string, manifests map[string]*suiteManifest) ([]suiteProfile, error) {
	files, err := jsonFiles(paths)
	if err != nil {
		return nil, err
	}
	seen := map[string]string{}
	profiles := []suiteProfile{}
	for _, file := range files {
		id := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
		if other, ok := seen[id]; ok {
			return nil, fmt.Errorf("profiles %s and %s share the name %s", other, file, id)
		}
		seen[id] = file
		profile, data, err := LoadProfile(file)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		manifest, ok := manifests[profile.Language]
		if !ok {
			languages := []string{}
			for language := range manifests {
				languages = append(languages, language)
			}
			sort.Strings(languages)
			return nil, fmt.Errorf("profile %s needs a %s rule manifest; supplied: %s", file, profile.Language, strings.Join(languages, ", "))
		}
		if len(profile.ReviewedVersions) == 0 {
			return nil, fmt.Errorf("profile %s lists no reviewedVersions; review a release before adding it to the suite", file)
		}
		profiles = append(profiles, suiteProfile{id: id, path: file, profile: profile, bytes: data, manifest: manifest})
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("no profiles supplied")
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].id < profiles[j].id })
	return profiles, nil
}

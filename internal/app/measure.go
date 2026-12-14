// Package app orchestrates library measurement independently of command handling.
package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cbomkit/cribrate/internal/adapter"
	cppadapter "github.com/cbomkit/cribrate/internal/adapter/cpp"
	csharpadapter "github.com/cbomkit/cribrate/internal/adapter/csharp"
	goadapter "github.com/cbomkit/cribrate/internal/adapter/golang"
	javaadapter "github.com/cbomkit/cribrate/internal/adapter/java"
	pythonadapter "github.com/cbomkit/cribrate/internal/adapter/python"
	"github.com/cbomkit/cribrate/internal/coverage"
)

const Version = "0.1.3"

type Options struct {
	Rules         string
	Profile       string
	Version       string
	Output        string
	Artifact      string
	Cache         string
	Inventory     string
	SaveInventory string
}

// Adapters lists the built-in ecosystem adapters by the manifest's adapter name.
func Adapters() map[string]adapter.Adapter {
	return map[string]adapter.Adapter{
		"java":   javaadapter.Adapter{},
		"python": pythonadapter.Adapter{},
		"go":     goadapter.Adapter{},
		"cpp":    cppadapter.Adapter{},
		"csharp": csharpadapter.Adapter{},
	}
}

func AdapterNames() []string {
	names := []string{}
	for name := range Adapters() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// inputs are a validated rule manifest and scope profile with their original bytes.
type inputs struct {
	manifest     coverage.Manifest
	profile      coverage.Profile
	ruleBytes    []byte
	profileBytes []byte
}

// inspection holds validated inputs and the inventory of one library release.
type inspection struct {
	inputs
	resolved  coverage.Profile
	library   coverage.Library
	selection coverage.Selection
	inventory coverage.Inventory
}

// LoadProfile validates a scope profile, including version bounds, and decodes it.
func LoadProfile(path string) (coverage.Profile, []byte, error) {
	var profile coverage.Profile
	data, err := coverage.Load(path, "scope-profile", &profile)
	if err != nil {
		return coverage.Profile{}, nil, err
	}
	return profile, data, nil
}

func loadManifest(path string) (coverage.Manifest, []byte, error) {
	var manifest coverage.Manifest
	data, err := coverage.Load(path, "rule-manifest", &manifest)
	if err != nil {
		return coverage.Manifest{}, nil, err
	}
	return manifest, data, nil
}

func loadInputs(options Options) (inputs, error) {
	// Validate both public inputs before resolving a library or starting acquisition.
	var result inputs
	var err error
	result.manifest, result.ruleBytes, err = loadManifest(options.Rules)
	if err != nil {
		return inputs{}, err
	}
	result.profile, result.profileBytes, err = LoadProfile(options.Profile)
	if err != nil {
		return inputs{}, err
	}
	return result, nil
}

func inspect(ctx context.Context, loaded inputs, options Options, log io.Writer) (inspection, error) {
	result := inspection{inputs: loaded}
	var err error
	result.library, err = coverage.ProfileLibrary(result.manifest, result.profile)
	if err != nil {
		return inspection{}, err
	}
	if result.profile.Language != result.manifest.Language {
		return inspection{}, fmt.Errorf("profile language %q must match the rule manifest language %q", result.profile.Language, result.manifest.Language)
	}

	// Select the rules the engine runs for this release before acquiring the artifact.
	result.selection, err = coverage.SelectRules(result.manifest, result.library.ID, options.Version)
	if err != nil {
		return inspection{}, err
	}

	// Decisions bounded to other releases neither scope inspection nor enter scoring.
	result.resolved = result.profile.ForVersion(options.Version)
	if len(result.resolved.Packages) == 0 {
		return inspection{}, fmt.Errorf("no profile package applies to version %s", options.Version)
	}

	// Ecosystem inspection is the only replaceable step in the measurement pipeline.
	inspector, ok := Adapters()[result.library.Adapter]
	if !ok {
		return inspection{}, fmt.Errorf("unsupported ecosystem adapter %q; currently available: %s", result.library.Adapter, strings.Join(AdapterNames(), ", "))
	}
	namespaces := result.resolved.InventoryPackages
	if len(namespaces) == 0 {
		namespaces = result.resolved.Packages
	}
	result.inventory, err = inspector.Inventory(ctx, adapter.Request{
		Library: result.library, Language: result.manifest.Language, Version: options.Version, Namespaces: namespaces,
		ArtifactPath: options.Artifact, CacheDirectory: options.Cache, InventoryPath: options.Inventory, Log: log,
	})
	if err != nil {
		return inspection{}, err
	}

	// A profile cannot score namespaces that were omitted from artifact inspection.
	for _, scope := range result.resolved.Packages {
		if !result.inventory.CoversPackage(scope) {
			return inspection{}, fmt.Errorf("inventory does not cover profile package %q; broaden inventoryPackages", scope.Name)
		}
	}
	return result, nil
}

func Measure(ctx context.Context, options Options, log io.Writer) (coverage.Report, error) {
	// Keep the report and optional inventory as separate published artifacts.
	if options.SaveInventory != "" {
		output, err := canonicalPath(options.Output)
		if err != nil {
			return coverage.Report{}, err
		}
		saved, err := canonicalPath(options.SaveInventory)
		if err != nil {
			return coverage.Report{}, err
		}
		if output == saved {
			return coverage.Report{}, fmt.Errorf("report and inventory destinations must be different")
		}
	}
	loaded, err := loadInputs(options)
	if err != nil {
		return coverage.Report{}, err
	}
	inspected, err := inspect(ctx, loaded, options, log)
	if err != nil {
		return coverage.Report{}, err
	}
	report := buildReport(inspected, options.Version)
	if options.SaveInventory != "" {
		if err := coverage.WriteJSON(options.SaveInventory, inspected.inventory); err != nil {
			return coverage.Report{}, err
		}
	}
	if err := coverage.WriteJSON(options.Output, report); err != nil {
		return coverage.Report{}, err
	}
	return report, nil
}

// buildReport scores an inspected release and attributes the result to its exact
// inputs, adapter, and runtime.
func buildReport(inspected inspection, version string) coverage.Report {
	inventory := inspected.inventory
	metadata := map[string]any{
		"toolVersion": Version, "library": inspected.library, "version": version, "detector": inspected.manifest.Detector,
		"generatedAt": time.Now().UTC().Format(time.RFC3339Nano), "artifactSha256": inventory.ArtifactSHA256,
		"inventoryRuntime": inventory.Runtime, "inventoryAdapter": inventory.Adapter,
		"ruleManifestSha256": coverage.SHA256(inspected.ruleBytes), "profileSha256": coverage.SHA256(inspected.profileBytes),
	}
	if inventory.Language == "java" {
		metadata["inventoryJavaVersion"] = inventory.Runtime.Version
	}
	report := coverage.BuildReport(inventory, inspected.selection, inspected.resolved, metadata)
	report.ProfileReview = inspected.profile.Review(version)
	return report
}

// ReviewResult lists the profile decisions needed before a release can be marked reviewed.
type ReviewResult struct {
	SchemaVersion int                    `json:"schemaVersion"`
	Profile       string                 `json:"profile"`
	Library       string                 `json:"library"`
	Review        coverage.ProfileReview `json:"review"`
	Drift         coverage.Drift         `json:"drift"`
	// Candidates are unclassified types with the families their contracts suggest.
	Candidates      []Candidate `json:"candidates"`
	ArtifactSHA256  string      `json:"artifactSha256"`
	ArtifactVersion string      `json:"artifactVersion"`
}

type Candidate struct {
	Name        string   `json:"name"`
	Package     string   `json:"package"`
	EntryPoints []string `json:"entryPoints"`
}

// Review inspects one release and reports how its API differs from the profile's decisions.
func Review(ctx context.Context, options Options, log io.Writer) (ReviewResult, error) {
	loaded, err := loadInputs(options)
	if err != nil {
		return ReviewResult{}, err
	}
	inspected, err := inspect(ctx, loaded, options, log)
	if err != nil {
		return ReviewResult{}, err
	}
	inventory := inspected.inventory.ForProfile(inspected.resolved)
	algorithms := coverage.MeasureAlgorithms(inventory, coverage.Unmatched(inventory), inspected.resolved)
	result := ReviewResult{
		SchemaVersion: 1, Profile: inspected.profile.Name, Library: inspected.library.ID,
		Review: inspected.profile.Review(options.Version), Drift: algorithms.Drift, Candidates: []Candidate{},
		ArtifactSHA256: inspected.inventory.ArtifactSHA256, ArtifactVersion: inspected.inventory.ArtifactVersion,
	}
	namespaces := map[string]string{}
	for _, descriptor := range inventory.Types {
		namespaces[descriptor.Name] = descriptor.Namespace
	}
	for _, name := range algorithms.Drift.Unclassified {
		candidate := Candidate{Name: name, Package: namespaces[name], EntryPoints: []string{}}
		for _, member := range inventory.Members {
			if member.Owner == name && member.InProfile(inspected.resolved) && (member.Kind == "constructor" || member.Static) {
				candidate.EntryPoints = append(candidate.EntryPoints, coverage.Signature(member))
			}
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	if options.Output != "" {
		if err := coverage.WriteJSON(options.Output, result); err != nil {
			return ReviewResult{}, err
		}
	}
	return result, nil
}

func canonicalPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}

	// Resolve existing parents too, including symlinks above a new output directory.
	parent := filepath.Dir(absolute)
	if parent == absolute {
		return absolute, nil
	}
	parent, err = canonicalPath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

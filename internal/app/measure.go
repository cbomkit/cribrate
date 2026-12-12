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

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	csharpadapter "github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/csharp"
	goadapter "github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/golang"
	javaadapter "github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/java"
	pythonadapter "github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/python"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

const Version = "0.2.0"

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

	// Validate both public inputs before resolving a library or starting acquisition.
	var manifest coverage.Manifest
	ruleBytes, err := coverage.Load(options.Rules, "rule-manifest", &manifest)
	if err != nil {
		return coverage.Report{}, err
	}
	var profile coverage.Profile
	profileBytes, err := coverage.Load(options.Profile, "scope-profile", &profile)
	if err != nil {
		return coverage.Report{}, err
	}
	library, err := coverage.ProfileLibrary(manifest, profile)
	if err != nil {
		return coverage.Report{}, err
	}
	if profile.Language != manifest.Language {
		return coverage.Report{}, fmt.Errorf("profile language %q must match the rule manifest language %q", profile.Language, manifest.Language)
	}
	selected, err := coverage.SelectRules(manifest, library.ID, options.Version)
	if err != nil {
		return coverage.Report{}, err
	}

	// Ecosystem inspection is the only replaceable step in the measurement pipeline.
	inspector, ok := Adapters()[library.Adapter]
	if !ok {
		return coverage.Report{}, fmt.Errorf("unsupported ecosystem adapter %q; currently available: %s", library.Adapter, strings.Join(AdapterNames(), ", "))
	}
	namespaces := profile.InventoryPackages
	if namespaces == nil {
		namespaces = profile.Packages
	}
	inventory, err := inspector.Inventory(ctx, adapter.Request{
		Library: library, Language: manifest.Language, Version: options.Version, Namespaces: namespaces,
		ArtifactPath: options.Artifact, CacheDirectory: options.Cache, InventoryPath: options.Inventory, Log: log,
	})
	if err != nil {
		return coverage.Report{}, err
	}

	// A profile cannot score namespaces that were omitted from artifact inspection.
	for _, scope := range profile.Packages {
		if !coverage.CoversNamespace(scope, inventory.Namespaces, inventory.NamespaceSeparator) {
			return coverage.Report{}, fmt.Errorf("inventory does not cover profile package %q; broaden inventoryPackages", scope.Name)
		}
	}

	// Attribute results to the exact inputs, adapter, and runtime before publishing.
	metadata := map[string]any{
		"toolVersion": Version, "library": library, "version": options.Version, "detector": manifest.Detector,
		"generatedAt": time.Now().UTC().Format(time.RFC3339Nano), "artifactSha256": inventory.ArtifactSHA256,
		"inventoryRuntime": inventory.Runtime, "inventoryAdapter": inventory.Adapter,
		"ruleManifestSha256": coverage.SHA256(ruleBytes), "profileSha256": coverage.SHA256(profileBytes),
	}
	if inventory.Language == "java" {
		metadata["inventoryJavaVersion"] = inventory.Runtime.Version
	}
	report := coverage.BuildReport(inventory, selected, profile, metadata)
	if options.SaveInventory != "" {
		if err := coverage.WriteJSON(options.SaveInventory, inventory); err != nil {
			return coverage.Report{}, err
		}
	}
	if err := coverage.WriteJSON(options.Output, report); err != nil {
		return coverage.Report{}, err
	}
	return report, nil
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

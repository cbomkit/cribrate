// Package cli connects validated inputs, ecosystem adapters, and JSON reporting.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	javaadapter "github.com/cbomkit/cbomkit-coverage-cli/internal/adapter/java"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

const Version = "0.1.0"

type Options struct {
	Rules         string
	Profile       string
	Version       string
	Output        string
	Jar           string
	Cache         string
	Inventory     string
	SaveInventory string
}

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Keep operational output separate from the percentage consumed by scripts.
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: cbomkit-coverage measure [flags] | validate <kind> <file>")
		return 2
	}
	var err error
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, "usage: cbomkit-coverage measure [flags] | validate <rule-manifest|scope-profile|api-inventory> <file>")
		return 0
	case "--version":
		fmt.Fprintln(stdout, Version)
		return 0
	case "validate":
		if len(args) != 3 {
			err = fmt.Errorf("usage: cbomkit-coverage validate <rule-manifest|scope-profile|api-inventory> <file>")
			break
		}
		data, readErr := os.ReadFile(args[2])
		err = readErr
		if err == nil {
			err = coverage.Validate(data, args[1])
		}
		if err == nil {
			fmt.Fprintf(stdout, "Valid %s\n", args[1])
		}
	case "measure":
		flags := flag.NewFlagSet("measure", flag.ContinueOnError)
		flags.SetOutput(stderr)
		var options Options
		home, _ := os.UserHomeDir()
		flags.StringVar(&options.Rules, "rules", "", "Detector rule manifest (required)")
		flags.StringVar(&options.Profile, "profile", "", "Library scope profile (required)")
		flags.StringVar(&options.Version, "version", "", "Exact library release (required)")
		flags.StringVar(&options.Output, "output", "", "Coverage JSON destination (required)")
		flags.StringVar(&options.Jar, "jar", "", "Use an existing local Java artifact")
		flags.StringVar(&options.Cache, "cache", filepath.Join(home, ".cache", "cbomkit-coverage"), "Artifact cache")
		flags.StringVar(&options.Inventory, "inventory", "", "Reuse an inventory verified against --jar")
		flags.StringVar(&options.SaveInventory, "save-inventory", "", "Save versioned API metadata")
		if err = flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if err != nil {
			break
		}
		if flags.NArg() > 0 {
			err = fmt.Errorf("unexpected argument %q", flags.Arg(0))
			break
		}
		if options.Rules == "" || options.Profile == "" || options.Version == "" || options.Output == "" {
			err = fmt.Errorf("--rules, --profile, --version, and --output are required")
			break
		}
		var report coverage.Report
		report, err = Measure(ctx, options, stderr)
		if err != nil {
			break
		}
		if report.CoveragePercent == nil {
			fmt.Fprintln(stdout, "N/A")
		} else {
			fmt.Fprintf(stdout, "%.2f%%\n", *report.CoveragePercent)
		}
		fmt.Fprintf(stderr, "JSON gaps saved to %s\n", options.Output)
		if report.Algorithms.Provisional {
			fmt.Fprintf(stderr, "Scope is provisional: %d types need classification\n", report.Algorithms.Unclassified)
		}
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintf(stderr, "cbomkit-coverage: %v\n", err)
		return 2
	}
	return 0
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
	library, err := coverage.LibraryFor(manifest, profile.Library)
	if err != nil {
		return coverage.Report{}, err
	}
	if profile.Language != manifest.Language {
		return coverage.Report{}, fmt.Errorf("profile language must match the rule manifest")
	}
	selected, err := coverage.SelectRules(manifest, library.ID, options.Version)
	if err != nil {
		return coverage.Report{}, err
	}

	// Ecosystem inspection is the only replaceable step in the measurement pipeline.
	var inspector adapter.Adapter
	switch library.Adapter {
	case "java":
		inspector = javaadapter.Adapter{}
	default:
		return coverage.Report{}, fmt.Errorf("unsupported ecosystem adapter %q; currently available: java", library.Adapter)
	}
	namespaces := profile.InventoryPackages
	if namespaces == nil {
		namespaces = profile.Packages
	}
	inventory, err := inspector.Inventory(ctx, adapter.Request{
		Library: library, Language: manifest.Language, Version: options.Version, Namespaces: namespaces,
		ArtifactPath: options.Jar, CacheDirectory: options.Cache, InventoryPath: options.Inventory, Log: log,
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
		"inventoryJavaVersion": inventory.Runtime.Version, "inventoryRuntime": inventory.Runtime,
		"inventoryAdapter": inventory.Adapter, "ruleManifestSha256": coverage.SHA256(ruleBytes), "profileSha256": coverage.SHA256(profileBytes),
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

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/app"
	"github.com/cbomkit/cribrate/internal/coverage"
)

func commandFixture(t *testing.T) (app.Options, []string) {
	t.Helper()

	// Copy shared contracts so each command can mutate its own input files.
	root := t.TempDir()
	for _, kind := range []string{"rule-manifest", "scope-profile", "api-inventory"} {
		data, err := os.ReadFile(filepath.Join("..", "testdata", kind+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, kind+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Pair the checksum-bound inventory with its fixture artifact and output paths.
	options := app.Options{
		Rules: filepath.Join(root, "rule-manifest.json"), Profile: filepath.Join(root, "scope-profile.json"),
		Inventory: filepath.Join(root, "api-inventory.json"), Artifact: filepath.Join(root, "fixture.jar"), Version: "1.81",
		Output: filepath.Join(root, "report.json"), SaveInventory: filepath.Join(root, "saved-api.json"),
	}
	if err := os.WriteFile(options.Artifact, []byte("fixture artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	return options, measureArgs(options)
}

func TestPercentageAndJSONFromVersionedInventory(t *testing.T) {
	// Exercise percentage output and saved JSON through Cobra's command entry point.
	options, args := commandFixture(t)
	var stdout, stderr bytes.Buffer
	if err := Execute(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatalf("command failed: %v; stderr: %s", err, &stderr)
	}
	if stdout.String() != "100.00%\n" {
		t.Fatalf("unexpected stdout: %q", &stdout)
	}

	// Verify both the report contents and the independently reusable inventory contract.
	data, err := os.ReadFile(options.Output)
	if err != nil {
		t.Fatal(err)
	}
	var report coverage.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if *report.CoveragePercent != 100 || len(report.Gaps.Missing) != 0 || !report.RuleSelection.VersionAware || report.RuleSelection.SelectedRules != 1 {
		t.Fatalf("incorrect report: %+v", report)
	}
	if _, err := coverage.Load(options.SaveInventory, "api-inventory", &coverage.Inventory{}); err != nil {
		t.Fatalf("saved inventory violates contract: %v", err)
	}
}

func TestInvalidRequestsPublishNoReport(t *testing.T) {
	// Preserve rejection behavior at the command boundary before any report is published.
	tests := []struct {
		name   string
		change func(*testing.T, *app.Options)
		want   string
	}{
		{"same destinations", func(t *testing.T, o *app.Options) { o.SaveInventory = o.Output }, "destinations must be different"},
		{"invalid profile before acquisition", func(t *testing.T, o *app.Options) {
			writeBytes(t, o.Profile, []byte("{}"))
			o.Artifact = "absent.jar"
		}, "scope-profile"},
		{"profile scope omitted from inventory", func(t *testing.T, o *app.Options) {
			mutateDocument(t, o.Profile, func(d map[string]any) {
				d["packages"] = []any{map[string]any{"name": "omitted", "recursive": true}}
				d["inventoryPackages"] = []any{map[string]any{"name": "example", "recursive": true}}
			})
		}, "does not cover profile package"},
		{"checksum mismatch", func(t *testing.T, o *app.Options) { writeBytes(t, o.Artifact, []byte("changed artifact")) }, "checksum does not match"},
		{"wrong version", func(t *testing.T, o *app.Options) { o.Version = "1.82" }, "differs from the requested version"},
		{"qualified version", func(t *testing.T, o *app.Options) { o.Version = "1.81-rc1" }, "numeric library version"},
		{"inventory without original jar", func(t *testing.T, o *app.Options) { o.Artifact = "" }, "requires the original --artifact"},
		{"wrong library", func(t *testing.T, o *app.Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["library"].(map[string]any)["id"] = "other" })
		}, "inventory library differs"},
		{"narrow namespace cache", func(t *testing.T, o *app.Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["namespaces"].([]any)[0].(map[string]any)["recursive"] = false })
		}, "lacks a requested package"},
		{"unsupported inventory version", func(t *testing.T, o *app.Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["schemaVersion"] = 4 })
		}, "api-inventory"},
		{"unsupported adapter version", func(t *testing.T, o *app.Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["adapter"].(map[string]any)["version"] = "2" })
		}, "supported java adapter v1"},
		{"wrong inventory language", func(t *testing.T, o *app.Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["language"] = "python" })
		}, "supported java adapter v1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options, _ := commandFixture(t)
			test.change(t, &options)
			err := Execute(context.Background(), measureArgs(options), io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
			if _, err := os.Stat(options.Output); !os.IsNotExist(err) {
				t.Fatal("failed measurement published a report")
			}
		})
	}
}

func TestProvisionalAndEmptyDenominator(t *testing.T) {
	options, args := commandFixture(t)
	mutateDocument(t, options.Profile, func(d map[string]any) { d["families"] = map[string]any{"Unrelated": []string{"Other"}} })
	var stdout, stderr bytes.Buffer
	if err := Execute(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatalf("command failed: %v; stderr: %s", err, &stderr)
	}
	if stdout.String() != "N/A\n" || !strings.Contains(stderr.String(), "1 types need classification") {
		t.Fatalf("unexpected output: %s %s", &stdout, &stderr)
	}
}

func TestValidationAndArgumentErrors(t *testing.T) {
	// Run successful validation and parser failures through the same command entry point.
	options, _ := commandFixture(t)
	tests := []struct {
		name      string
		args      []string
		wantError bool
		stdout    string
	}{
		{"manifest validation", []string{"validate", "rule-manifest", options.Rules}, false, "Valid rule-manifest\n"},
		{"profile validation", []string{"validate", "scope-profile", options.Profile}, false, "Valid scope-profile\n"},
		{"inventory validation", []string{"validate", "api-inventory", options.Inventory}, false, "Valid api-inventory\n"},
		{"tool version", []string{"--version"}, false, app.Version + "\n"},
		{"missing required flags", []string{"measure"}, true, ""},
		{"unknown flag", []string{"measure", "--unknown"}, true, ""},
		{"unexpected positional argument", []string{"measure", "extra"}, true, ""},
		{"missing validation file", []string{"validate", "rule-manifest"}, true, ""},
		{"unknown contract", []string{"validate", "unknown", options.Profile}, true, ""},
		{"unknown command", []string{"unknown"}, true, ""},
		{"no command", nil, true, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := Execute(context.Background(), test.args, &stdout, &stderr)
			if (err != nil) != test.wantError || stdout.String() != test.stdout {
				t.Fatalf("got error %v, stdout %q, stderr %q", err, &stdout, &stderr)
			}
			if test.name == "no command" && !strings.Contains(err.Error(), "a command is required") {
				t.Fatalf("empty arguments inherited process flags: %v", err)
			}
		})
	}
}

func TestCommandHelp(t *testing.T) {
	// Help must work without required flags and describe each command's own interface.
	tests := []struct {
		args     []string
		contains []string
	}{
		{[]string{"--help"}, []string{"measure", "check", "review", "validate"}},
		{[]string{"help"}, []string{"measure", "check", "review", "validate"}},
		{[]string{"review", "--help"}, []string{"--rules", "--profile", "--version", "--strict", "reviewedVersions"}},
		{[]string{"measure", "--help"}, []string{"--rules", "--profile", "--version", "--save-inventory"}},
		{[]string{"check", "--help"}, []string{"--rules", "--profiles", "--baseline", "--update", "--save", "--fail-on", "--summary", "Exit status"}},
		{[]string{"validate", "--help"}, []string{"rule-manifest", "scope-profile", "api-inventory", "coverage-baseline"}},
	}
	for _, test := range tests {
		var stdout, stderr bytes.Buffer
		if err := Execute(context.Background(), test.args, &stdout, &stderr); err != nil {
			t.Fatalf("help failed: %v", err)
		}
		for _, expected := range test.contains {
			if !strings.Contains(stdout.String(), expected) {
				t.Fatalf("help for %v lacks %q: %s", test.args, expected, &stdout)
			}
		}
		if stderr.Len() != 0 {
			t.Fatalf("help emitted diagnostics: %s", &stderr)
		}
	}
}

func TestCommandInvocationsDoNotShareFlags(t *testing.T) {
	// A successful invocation must not make a later missing required flag appear supplied.
	options, args := commandFixture(t)
	if err := Execute(context.Background(), args, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}

	// Omit --rules entirely so Cobra's required-flag tracking is checked too.
	if err := Execute(context.Background(), append([]string{"measure"}, args[3:]...), io.Discard, io.Discard); err == nil {
		t.Fatal("missing required flag was accepted")
	}
	options.Rules = ""
	if err := Execute(context.Background(), measureArgs(options), io.Discard, io.Discard); err == nil {
		t.Fatal("explicitly empty required flag was accepted")
	}
}

func TestDestinationSymlinkAlias(t *testing.T) {
	options, _ := commandFixture(t)
	alias := filepath.Join(filepath.Dir(options.Output), "alias")
	if err := os.Symlink(filepath.Dir(options.Output), alias); err != nil {
		t.Fatal(err)
	}
	options.SaveInventory = filepath.Join(alias, filepath.Base(options.Output))
	if err := Execute(context.Background(), measureArgs(options), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "destinations must be different") {
		t.Fatalf("symlink alias accepted: %v", err)
	}
}

func mutateDocument(t *testing.T, path string, mutate func(map[string]any)) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	mutate(document)
	if err := coverage.WriteJSON(path, document); err != nil {
		t.Fatal(err)
	}
}

func writeBytes(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func measureArgs(options app.Options) []string {
	return []string{"measure", "--rules", options.Rules, "--profile", options.Profile, "--version", options.Version, "--artifact", options.Artifact, "--inventory", options.Inventory, "--output", options.Output, "--save-inventory", options.SaveInventory}
}

func reviewArgs(options app.Options, extra ...string) []string {
	return append([]string{"review", "--rules", options.Rules, "--profile", options.Profile, "--version", options.Version, "--artifact", options.Artifact, "--inventory", options.Inventory}, extra...)
}

func TestPythonProfiledFunctionsAndAliases(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("Python unavailable: %v", err)
	}
	options, _ := commandFixture(t)
	options.Inventory, options.Artifact = "", t.TempDir()
	writeBytes(t, filepath.Join(options.Artifact, "PKG-INFO"), []byte("Name: example\nVersion: 1.81\n"))
	writeBytes(t, filepath.Join(options.Artifact, "example.pyi"), []byte(`
from os import urandom
__all__ = ["random"]
random = urandom
def new() -> bytes: ...
`))
	writeBytes(t, filepath.Join(options.Artifact, "example.py"), []byte(`
raise RuntimeError("must not execute")
def new(other): pass
def mask(seed, length): pass
def helper(): pass
`))
	mutateDocument(t, options.Rules, func(d map[string]any) {
		d["language"] = "python"
		rule := d["rules"].([]any)[0].(map[string]any)
		rule["owners"], rule["names"] = []string{"example"}, []string{"new"}
	})
	mutateDocument(t, options.Profile, func(d map[string]any) {
		d["language"], d["typeSelection"] = "python", "explicit"
		d["artifact"] = map[string]any{"ecosystem": "pypi", "coordinates": "example"}
		d["reviewedVersions"] = []string{options.Version}
		d["explicitTypes"] = map[string]any{"example": map[string]any{
			"family": "Digest", "reason": "Module API", "methodsOnly": true,
			"methods": []any{"new", map[string]any{"name": "helper", "since": "2.0"}},
		}}
	})
	report, err := app.Measure(context.Background(), options, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Members) != 1 || report.Members[0].Name != "new" || report.Members[0].Status != "direct" || report.Algorithms.Drift.Count != 0 {
		t.Fatalf("unexpected selected members: %+v, drift: %+v", report.Members, report.Algorithms.Drift)
	}

	// Reuse the same bytes with a different selection and no interpreter.
	options.Inventory = options.SaveInventory
	t.Setenv("CRIBRATE_PYTHON", filepath.Join(t.TempDir(), "absent"))
	mutateDocument(t, options.Profile, func(d map[string]any) {
		d["explicitTypes"].(map[string]any)["example"].(map[string]any)["methods"] = []string{"mask"}
	})
	if err := Execute(context.Background(), reviewArgs(options, "--strict"), io.Discard, io.Discard); err != nil {
		t.Fatalf("saved inventory lost sibling definition: %v", err)
	}
	mutateDocument(t, options.Profile, func(d map[string]any) {
		d["explicitTypes"].(map[string]any)["example"].(map[string]any)["methods"] = []string{"random"}
	})
	var stdout bytes.Buffer
	if err := Execute(context.Background(), reviewArgs(options, "--strict", "--output", options.Output), &stdout, io.Discard); err == nil {
		t.Fatal("strict review accepted an unknown external signature")
	}
	var result app.ReviewResult
	data, err := os.ReadFile(options.Output)
	if err != nil || json.Unmarshal(data, &result) != nil || result.Drift.Count != 1 || len(result.Drift.MissingMethods) != 0 ||
		result.Drift.UnresolvedAliases["example.random"] != "os.urandom" || !strings.Contains(stdout.String(), "example.random -> os.urandom") {
		t.Fatalf("expected a specific unresolved alias: %s\n%s", &stdout, data)
	}
}

func TestProfileReviewStatus(t *testing.T) {
	// Without reviewed versions, measurement still succeeds but says so on stderr.
	options, args := commandFixture(t)
	var stdout, stderr bytes.Buffer
	if err := Execute(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "no reviewed versions") {
		t.Fatalf("missing review notice: %s", &stderr)
	}

	// A reviewed release measures quietly and passes strict review.
	mutateDocument(t, options.Profile, func(d map[string]any) { d["reviewedVersions"] = []string{"1.81"} })
	stdout.Reset()
	stderr.Reset()
	if err := Execute(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stderr.String(), "reviewed") || strings.Contains(stderr.String(), "drift") {
		t.Fatalf("unexpected notice for a reviewed release: %s", &stderr)
	}
	stdout.Reset()
	if err := Execute(context.Background(), reviewArgs(options, "--strict"), &stdout, io.Discard); err != nil {
		t.Fatalf("strict review failed: %v\n%s", err, &stdout)
	}
	if !strings.Contains(stdout.String(), "example 1.81: reviewed") || !strings.Contains(stdout.String(), "No drift") {
		t.Fatalf("review output: %s", &stdout)
	}

	// Stale decisions are drift; strict review fails while plain review reports them.
	mutateDocument(t, options.Profile, func(d map[string]any) {
		d["excludedTypes"] = map[string]any{"example.Removed": map[string]any{"reason": "Helper", "since": "1.0"}}
	})
	output := filepath.Join(filepath.Dir(options.Output), "review.json")
	stdout.Reset()
	if err := Execute(context.Background(), reviewArgs(options, "--output", output), &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "Excluded types absent from this release (1)") {
		t.Fatalf("drift not listed: %s", &stdout)
	}
	var result app.ReviewResult
	data, err := os.ReadFile(output)
	if err != nil || json.Unmarshal(data, &result) != nil || result.Drift.Count != 1 {
		t.Fatalf("review JSON: %s %v", data, err)
	}
	if err := Execute(context.Background(), reviewArgs(options, "--strict"), io.Discard, io.Discard); err == nil {
		t.Fatal("strict review accepted drift")
	}

	// Decisions bounded to other releases do not apply.
	mutateDocument(t, options.Profile, func(d map[string]any) {
		d["excludedTypes"] = map[string]any{"example.Removed": map[string]any{"reason": "Helper", "until": "1.0"}}
	})
	if err := Execute(context.Background(), reviewArgs(options, "--strict"), io.Discard, io.Discard); err != nil {
		t.Fatalf("out-of-range decision counted as drift: %v", err)
	}

	// Inverted bounds fail validation before acquisition.
	mutateDocument(t, options.Profile, func(d map[string]any) {
		d["excludedTypes"] = map[string]any{"example.Removed": map[string]any{"reason": "Helper", "since": "2.0", "until": "1.0"}}
	})
	if err := Execute(context.Background(), args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "must precede") {
		t.Fatalf("inverted bounds accepted: %v", err)
	}
}

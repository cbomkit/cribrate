package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

func commandFixture(t *testing.T) (Options, []string) {
	t.Helper()
	root := t.TempDir()
	for _, kind := range []string{"rule-manifest", "scope-profile", "api-inventory"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", kind+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, kind+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	options := Options{
		Rules: filepath.Join(root, "rule-manifest.json"), Profile: filepath.Join(root, "scope-profile.json"),
		Inventory: filepath.Join(root, "api-inventory.json"), Jar: filepath.Join(root, "fixture.jar"), Version: "1.81",
		Output: filepath.Join(root, "report.json"), SaveInventory: filepath.Join(root, "saved-api.json"),
	}
	if err := os.WriteFile(options.Jar, []byte("fixture artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"measure", "--rules", options.Rules, "--profile", options.Profile, "--version", options.Version, "--jar", options.Jar, "--inventory", options.Inventory, "--output", options.Output, "--save-inventory", options.SaveInventory}
	return options, args
}

func TestPercentageAndJSONFromVersionedInventory(t *testing.T) {
	options, args := commandFixture(t)
	var stdout, stderr bytes.Buffer
	if status := Run(context.Background(), args, &stdout, &stderr); status != 0 {
		t.Fatalf("exit %d: %s", status, &stderr)
	}
	if stdout.String() != "100.00%\n" {
		t.Fatalf("unexpected stdout: %q", &stdout)
	}
	data, err := os.ReadFile(options.Output)
	if err != nil {
		t.Fatal(err)
	}
	var report coverage.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if *report.CoveragePercent != 100 || len(report.Gaps.Missing) != 0 || report.RuleSelection.VersionAware {
		t.Fatalf("incorrect report: %+v", report)
	}
	if _, err := coverage.Load(options.SaveInventory, "api-inventory", &coverage.Inventory{}); err != nil {
		t.Fatalf("saved inventory violates contract: %v", err)
	}
}

func TestInvalidRequestsPublishNoReport(t *testing.T) {
	tests := []struct {
		name   string
		change func(*testing.T, *Options)
		want   string
	}{
		{"same destinations", func(t *testing.T, o *Options) { o.SaveInventory = o.Output }, "destinations must be different"},
		{"invalid profile before acquisition", func(t *testing.T, o *Options) {
			writeBytes(t, o.Profile, []byte("{}"))
			o.Jar = "absent.jar"
		}, "scope-profile"},
		{"profile scope omitted from inventory", func(t *testing.T, o *Options) {
			mutateDocument(t, o.Profile, func(d map[string]any) {
				d["packages"] = []any{map[string]any{"name": "omitted", "recursive": true}}
				d["inventoryPackages"] = []any{map[string]any{"name": "example", "recursive": true}}
			})
		}, "does not cover profile package"},
		{"checksum mismatch", func(t *testing.T, o *Options) { writeBytes(t, o.Jar, []byte("changed artifact")) }, "checksum does not match"},
		{"wrong version", func(t *testing.T, o *Options) { o.Version = "1.82" }, "version differs"},
		{"qualified version", func(t *testing.T, o *Options) { o.Version = "1.81-rc1" }, "numeric library version"},
		{"inventory without original jar", func(t *testing.T, o *Options) { o.Jar = "" }, "requires the original --jar"},
		{"wrong library", func(t *testing.T, o *Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["library"].(map[string]any)["id"] = "other" })
		}, "inventory library differs"},
		{"narrow namespace cache", func(t *testing.T, o *Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["namespaces"].([]any)[0].(map[string]any)["recursive"] = false })
		}, "lacks a requested package"},
		{"unsupported inventory version", func(t *testing.T, o *Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["schemaVersion"] = 2 })
		}, "api-inventory"},
		{"unsupported adapter version", func(t *testing.T, o *Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["adapter"].(map[string]any)["version"] = "2" })
		}, "supported Java adapter v1"},
		{"wrong inventory language", func(t *testing.T, o *Options) {
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["language"] = "python" })
		}, "supported Java adapter v1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options, _ := commandFixture(t)
			test.change(t, &options)
			_, err := Measure(context.Background(), options, &bytes.Buffer{})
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
	if status := Run(context.Background(), args, &stdout, &stderr); status != 0 {
		t.Fatalf("exit %d: %s", status, &stderr)
	}
	if stdout.String() != "N/A\n" || !strings.Contains(stderr.String(), "1 types need classification") {
		t.Fatalf("unexpected output: %s %s", &stdout, &stderr)
	}
}

func TestValidationAndArgumentErrors(t *testing.T) {
	options, _ := commandFixture(t)
	tests := []struct {
		args   []string
		status int
		stdout string
	}{
		{[]string{"validate", "rule-manifest", options.Rules}, 0, "Valid rule-manifest\n"},
		{[]string{"validate", "scope-profile", options.Profile}, 0, "Valid scope-profile\n"},
		{[]string{"validate", "api-inventory", options.Inventory}, 0, "Valid api-inventory\n"},
		{[]string{"measure"}, 2, ""},
		{[]string{"measure", "--unknown"}, 2, ""},
		{[]string{"validate", "unknown", options.Profile}, 2, ""},
		{[]string{"unknown"}, 2, ""},
		{nil, 2, ""},
	}
	for _, test := range tests {
		var stdout, stderr bytes.Buffer
		if status := Run(context.Background(), test.args, &stdout, &stderr); status != test.status || stdout.String() != test.stdout {
			t.Fatalf("%v: got exit %d, stdout %q, stderr %q", test.args, status, &stdout, &stderr)
		}
	}
}

func TestDestinationSymlinkAlias(t *testing.T) {
	options, _ := commandFixture(t)
	alias := filepath.Join(filepath.Dir(options.Output), "alias")
	if err := os.Symlink(filepath.Dir(options.Output), alias); err != nil {
		t.Fatal(err)
	}
	options.SaveInventory = filepath.Join(alias, filepath.Base(options.Output))
	if _, err := Measure(context.Background(), options, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "destinations must be different") {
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

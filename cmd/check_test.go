package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/coverage"
)

// suiteFixture holds the inputs and baseline for an offline check.
type suiteFixture struct {
	root, rules, profiles, cache, baseline string
}

// newSuiteFixture seeds the artifact cache with two reviewed Go module releases.
func newSuiteFixture(t *testing.T) suiteFixture {
	t.Helper()
	root := t.TempDir()
	fixture := suiteFixture{root: root, rules: filepath.Join(root, "rules"), profiles: filepath.Join(root, "profiles"),
		cache: filepath.Join(root, "cache"), baseline: filepath.Join(root, "baseline.json")}
	source := "package cipher\n\nfunc NewCipher(key []byte) {}\n\nfunc NewOther(key []byte) {}\n"
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		writeModuleZip(t, filepath.Join(fixture.cache, "go", "example.com", "crypto", "@v", version+".zip"), "example.com/crypto@"+version, map[string]string{
			"go.mod": "module example.com/crypto\n\ngo 1.22\n", "cipher/cipher.go": source,
		})
	}
	writeDocument(t, filepath.Join(fixture.profiles, "example.json"), map[string]any{
		"schemaVersion": 1, "name": "Example module", "library": "example", "language": "go",
		"artifact": map[string]any{"ecosystem": "go", "coordinates": "example.com/crypto"}, "typeSelection": "explicit",
		"reviewedVersions": []string{"v1.1.0", "v1.0.0"},
		"packages":         []any{map[string]any{"name": "example.com/crypto/cipher", "recursive": false}},
		"families":         map[string]any{"Cipher": []string{"example.com/crypto/cipher"}}, "factoryMethods": []any{}, "supportingContracts": []any{}, "excludedTypes": map[string]any{}, "notes": []any{},
		"explicitTypes": map[string]any{"example.com/crypto/cipher": map[string]any{
			"family": "Cipher", "methodsOnly": true, "methods": []string{"NewCipher", "NewOther"}, "reason": "Example ciphers"}},
	})
	fixture.setRules(t, "NewCipher")
	return fixture
}

// setRules exports a manifest whose roots cover the named package functions.
func (f suiteFixture) setRules(t *testing.T, names ...string) {
	t.Helper()
	rules, roots := []any{}, []string{}
	for _, name := range names {
		rules = append(rules, map[string]any{
			"id": name, "owners": []string{"example.com/crypto/cipher"}, "names": []string{name}, "exactOwner": false,
			"argumentMode": "ordered", "parameters": []any{map[string]any{"type": "[]byte", "exact": false, "children": []any{}}},
			"namedParameters": false, "children": []any{}, "declaringRuleSet": "ExampleRules",
		})
		roots = append(roots, name)
	}
	writeDocument(t, filepath.Join(f.rules, "go.json"), map[string]any{
		"schemaVersion": 1, "language": "go", "roots": roots, "rules": rules,
		"detector": map[string]any{"name": "fixture", "revision": "fixture", "dirty": false, "ruleSet": "ExampleRules"},
		"ruleSets": []any{map[string]any{"id": "ExampleRules", "versions": map[string]any{"library": "example", "platform": false, "since": nil, "until": nil, "note": ""}}},
	})
}

func (f suiteFixture) checkArgs(extra ...string) []string {
	return append([]string{"check", "--rules", f.rules, "--profiles", f.profiles, "--baseline", f.baseline, "--cache", f.cache}, extra...)
}

func (f suiteFixture) check(t *testing.T, extra ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := Execute(context.Background(), f.checkArgs(extra...), &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func exitCode(err error) int {
	var exit *ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.Code
	}
	return 2
}

// TestReleaseVersion runs the release binary, since go test builds its own
// executable with different module metadata.
func TestReleaseVersion(t *testing.T) {
	tag := os.Getenv("CRIBRATE_TEST_RELEASE")
	if tag == "" {
		t.Skip("set CRIBRATE_TEST_RELEASE to check bin/cribrate against a release tag")
	}
	cli := filepath.Join("..", "bin", "cribrate")
	want := strings.TrimPrefix(tag, "v")
	out, err := exec.Command(cli, "--version").CombinedOutput()
	if err != nil || string(out) != want+"\n" {
		t.Fatalf("%s: --version = %q, want %q (error: %v)", tag, out, want, err)
	}

	f := newSuiteFixture(t)
	reports := filepath.Join(f.root, "reports")
	if out, err := exec.Command(cli, f.checkArgs("--update", "--reports", reports)...).CombinedOutput(); err != nil {
		t.Fatalf("check --update: %v\n%s", err, out)
	}
	baseline, err := coverage.LoadBaseline(f.baseline)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.ToolVersion != want {
		t.Fatalf("%s: baseline toolVersion = %q, want %q", tag, baseline.ToolVersion, want)
	}
	data, err := os.ReadFile(filepath.Join(reports, "example@v1.0.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report coverage.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if got := report.Metadata["toolVersion"]; got != want {
		t.Fatalf("%s: report metadata.toolVersion = %v, want %q", tag, got, want)
	}
}

func TestCheckGatesCoverageAgainstBaseline(t *testing.T) {
	f := newSuiteFixture(t)

	// A missing baseline is an error unless the run records one.
	if _, _, err := f.check(t); exitCode(err) != 2 || !strings.Contains(err.Error(), "create it with --update") {
		t.Fatalf("missing baseline: %v", err)
	}
	stdout, stderr, err := f.check(t, "--update")
	if err != nil || !strings.Contains(stderr, "Baseline saved") {
		t.Fatalf("create baseline: %v %s", err, stderr)
	}
	if !strings.Contains(stdout, "example@v1.0.0") || !strings.Contains(stdout, "added") {
		t.Fatalf("create output: %s", stdout)
	}
	created, err := os.ReadFile(f.baseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := coverage.Validate(created, "coverage-baseline"); err != nil {
		t.Fatalf("baseline violates its schema: %v", err)
	}
	baseline, _ := coverage.LoadBaseline(f.baseline)
	if len(baseline.Measurements) != 2 || baseline.Measurements[0].Version != "v1.0.0" || *baseline.Measurements[0].CoveragePercent != 100 {
		t.Fatalf("baseline measurements: %+v", baseline.Measurements)
	}

	// Unchanged coverage passes every policy and rewrites nothing.
	stdout, stderr, err = f.check(t, "--update")
	if err != nil || !strings.Contains(stderr, "Baseline is current") || !strings.Contains(stdout, "Coverage matches the baseline") {
		t.Fatalf("unchanged: %v %s %s", err, stdout, stderr)
	}
	if again, _ := os.ReadFile(f.baseline); !bytes.Equal(again, created) {
		t.Fatal("an unchanged measurement rewrote the baseline")
	}
	if _, _, err := f.check(t, "--fail-on", "change"); err != nil {
		t.Fatalf("unchanged failed --fail-on change: %v", err)
	}

	// Losing the rule fails with status 1, names the entry point, and keeps the baseline.
	f.setRules(t)
	comparisonPath := filepath.Join(f.root, "comparison.json")
	summaryPath := filepath.Join(f.root, "summary.md")
	proposed := filepath.Join(f.root, "proposed.json")
	stdout, _, err = f.check(t, "--output", comparisonPath, "--summary", summaryPath, "--save", proposed)
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "2 entry points lost") {
		t.Fatalf("regression: %v", err)
	}
	if !strings.Contains(stdout, "lost example.com/crypto/cipher NewCipher([]byte)") {
		t.Fatalf("regression output: %s", stdout)
	}
	if after, _ := os.ReadFile(f.baseline); !bytes.Equal(after, created) {
		t.Fatal("a gating check changed the baseline")
	}
	var comparison coverage.Comparison
	data, _ := os.ReadFile(comparisonPath)
	if err := json.Unmarshal(data, &comparison); err != nil || comparison.Status != coverage.StatusRegressed || comparison.Lost != 2 {
		t.Fatalf("comparison JSON: %s %v", data, err)
	}
	summary, _ := os.ReadFile(summaryPath)
	if !strings.Contains(string(summary), "Rule coverage regressed") || !strings.Contains(string(summary), "| <code>example@v1.1.0</code> | 0.00% | 100.00% | -100.00 | regressed") {
		t.Fatalf("summary: %s", summary)
	}
	if saved, err := coverage.LoadBaseline(proposed); err != nil || *saved.Measurements[0].CoveragePercent != 0 {
		t.Fatalf("saved baseline: %v", err)
	}

	// A policy of never reports without failing; --update records an accepted loss.
	if _, _, err := f.check(t, "--fail-on", "never"); err != nil {
		t.Fatalf("--fail-on never: %v", err)
	}
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatalf("--update over a regression: %v", err)
	}
	if _, _, err := f.check(t, "--update", "--fail-on", "regression"); err != nil {
		t.Fatalf("recorded loss still regressed: %v", err)
	}

	// Gains pass the default policy, fail --fail-on change, and list the entry points.
	f.setRules(t, "NewCipher", "NewOther")
	stdout, _, err = f.check(t, "--summary", summaryPath)
	if err != nil || !strings.Contains(stdout, "improved: 2 gained") {
		t.Fatalf("improvement: %v %s", err, stdout)
	}
	if _, _, err := f.check(t, "--fail-on", "change"); exitCode(err) != 1 || !strings.Contains(err.Error(), "rerun with --update") {
		t.Fatalf("improvement with --fail-on change: %v", err)
	}
	summary, _ = os.ReadFile(summaryPath)
	if !strings.Contains(string(summary), "Rule coverage regressed") || !strings.Contains(string(summary), "### Gained coverage") {
		t.Fatalf("summary was not appended: %s", summary)
	}
}

func TestCheckOpenSSLEntryPoints(t *testing.T) {
	o := opensslFixture(t, "cpp.json", "openssl-evp-digest.json")
	f := suiteFixture{root: o.Cache, rules: o.Rules, profiles: o.Profile, cache: o.Cache, baseline: filepath.Join(o.Cache, "baseline.json")}
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatal(err)
	}
	mutateDocument(t, f.rules, func(d map[string]any) {
		rule := d["rules"].([]any)[0].(map[string]any)
		rule["names"], rule["argumentMode"] = []string{"EVP_MD_fetch", "EVP_sha256"}, "any"
	})
	stdout, _, err := f.check(t)
	if err != nil || !strings.Contains(stdout, "improved: 1 gained") {
		t.Fatalf("second digest rule: %v, %s", err, stdout)
	}
	mutateDocument(t, f.rules, func(d map[string]any) {
		d["rules"].([]any)[0].(map[string]any)["owners"] = []string{}
	})
	stdout, _, err = f.check(t)
	if exitCode(err) != 1 || !strings.Contains(stdout, "lost libcrypto EVP_MD_fetch(") {
		t.Fatalf("owner-less rule: %v, %s", err, stdout)
	}
}

func TestCheckOpenSSLReleaseBounds(t *testing.T) {
	o := opensslVersionsFixture(t)
	f := suiteFixture{root: o.Cache, rules: o.Rules, profiles: o.Profile, cache: o.Cache, baseline: filepath.Join(o.Cache, "baseline.json")}
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.check(t, "--fail-on", "change"); err != nil {
		t.Fatal(err)
	}
	// A 3.x-only check would miss this misplaced lower bound entirely.
	mutateDocument(t, f.rules, func(d map[string]any) {
		d["ruleSets"].([]any)[1].(map[string]any)["versions"].(map[string]any)["since"] = "3.0"
	})
	output := filepath.Join(f.root, "comparison.json")
	if _, _, err := f.check(t, "--output", output); exitCode(err) != 1 {
		t.Fatalf("wrong SHA-3 lower bound passed: %v", err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var diff coverage.Comparison
	if err := json.Unmarshal(data, &diff); err != nil {
		t.Fatal(err)
	}
	versions := []string{"1.1.0", "1.1.0l", "1.1.1", "1.1.1w", "3.0.0"}
	if len(diff.Measurements) != len(versions) || diff.Lost != 2 || diff.Gained != 0 {
		t.Fatalf("unexpected comparison: %+v", diff)
	}
	for i, m := range diff.Measurements {
		if m.Version != versions[i] || m.Current == nil || m.Current.Drift != 0 {
			t.Fatalf("release order or drift: %+v", m)
		}
		if m.Version == "1.1.1" || m.Version == "1.1.1w" {
			if m.Status != coverage.StatusRegressed || len(m.Lost) != 1 || m.Lost[0] != (coverage.EntryPoint{Type: "libcrypto", EntryPoint: "EVP_sha3_256()"}) {
				t.Fatalf("missing SHA-3 loss: %+v", m)
			}
		} else if m.Status != coverage.StatusUnchanged {
			t.Fatalf("unrelated release changed: %+v", m)
		}
	}
}

func TestCheckTLSMacroArity(t *testing.T) {
	o := opensslFixture(t, "cpp-tls.json", "openssl-tls.json")
	f := suiteFixture{root: o.Cache, rules: o.Rules, profiles: o.Profile, cache: o.Cache, baseline: filepath.Join(o.Cache, "baseline.json")}
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatal(err)
	}
	mutateDocument(t, f.rules, func(d map[string]any) {
		rules := d["rules"].([]any)
		index := maps.Clone(rules[2].(map[string]any))
		arg := index["parameters"].([]any)[0]
		index["id"], index["names"], index["parameters"] = "index", []string{"SSL_get_ex_new_index"}, []any{arg, arg, arg, arg, arg}
		d["rules"] = append(rules, index)
		d["roots"] = append(d["roots"].([]any), "index")
	})
	if stdout, _, err := f.check(t, "--update"); err != nil || !strings.Contains(stdout, "improved: 1 gained") {
		t.Fatalf("public macro arity: %v, %s", err, stdout)
	}
	// The helpers take four and six arguments, but the public macros take two
	// and five. Both must be lost, even with other libssl matches remaining.
	mutateDocument(t, f.rules, func(d map[string]any) {
		rules := d["rules"].([]any)
		arg := rules[2].(map[string]any)["parameters"].([]any)[0]
		rules[2].(map[string]any)["parameters"] = []any{arg, arg, arg, arg}
		rules[3].(map[string]any)["parameters"] = []any{arg, arg, arg, arg, arg, arg}
	})
	stdout, _, err := f.check(t)
	if exitCode(err) != 1 || !strings.Contains(stdout, "lost libssl SSL_CTX_set_min_proto_version(*, *)") ||
		!strings.Contains(stdout, "lost libssl SSL_get_ex_new_index(*, *, *, *, *)") {
		t.Fatalf("helper arities matched wrappers: %v, %s", err, stdout)
	}
}

func TestCheckSeparatesScopeChangesFromRegressions(t *testing.T) {
	f := newSuiteFixture(t)
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatal(err)
	}

	// Removing a covered entry point from the profile lowers no coverage it still scores.
	mutateDocument(t, filepath.Join(f.profiles, "example.json"), func(d map[string]any) {
		explicit := d["explicitTypes"].(map[string]any)["example.com/crypto/cipher"].(map[string]any)
		explicit["methods"] = []string{"NewOther"}
	})
	stdout, _, err := f.check(t)
	if err != nil || !strings.Contains(stdout, "changed: 0 in scope, 1 out of scope") {
		t.Fatalf("scope edit: %v %s", err, stdout)
	}

	// Dropping a reviewed release removes its measurement without failing.
	mutateDocument(t, filepath.Join(f.profiles, "example.json"), func(d map[string]any) { d["reviewedVersions"] = []string{"v1.1.0"} })
	stdout, _, err = f.check(t)
	if err != nil || !strings.Contains(stdout, "example@v1.0.0") || !strings.Contains(stdout, "removed") {
		t.Fatalf("removed release: %v %s", err, stdout)
	}
}

func TestCheckRejectsIncompleteSuites(t *testing.T) {
	f := newSuiteFixture(t)
	tests := []struct {
		name   string
		change func()
		want   string
	}{
		{"profile without manifest", func() {
			mutateDocument(t, filepath.Join(f.rules, "go.json"), func(d map[string]any) { d["language"] = "java" })
		}, "needs a go rule manifest"},
		{"duplicate manifest language", func() {
			data, _ := os.ReadFile(filepath.Join(f.rules, "go.json"))
			writeBytes(t, filepath.Join(f.rules, "other.json"), data)
		}, "both export language go"},
		{"unreviewed profile", func() {
			mutateDocument(t, filepath.Join(f.profiles, "example.json"), func(d map[string]any) { delete(d, "reviewedVersions") })
		}, "lists no reviewedVersions"},
		{"failed inspection", func() {
			writeBytes(t, filepath.Join(f.cache, "go", "example.com", "crypto", "@v", "v1.0.0.zip"), []byte("corrupt"))
		}, "measure example@v1.0.0"},
		{"invalid baseline", func() { writeBytes(t, f.baseline, []byte(`{"schemaVersion": 1}`)) }, "coverage-baseline"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f = newSuiteFixture(t)
			if _, _, err := f.check(t, "--update"); err != nil {
				t.Fatal(err)
			}
			test.change()
			_, _, err := f.check(t)
			if exitCode(err) != 2 || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected status 2 with %q, got %v", test.want, err)
			}
		})
	}
}

func TestCheckFlagsProtectTheBaseline(t *testing.T) {
	f := newSuiteFixture(t)
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.check(t, "--update", "--save", filepath.Join(f.root, "other.json")); err == nil {
		t.Fatal("--update and --save were accepted together")
	}
	if _, _, err := f.check(t, "--fail-on", "sometimes"); err == nil || !strings.Contains(err.Error(), "--fail-on must be one of") {
		t.Fatalf("unknown policy: %v", err)
	}

	// Only --update may change the committed baseline, including through a symlink.
	alias := filepath.Join(f.root, "alias.json")
	if err := os.Symlink(f.baseline, alias); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(f.baseline)
	for _, flag := range []string{"--save", "--output", "--summary"} {
		if _, _, err := f.check(t, flag, alias); exitCode(err) != 2 || !strings.Contains(err.Error(), "must not overwrite --baseline") {
			t.Fatalf("%s accepted the baseline path: %v", flag, err)
		}
	}
	if after, _ := os.ReadFile(f.baseline); !bytes.Equal(after, original) {
		t.Fatal("a rejected destination changed the baseline")
	}
}

func TestCheckRequiresBaselineUnlessUpdating(t *testing.T) {
	f := newSuiteFixture(t)
	if _, _, err := f.check(t, "--update"); err != nil {
		t.Fatal(err)
	}

	// Deleting the baseline must not hide a loss, even when a new baseline is saved.
	f.setRules(t)
	if err := os.Remove(f.baseline); err != nil {
		t.Fatal(err)
	}
	proposed := filepath.Join(f.root, "proposed.json")
	if _, _, err := f.check(t, "--save", proposed); exitCode(err) != 2 || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing baseline with --save: %v", err)
	}
	if _, err := os.Stat(proposed); !os.IsNotExist(err) {
		t.Fatal("a failed check saved a baseline")
	}

	// An unreadable baseline, such as one with merge conflict markers, is replaced by --update.
	writeBytes(t, f.baseline, []byte("<<<<<<< ours\n{}\n=======\n{}\n>>>>>>> theirs\n"))
	if _, _, err := f.check(t); exitCode(err) != 2 {
		t.Fatalf("conflicted baseline accepted: %v", err)
	}
	_, stderr, err := f.check(t, "--update")
	if err != nil || !strings.Contains(stderr, "is invalid and will be replaced") {
		t.Fatalf("conflicted baseline not replaced: %v %s", err, stderr)
	}
	if _, err := coverage.LoadBaseline(f.baseline); err != nil {
		t.Fatalf("replacement baseline: %v", err)
	}

	// --fail-on change also detects a baseline whose bytes differ from the measurement.
	mutateDocument(t, f.baseline, func(d map[string]any) { d["toolVersion"] = "0.0.1" })
	stdout, _, err := f.check(t)
	if err != nil || !strings.Contains(stdout, "measured by cribrate 0.0.1 and this check by "+NewRootCommand().Version+";") {
		t.Fatalf("expected a version warning under the default policy: %v\n%s", err, stdout)
	}
	if _, _, err := f.check(t, "--fail-on", "change"); exitCode(err) != 1 || !strings.Contains(err.Error(), "cribrate version differs") {
		t.Fatalf("stale baseline passed --fail-on change: %v", err)
	}
}

func writeDocument(t *testing.T, path string, document any) {
	t.Helper()
	if err := coverage.WriteJSON(path, document); err != nil {
		t.Fatal(err)
	}
}

// writeModuleZip packs files in the module proxy layout, module@version/<files>.
func writeModuleZip(t *testing.T, path, prefix string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range files {
		entry, err := writer.Create(prefix + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, path, buffer.Bytes())
}

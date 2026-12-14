package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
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
			mutateDocument(t, o.Inventory, func(d map[string]any) { d["schemaVersion"] = 5 })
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

func opensslInputs(t *testing.T, rules, profile string) app.Options {
	t.Helper()
	root := t.TempDir()
	options := app.Options{
		Cache: root, Rules: filepath.Join(root, rules), Profile: filepath.Join(root, profile),
		Output: filepath.Join(root, "report.json"), SaveInventory: filepath.Join(root, "inventory.json"),
	}
	for _, file := range []string{options.Rules, options.Profile} {
		data, err := os.ReadFile(filepath.Join("..", "testdata", filepath.Base(file)))
		if err != nil {
			t.Fatal(err)
		}
		writeBytes(t, file, data)
	}
	return options
}

// opensslFixture pairs the example inputs with a cached OpenSSL source release.
func opensslFixture(t *testing.T, rules, profile string) app.Options {
	t.Helper()
	options := opensslInputs(t, rules, profile)
	options.Version = "3.6.0"
	options.Artifact = cacheOpenSSL(t, options.Cache, options.Version, map[string]string{
		"VERSION.dat": "MAJOR=3\nMINOR=6\nPATCH=0\n",
		"util/libcrypto.num": `EVP_MD_fetch 4715 3_0_0 EXIST::FUNCTION:
EVP_Q_digest 4716 3_0_0 EXIST::FUNCTION:
EVP_get_digestbyname 4717 3_0_0 EXIST::FUNCTION:
EVP_sha256 4718 3_0_0 EXIST::FUNCTION:
outside 4719 3_0_0 EXIST::FUNCTION:EC
CRYPTO_get_ex_new_index 2278 3_0_0 EXIST::FUNCTION:
`,
		"util/libssl.num": `SSL_CTX_ctrl 223 3_0_0 EXIST::FUNCTION:
TLS_client_method 304 3_0_0 EXIST::FUNCTION:
SSL_CTX_new 313 3_0_0 EXIST::FUNCTION:
SSL_new 355 3_0_0 EXIST::FUNCTION:
SSL_get_servername 138 3_0_0 EXIST::FUNCTION:
`,
		"include/openssl/ssl.h.in": `__owur const SSL_METHOD *TLS_client_method(void);
__owur SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
SSL *SSL_new(SSL_CTX *ctx);
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);
# define SSL_CTX_set_min_proto_version(ctx, version) \
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, version, NULL)
#define SSL_get_ex_new_index(l, p, newf, dupf, freef) \
    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL, l, p, newf, dupf, freef)
`,
		"include/openssl/tls1.h": "const char *SSL_get_servername(const SSL *s, const int type);",
		"include/openssl/crypto.h.in": `int CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
    CRYPTO_EX_new *new_func, CRYPTO_EX_dup *dup_func, CRYPTO_EX_free *free_func);
`,
		"include/openssl/evp.h": `EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties);
int EVP_Q_digest(OSSL_LIB_CTX *, const char *, const char *, const void *, size_t, unsigned char *, size_t *);
const EVP_MD *EVP_get_digestbyname(const char *name);
const EVP_MD *EVP_sha256(void);
#define EVP_get_digestbynid(a) EVP_get_digestbyname(OBJ_nid2sn(a))
`,
		"include/openssl/other.h": "void outside(void);\nconst EVP_MD *EVP_sha256(void);",
		"include/openssl/empty.h": "typedef int number;\n",
	})
	return options
}

func cacheOpenSSL(t *testing.T, cache, version string, files map[string]string) string {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressed)
	for name, content := range files {
		if err := writer.WriteHeader(&tar.Header{Name: "openssl-" + version + "/" + name, Size: int64(len(content)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(cache, "openssl", version, "openssl-"+version+".tar.gz")
	if err := os.MkdirAll(filepath.Dir(artifact), 0755); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, artifact, buffer.Bytes())
	writeBytes(t, artifact+".sha256", []byte(coverage.SHA256(buffer.Bytes())))
	return artifact
}

func opensslVersionsFixture(t *testing.T) app.Options {
	t.Helper()
	o := opensslInputs(t, "cpp-evp-versions.json", "openssl-evp-versions.json")
	for version, number := range map[string]string{
		"1.1.0": "0x1010000fL", "1.1.0l": "0x101000cfL", "1.1.1": "0x1010100fL", "1.1.1w": "0x1010117fL", "3.0.0": "",
	} {
		files := map[string]string{}
		exports := "EVP_get_digestbyname 2435 1_1_0 EXIST::FUNCTION:\nEVP_sha256 2569 1_1_0 EXIST::FUNCTION:\n"
		header := "const EVP_MD *EVP_get_digestbyname(const char *name);\nconst EVP_MD *EVP_sha256(void);\n"
		if !strings.HasPrefix(version, "1.1.0") {
			exports += "EVP_sha3_256 4325 1_1_1 EXIST::FUNCTION:\n"
			header += "const EVP_MD *EVP_sha3_256(void);\n"
		}
		if version == "3.0.0" {
			files["VERSION.dat"] = "MAJOR=3\nMINOR=0\nPATCH=0\n"
			exports += "EVP_MD_fetch 4715 3_0_0 EXIST::FUNCTION:\nEVP_Q_digest 4716 3_0_0 EXIST::FUNCTION:\n"
			header += `EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *, const char *, const char *);
int EVP_Q_digest(OSSL_LIB_CTX *, const char *, const char *, const void *, size_t, unsigned char *, size_t *);`
		} else {
			files["include/openssl/opensslv.h"] = "# define OPENSSL_VERSION_NUMBER " + number + "\n# define OPENSSL_VERSION_TEXT \"OpenSSL " + version + "\"\n"
		}
		files["util/libcrypto.num"], files["include/openssl/evp.h"] = exports, header
		cacheOpenSSL(t, o.Cache, version, files)
	}
	return o
}

func TestOpenSSLReleaseBoundaries(t *testing.T) {
	ctx := context.Background()
	o := opensslVersionsFixture(t)
	for _, tc := range []struct {
		version string
		want    int
		dropped map[string]int
	}{
		{"1.1.0", 2, map[string]int{"Since111": 1, "Since30": 2}},
		{"1.1.0l", 2, map[string]int{"Since111": 1, "Since30": 2}},
		{"1.1.1", 3, map[string]int{"Since30": 2}},
		{"1.1.1w", 3, map[string]int{"Since30": 2}},
		{"3.0.0", 5, map[string]int{}},
	} {
		t.Run(tc.version, func(t *testing.T) {
			opts := o
			opts.Version = tc.version
			report, err := app.Measure(ctx, opts, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			s := report.RuleSelection
			if s.Version != tc.version || s.SelectedRules != tc.want || s.DroppedRules != 5-tc.want || !reflect.DeepEqual(s.Dropped, tc.dropped) {
				t.Fatalf("rule sets: %+v", s)
			}
			if len(report.Algorithms.Types) != 1 || report.Algorithms.Types[0].TotalEntryPoints != tc.want ||
				report.Algorithms.Types[0].MatchedEntryPoints != tc.want || report.Algorithms.Drift.Count != 0 {
				t.Fatalf("bounded methods: %+v", report.Algorithms)
			}
			opts.Artifact = filepath.Join(o.Cache, "openssl", tc.version, "openssl-"+tc.version+".tar.gz")
			opts.Inventory, opts.SaveInventory = o.SaveInventory, ""
			if err := Execute(ctx, reviewArgs(opts, "--strict"), io.Discard, io.Discard); err != nil {
				t.Fatalf("strict inventory replay: %v", err)
			}
		})
	}
}

func TestOpenSSLMeasureAndReview(t *testing.T) {
	ctx := context.Background()
	o := opensslFixture(t, "cpp.json", "openssl-evp-digest.json")
	var stdout bytes.Buffer
	args := []string{"measure", "--rules", o.Rules, "--profile", o.Profile, "--version", o.Version,
		"--output", o.Output, "--cache", o.Cache, "--save-inventory", o.SaveInventory}
	if err := Execute(ctx, args, &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(o.Output)
	if err != nil {
		t.Fatal(err)
	}
	var report coverage.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "100.00%\n" || len(report.UnresolvedOwners) != 0 || len(report.Gaps.Partial) != 1 ||
		report.Algorithms.Drift.Count != 0 || report.Algorithms.Types[0].MatchedEntryPoints != 1 {
		t.Fatalf("unexpected coverage: %s %+v, owners %v", &stdout, report.Algorithms.Summary, report.UnresolvedOwners)
	}
	var gaps []string
	for _, m := range report.Gaps.Partial[0].EntryPoints {
		gaps = append(gaps, m.Name)
	}
	if !slices.Equal(gaps, []string{"EVP_Q_digest", "EVP_get_digestbyname", "EVP_sha256"}) {
		t.Fatalf("missing digest functions: %v", gaps)
	}
	o.Inventory = o.SaveInventory
	if err := Execute(ctx, reviewArgs(o, "--strict"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if reused, err := app.Measure(ctx, o, io.Discard); err != nil || !reflect.DeepEqual(reused.Gaps, report.Gaps) {
		t.Fatalf("inventory replay: %v, gaps: %+v", err, reused.Gaps)
	}
}

func TestOpenSSLHeaderScope(t *testing.T) {
	ctx := context.Background()
	o := opensslFixture(t, "cpp.json", "openssl-evp-digest.json")
	mutateDocument(t, o.Profile, func(d map[string]any) {
		d["inventoryPackages"] = []coverage.Namespace{{Name: "include/openssl", Recursive: true}}
		d["explicitTypes"].(map[string]any)["libcrypto"].(map[string]any)["methods"] = []string{"EVP_sha256", "EVP_get_digestbynid", "outside"}
	})
	report, err := app.Measure(ctx, o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if report.ByPackage["include/openssl/ssl.h"]["total"] != 6 || report.ByPackage["include/openssl/other.h"]["total"] != 2 ||
		report.Algorithms.Types[0].TotalEntryPoints != 2 || !slices.Equal(report.Algorithms.Drift.MissingMethods["libcrypto"], []string{"outside"}) {
		t.Fatalf("broad evidence leaked into scoring or drift: %+v", report.Algorithms)
	}
	o.Inventory = o.SaveInventory
	mutateDocument(t, o.Profile, func(d map[string]any) {
		delete(d, "inventoryPackages")
		d["packages"] = []coverage.Namespace{{Name: "include/openssl", Recursive: true}, {Name: "include/openssl/empty.h"}}
		d["excludedPackages"] = []coverage.Namespace{{Name: "include/openssl/evp.h", Reason: "Only other APIs"}}
	})
	review, err := app.Review(ctx, o, io.Discard)
	if err != nil || review.Drift.Count != 2 || !slices.Equal(review.Drift.EmptyPackages, []string{"include/openssl/empty.h"}) ||
		!slices.Equal(review.Drift.MissingMethods["libcrypto"], []string{"EVP_get_digestbynid"}) {
		t.Fatalf("re-scoped header drift: %+v, %v", review.Drift, err)
	}
	mutateDocument(t, o.Profile, func(d map[string]any) {
		d["inventoryPackages"] = []coverage.Namespace{{Name: "include/openssl", Recursive: true}}
		d["packages"] = []coverage.Namespace{{Name: "include/openssl/missing.h"}}
	})
	if _, err := app.Review(ctx, o, io.Discard); err == nil || !strings.Contains(err.Error(), "does not cover profile package") {
		t.Fatalf("missing header accepted: %v", err)
	}
}

func TestOpenSSLModuleScope(t *testing.T) {
	ctx := context.Background()
	o := opensslFixture(t, "cpp-tls.json", "openssl-tls.json")
	// List both wrappers under the wrong module too. Their presence in the
	// selected headers must not satisfy a libcrypto profile decision.
	mutateDocument(t, o.Profile, func(d map[string]any) {
		d["packages"] = []coverage.Namespace{{Name: "include/openssl", Recursive: true}}
		d["explicitTypes"].(map[string]any)["libcrypto"] = map[string]any{
			"family": "Digest", "reason": "Owner check", "methodsOnly": true,
			"methods": []string{"EVP_MD_fetch", "SSL_CTX_set_min_proto_version", "SSL_get_ex_new_index"},
		}
	})
	both, err := app.Measure(ctx, o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	types := both.Algorithms.Types
	if len(types) != 2 || types[0].Name != "libcrypto" || types[0].TotalEntryPoints != 1 || types[0].MatchedEntryPoints != 0 ||
		types[1].Name != "libssl" || types[1].TotalEntryPoints != 5 || types[1].MatchedEntryPoints != 4 ||
		!slices.Equal(both.Algorithms.Drift.MissingMethods["libcrypto"], []string{"SSL_CTX_set_min_proto_version", "SSL_get_ex_new_index"}) {
		t.Fatalf("entry points crossed modules: %+v", both.Algorithms)
	}
	o.Inventory, o.SaveInventory = o.SaveInventory, ""
	for _, tc := range []struct {
		rules, profile, owner string
		total, matched        int
	}{
		{"cpp-tls.json", "openssl-tls.json", "libssl", 5, 4},
		{"cpp.json", "openssl-evp-digest.json", "libcrypto", 4, 1},
	} {
		narrow := o
		narrow.Rules = filepath.Join("..", "testdata", tc.rules)
		narrow.Profile = filepath.Join("..", "testdata", tc.profile)
		if err := Execute(ctx, reviewArgs(narrow, "--strict"), io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		report, err := app.Measure(ctx, narrow, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		got := report.Algorithms.Types
		if len(report.Members) != len(both.Members) || len(got) != 1 || got[0].Name != tc.owner ||
			got[0].TotalEntryPoints != tc.total || got[0].MatchedEntryPoints != tc.matched {
			t.Fatalf("replayed %s: %+v", tc.owner, got)
		}
	}

	// A TLS function in tls1.h stays in scope when ssl.h is excluded. Its
	// module can't borrow the helper from crypto.h to satisfy the missing macro.
	mutateDocument(t, o.Profile, func(d map[string]any) {
		d["excludedPackages"] = []coverage.Namespace{{Name: "include/openssl/ssl.h", Reason: "Only extensions"}}
		types := d["explicitTypes"].(map[string]any)
		types["libssl"].(map[string]any)["methods"] = []string{"SSL_get_servername", "SSL_get_ex_new_index", "CRYPTO_get_ex_new_index"}
		types["libcrypto"].(map[string]any)["methods"] = []string{"CRYPTO_get_ex_new_index"}
	})
	review, err := app.Review(ctx, o, io.Discard)
	if err != nil || review.Drift.Count != 2 || !slices.Equal(review.Drift.MissingMethods["libssl"], []string{"SSL_get_ex_new_index", "CRYPTO_get_ex_new_index"}) {
		t.Fatalf("TLS exclusions: %+v, %v", review.Drift, err)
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

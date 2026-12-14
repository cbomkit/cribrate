package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/app"
	"github.com/cbomkit/cribrate/internal/coverage"
)

func opensslFixture(t *testing.T) app.Options {
	t.Helper()
	root := t.TempDir()
	options := app.Options{
		Cache: root, Version: "3.6.0", Rules: filepath.Join(root, "cpp.json"), Profile: filepath.Join(root, "openssl-evp-digest.json"),
		Output: filepath.Join(root, "report.json"), SaveInventory: filepath.Join(root, "inventory.json"),
	}
	for _, file := range []string{options.Rules, options.Profile} {
		data, err := os.ReadFile(filepath.Join("..", "testdata", filepath.Base(file)))
		if err != nil {
			t.Fatal(err)
		}
		writeBytes(t, file, data)
	}
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressed)
	for name, content := range map[string]string{
		"VERSION.dat": "MAJOR=3\nMINOR=6\nPATCH=0\n",
		"util/libcrypto.num": `EVP_MD_fetch 4715 3_0_0 EXIST::FUNCTION:
EVP_Q_digest 4716 3_0_0 EXIST::FUNCTION:
EVP_get_digestbyname 4717 3_0_0 EXIST::FUNCTION:
EVP_sha256 4718 3_0_0 EXIST::FUNCTION:
outside 4719 3_0_0 EXIST::FUNCTION:EC
`,
		"include/openssl/evp.h": `EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties);
int EVP_Q_digest(OSSL_LIB_CTX *, const char *, const char *, const void *, size_t, unsigned char *, size_t *);
const EVP_MD *EVP_get_digestbyname(const char *name);
const EVP_MD *EVP_sha256(void);
#define EVP_get_digestbynid(a) EVP_get_digestbyname(OBJ_nid2sn(a))
`,
		"include/openssl/other.h": "void outside(void);\nconst EVP_MD *EVP_sha256(void);",
		"include/openssl/empty.h": "typedef int number;\n",
	} {
		if err := writer.WriteHeader(&tar.Header{Name: "openssl-3.6.0/" + name, Size: int64(len(content)), Mode: 0644}); err != nil {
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
	options.Artifact = filepath.Join(root, "openssl", options.Version, "openssl-3.6.0.tar.gz")
	if err := os.MkdirAll(filepath.Dir(options.Artifact), 0755); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, options.Artifact, buffer.Bytes())
	writeBytes(t, options.Artifact+".sha256", []byte(coverage.SHA256(buffer.Bytes())))
	return options
}

func TestOpenSSLMeasureReviewAndCheck(t *testing.T) {
	ctx := context.Background()
	o := opensslFixture(t)
	var stdout bytes.Buffer
	args := []string{"measure", "--rules", o.Rules, "--profile", o.Profile, "--version", o.Version,
		"--output", o.Output, "--cache", o.Cache, "--save-inventory", o.SaveInventory}
	if err := Execute(ctx, args, &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report coverage.Report
	data, err := os.ReadFile(o.Output)
	if err != nil || json.Unmarshal(data, &report) != nil {
		t.Fatalf("read report: %v", err)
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
	baseline := filepath.Join(o.Cache, "baseline.json")
	check := []string{"check", "--rules", o.Rules, "--profiles", o.Profile, "--cache", o.Cache, "--baseline", baseline}
	if err := Execute(ctx, append(check, "--update"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	mutateDocument(t, o.Rules, func(d map[string]any) {
		rule := d["rules"].([]any)[0].(map[string]any)
		rule["names"], rule["argumentMode"] = []string{"EVP_MD_fetch", "EVP_sha256"}, "any"
	})
	stdout.Reset()
	if err := Execute(ctx, check, &stdout, io.Discard); err != nil || !strings.Contains(stdout.String(), "improved: 1 gained") {
		t.Fatalf("second digest rule: %v, %s", err, &stdout)
	}
	mutateDocument(t, o.Rules, func(d map[string]any) {
		d["rules"].([]any)[0].(map[string]any)["owners"] = []string{}
	})
	stdout.Reset()
	if err := Execute(ctx, check, &stdout, io.Discard); exitCode(err) != 1 || !strings.Contains(stdout.String(), "lost libcrypto EVP_MD_fetch(") {
		t.Fatalf("owner-less rule: %v, %s", err, &stdout)
	}
}

func TestOpenSSLHeaderScope(t *testing.T) {
	ctx := context.Background()
	o := opensslFixture(t)
	mutateDocument(t, o.Profile, func(d map[string]any) {
		d["inventoryPackages"] = []coverage.Namespace{{Name: "include/openssl", Recursive: true}}
		d["explicitTypes"].(map[string]any)["libcrypto"].(map[string]any)["methods"] = []string{"EVP_sha256", "EVP_get_digestbynid", "outside"}
	})
	report, err := app.Measure(ctx, o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Members) != 6 || report.ByPackage["include/openssl/other.h"]["total"] != 2 ||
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

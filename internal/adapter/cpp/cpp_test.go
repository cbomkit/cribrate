package cpp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

const (
	evp = "include/openssl/evp.h"
	ssl = "include/openssl/ssl.h"
)

func request() adapter.Request {
	return adapter.Request{
		Language: "cpp", Version: "3.6.0", Namespaces: []coverage.Namespace{{Name: headerDir, Recursive: true}},
		Library: coverage.Library{ID: "openssl", Adapter: "cpp", Artifact: &coverage.Artifact{Ecosystem: "openssl", Coordinates: "openssl/openssl"}},
	}
}

func fixture() map[string]string {
	return map[string]string{
		versionFile: "MAJOR=3\nMINOR=6\nPATCH=0\nPRE_RELEASE_TAG=\nBUILD_METADATA=\n",
		exportFile(libcrypto): `EVP_MD_fetch 4715 3_0_0 EXIST::FUNCTION:
EVP_sha256 1 3_0_0 EXIST::FUNCTION:
EVP_get_digestbyname 2 3_0_0 EXIST::FUNCTION:
removed 3 3_0_0 NOEXIST::FUNCTION:
variable 4 3_0_0 EXIST::VARIABLE:
legacy 5 3_0_0 EXIST:!VMS:FUNCTION:DEPRECATEDIN_3_0,EC
get_cb 6 3_0_0 EXIST::FUNCTION:
Thing_new 7 3_0_0 EXIST::FUNCTION:
Thing_free 8 3_0_0 EXIST::FUNCTION:
private_export 9 3_0_0 EXIST::FUNCTION:
`,
		exportFile(libssl): `SSL_new 355 3_0_0 EXIST::FUNCTION:
SSL_get_peer_certificate 83 3_0_0 NOEXIST::FUNCTION:
SSL_get_srtp_profiles 81 3_0_0 EXIST::FUNCTION:SRTP
private_tls 99 3_0_0 EXIST::FUNCTION:
`,
		evp: `
#ifdef __cplusplus
extern "C" {
#endif
__owur EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx,
    const char *algorithm, const char *properties);
const EVP_MD *EVP_sha256(void);
const EVP_MD *EVP_get_digestbyname(const char *);
void removed(void);
int variable(int a);
void not_exported(void);
/* int private_export(void); */
static inline void helper(void) { EVP_sha256(); }
# define EVP_get_digestbynid(a) \
    EVP_get_digestbyname(OBJ_nid2sn(a))
# define byobj(a) EVP_get_digestbynid(OBJ_obj2nid(a))
# define forward(fmt, ...) legacy(fmt, __VA_ARGS__)
# define constant(a) ((a)+2)
# define object EVP_sha256
# define cycle1(a) cycle2(a)
# define cycle2(a) cycle1(a)
# define EVP_sha256(a) legacy(a)
#ifdef __cplusplus
}
#endif
`,
		"include/openssl/other.h.in": `
{- /* template code */ -}
const EVP_MD *EVP_sha256(void);
SSL *SSL_new(SSL_CTX *ctx);
OSSL_DEPRECATEDIN_3_0 int legacy(const char *fmt, void (*cb)(int n, char *s),
                                 unsigned char data[16], ...);
OSSL_DEPRECATEDIN_3_4_FOR("use EVP_sha256()")
int (*get_cb(void))(long, unsigned int);
DECLARE_ASN1_FUNCTIONS(Thing)
DEFINE_STACK_OF(Thing)
`,
		"include/openssl/asn1.h.in": `
#define DECLARE_ASN1_FUNCTIONS(type) DECLARE_ASN1_ALLOC(type, type)
#define DECLARE_ASN1_ALLOC(t, n) \
    extern t *n##_new(void); \
    extern void n##_free(t *value);
`,
		ssl + ".in": `
SSL *SSL_new(SSL_CTX *ctx);
X509 *SSL_get_peer_certificate(const SSL *s);
#define SSL_wrapper(a) byobj(a)
#define SSL_new(a) legacy(a)
`,
		"include/openssl/srtp.h": "STACK_OF(SRTP_PROTECTION_PROFILE) *SSL_get_srtp_profiles(SSL *ssl);\n",
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressed)
	for name, content := range files {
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
	return buffer.Bytes()
}

func TestPublicHeaderInventory(t *testing.T) {
	var log bytes.Buffer
	req := request()
	req.Log, req.ArtifactPath = &log, t.TempDir()
	writeTree(t, req.ArtifactPath, fixture())
	inv, err := (Adapter{}).Inventory(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if inv.SchemaVersion != 4 || inv.Adapter.Version != "2" || len(inv.Types) != 2 ||
		!slices.Equal(inv.Symbols, []string{"libcrypto", "libssl"}) ||
		!strings.Contains(log.String(), "1 libcrypto exports without public declarations: private_export") ||
		!strings.Contains(log.String(), "1 libssl exports without public declarations: private_tls") {
		t.Fatalf("inventory: %+v, diagnostics: %s", inv.Types, &log)
	}
	for i, typ := range inv.Types {
		if !typ.Module || typ.Name != inv.Symbols[i] || typ.Namespace != typ.Name {
			t.Fatalf("module: %+v", typ)
		}
	}
	members := map[string]coverage.Member{}
	var names []string
	for _, m := range inv.Members {
		members[m.Name] = m
		names = append(names, m.Name)
	}
	if !slices.Equal(names, []string{"EVP_MD_fetch", "EVP_get_digestbyname", "EVP_get_digestbynid", "EVP_sha256", "Thing_free", "Thing_new", "byobj", "forward", "get_cb", "legacy",
		"SSL_get_srtp_profiles", "SSL_new", "SSL_wrapper"}) {
		t.Fatalf("unexpected API: %v", names)
	}
	if m := members["SSL_new"]; m.Owner != libssl || m.DeclaredBy != libssl || m.Macro || !slices.Equal(m.Headers, []string{"include/openssl/other.h", ssl}) {
		t.Fatalf("libssl export in two headers: %+v", m)
	}
	if m := members["SSL_get_srtp_profiles"]; m.Owner != libssl || !slices.Equal(m.Conditions, []string{"SRTP"}) {
		t.Fatalf("conditional TLS export: %+v", m)
	}
	if m := members["SSL_wrapper"]; m.Owner != libssl || !m.Macro || members["byobj"].Owner != libcrypto {
		t.Fatalf("cross-library macro chain: %+v", m)
	}
	if m := members["EVP_MD_fetch"]; m.ReturnType != "EVP_MD *" || !slices.Equal(m.Parameters, []string{"OSSL_LIB_CTX *", "const char *", "const char *"}) {
		t.Fatalf("fetch: %+v", m)
	}
	if m := members["EVP_sha256"]; m.Macro || len(m.Parameters) != 0 || !slices.Equal(m.Headers, []string{evp, "include/openssl/other.h"}) {
		t.Fatalf("duplicate prototype or shadowed export: %+v", m)
	}
	if m := members["legacy"]; !m.Variadic || m.ReturnType != "int" ||
		!slices.Equal(m.Parameters, []string{"const char *", "void (*)(int, char *)", "unsigned char [16]"}) ||
		!slices.Equal(m.Platforms, []string{"!VMS"}) || !slices.Equal(m.Conditions, []string{"DEPRECATEDIN_3_0", "EC"}) {
		t.Fatalf("legacy: %+v", m)
	}
	if m := members["get_cb"]; len(m.Parameters) != 0 || m.ReturnType != "int (*)(long, unsigned int)" {
		t.Fatalf("returned callback: %+v", m)
	}
	for _, name := range []string{"EVP_get_digestbynid", "byobj", "forward"} {
		if m := members[name]; !m.Macro || !slices.Equal(m.Parameters, []string{"*"}) || m.Variadic != (name == "forward") {
			t.Fatalf("alias: %+v", m)
		}
	}
	if m := members["Thing_free"]; m.Macro || !slices.Equal(m.Parameters, []string{"Thing *"}) || !slices.Equal(m.Headers, []string{"include/openssl/other.h"}) {
		t.Fatalf("generated declaration: %+v", m)
	}

	req.InventoryPath = filepath.Join(t.TempDir(), "saved.json")
	if err := coverage.WriteJSON(req.InventoryPath, inv); err != nil {
		t.Fatal(err)
	}
	req.Namespaces = []coverage.Namespace{{Name: evp}}
	if reused, err := (Adapter{}).Inventory(context.Background(), req); err != nil || !reflect.DeepEqual(reused, inv) {
		t.Fatalf("saved inventory differs: %v", err)
	}
	req.Namespaces[0].Name = "include/openssl/typo.h"
	if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "lacks a requested package") {
		t.Fatalf("recursive cache accepted a missing header: %v", err)
	}
	req.Namespaces[0].Name = evp
	writeTree(t, req.ArtifactPath, map[string]string{exportFile(libssl): "SSL_new 355 3_0_0 EXIST::FUNCTION:\n"})
	if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("changed libssl.num accepted: %v", err)
	}
	writeTree(t, req.ArtifactPath, fixture())
	writeTree(t, req.ArtifactPath, map[string]string{evp: "int changed(void);"})
	if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("changed tree accepted: %v", err)
	}
}

func TestExportListsByHeaderScope(t *testing.T) {
	files := fixture()
	delete(files, exportFile(libssl))
	req := request()
	req.ArtifactPath = t.TempDir()
	writeTree(t, req.ArtifactPath, files)
	for _, scope := range []coverage.Namespace{{Name: ssl}, {Name: headerDir, Recursive: true}} {
		req.Namespaces = []coverage.Namespace{scope}
		if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "util/libssl.num") {
			t.Fatalf("accepted %s without TLS exports: %v", scope.Name, err)
		}
	}
	req.Namespaces = []coverage.Namespace{{Name: evp}}
	inv, err := (Adapter{}).Inventory(context.Background(), req)
	if err != nil || !slices.Equal(inv.Symbols, []string{"libcrypto"}) || len(inv.Members) == 0 {
		t.Fatalf("libcrypto-only inspection: %v, modules %v", err, inv.Symbols)
	}
}

func TestRejectLegacyInventory(t *testing.T) {
	req := request()
	req.ArtifactPath = t.TempDir()
	writeTree(t, req.ArtifactPath, fixture())
	inv, err := (Adapter{}).Inventory(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	// v1 recorded ssl.h in a recursive scan but never inspected libssl.num.
	inv.Adapter.Version = "1"
	inv.Types = inv.Types[:1]
	inv.Members = slices.DeleteFunc(inv.Members, func(m coverage.Member) bool { return m.Owner == libssl })
	req.InventoryPath = filepath.Join(t.TempDir(), "legacy.json")
	if err := coverage.WriteJSON(req.InventoryPath, inv); err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{ssl, evp} {
		req.Namespaces = []coverage.Namespace{{Name: header}}
		if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "cpp adapter v2") {
			t.Fatalf("legacy inventory for %s: %v", header, err)
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestReleaseVerification(t *testing.T) {
	const filename = "openssl-3.6.0.tar.gz"
	const url = "https://github.com/openssl/openssl/releases/download/openssl-3.6.0/" + filename
	tarball := archive(t, fixture())
	digest := coverage.SHA256(tarball)
	for _, tc := range []struct{ checksum, want string }{
		{digest + " *" + filename + "\n", ""},
		{" " + digest + "\n", ""},
		{strings.Repeat("0", 64), "checksum mismatch"},
		{digest + " *other.tar.gz", "invalid OpenSSL .sha256"},
		{"garbage", "invalid OpenSSL .sha256"},
	} {
		req := request()
		req.CacheDirectory = t.TempDir()
		cached := filepath.Join(req.CacheDirectory, "openssl", req.Version, filename)
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			var body io.Reader
			switch r.URL.String() {
			case url:
				body = bytes.NewReader(tarball)
			case url + ".sha256":
				body = strings.NewReader(tc.checksum)
			default:
				return nil, fmt.Errorf("unexpected request %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(body)}, nil
		})}
		a := Adapter{Client: client}
		inv, err := a.Inventory(context.Background(), req)
		if tc.want != "" {
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			if _, err := os.Stat(cached); !os.IsNotExist(err) {
				t.Fatalf("unverified release published: %v", err)
			}
			continue
		}
		if err != nil || inv.ArtifactSHA256 != digest {
			t.Fatalf("download: %v, digest: %s", err, inv.ArtifactSHA256)
		}
		client.Transport = transport(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("unexpected download %s", r.URL)
		})
		if _, err := a.Inventory(context.Background(), req); err != nil {
			t.Fatalf("offline cache: %v", err)
		}
		if err := os.WriteFile(cached, []byte("damaged"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, local := range []string{"", cached} {
			req.ArtifactPath = local
			if _, err := a.Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
				t.Fatalf("damaged artifact %q accepted: %v", local, err)
			}
		}
	}
}

func TestInvalidSources(t *testing.T) {
	for _, tc := range []struct{ file, value, want string }{
		{versionFile, "MAJOR=3\nMINOR=6\nPATCH=1", "differs from"},
		{versionFile, "MAJOR=3\nMINOR=6\nPATCH=0\nPRE_RELEASE_TAG=dev", "stable OpenSSL"},
		{versionFile, "", "VERSION.dat"},
		{exportFile(libcrypto), "", "no live function exports"},
		{exportFile(libcrypto), "EVP_MD_fetch 3 3_0_0 BAD::FUNCTION:", "malformed export"},
		{exportFile(libssl), "SSL_new 355 3_0_0 NOEXIST::FUNCTION:", "empty util/libssl.num"},
		{exportFile(libssl), "SSL_new 355 3_0_0 BAD::FUNCTION:", "util/libssl.num:1: malformed export"},
		{exportFile(libssl), "EVP_MD_fetch 1 3_0_0 EXIST::FUNCTION:", "duplicate export EVP_MD_fetch"},
		{evp, "int EVP_MD_fetch(int, char *;", "unterminated"},
		{evp, "int EVP_MD_fetch(int,,char *);", "invalid C type"},
		{evp, "int EVP_MD_fetch(void)", "incomplete declaration"},
		{evp, "int EVP_sha256(void);", "conflicting declarations"},
		{evp, "DECLARE_ASN1_FUNCTIONS(a, b)", "declaration macro"},
		{"../VERSION.dat", "MAJOR=3", "invalid OpenSSL archive path"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			files := fixture()
			files[tc.file] = tc.value
			req := request()
			req.ArtifactPath = filepath.Join(t.TempDir(), "source.tar.gz")
			if err := os.WriteFile(req.ArtifactPath, archive(t, files), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, err)
			}
		})
	}
}

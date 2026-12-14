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
		if err := writer.WriteHeader(&tar.Header{Name: "openssl-source/" + name, Size: int64(len(content)), Mode: 0644}); err != nil {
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

const header110 = `# define OPENSSL_VERSION_NUMBER  0x1010000fL
# ifdef OPENSSL_FIPS
#  define OPENSSL_VERSION_TEXT    "OpenSSL 1.1.0-fips  25 Aug 2016"
# else
#  define OPENSSL_VERSION_TEXT    "OpenSSL 1.1.0  25 Aug 2016"
# endif`

const header111w = `# define OPENSSL_VERSION_NUMBER  0x1010117fL
# define OPENSSL_VERSION_TEXT    "OpenSSL 1.1.1w  11 Sep 2023"`

func TestHistoricalHeaders(t *testing.T) {
	req := request()
	req.Version, req.ArtifactPath = "1.1.0l", t.TempDir()
	files := map[string]string{
		versionHeader: strings.NewReplacer("1.1.0", "1.1.0l", "0x1010000f", "0x101000cf").Replace(header110),
		exportFile(libcrypto): `ASN1_INTEGER_it 3885 1_1_0 EXIST:!EXPORT_VAR_AS_FUNCTION:VARIABLE:
ASN1_INTEGER_it 3885 1_1_0 EXIST:EXPORT_VAR_AS_FUNCTION:FUNCTION:
BIO_printf 995 1_1_0 EXIST::FUNCTION:
RSA_generate_key 3269 1_1_0 EXIST::FUNCTION:DEPRECATEDIN_0_9_8,RSA
OCSP_RESPID_set_by_name 4157 1_1_0a EXIST::FUNCTION:OCSP
`,
		exportFile(libssl): `SSLv3_method 209 1_1_0 EXIST::FUNCTION:DEPRECATEDIN_1_1_0,SSL3_METHOD
SSL_CTX_ctrl 223 1_1_0 EXIST::FUNCTION:
`,
		"include/openssl/asn1.h": `# define DECLARE_ASN1_ITEM(name) OPENSSL_EXTERN const ASN1_ITEM name##_it;
# define DECLARE_ASN1_ITEM(name) const ASN1_ITEM * name##_it(void);
DECLARE_ASN1_ITEM(ASN1_INTEGER)`,
		"include/openssl/bio.h": `int BIO_printf(BIO *bio, const char *format, ...)
__bio_h__attr__((__format__(__printf__, 2, 3)));`,
		"include/openssl/rsa.h": `DEPRECATEDIN_0_9_8(RSA *RSA_generate_key(int bits, unsigned long e,
    void (*callback)(int,int,void *), void *cb_arg))`,
		"include/openssl/ocsp.h": "int OCSP_RESPID_set_by_name(OCSP_RESPID *respid, X509 *cert);",
		ssl: `DEPRECATEDIN_1_1_0(__owur const SSL_METHOD *SSLv3_method(void))
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);
# define SSL_CTX_set_min_proto_version(ctx, version) SSL_CTX_ctrl(ctx, 123, version, NULL)`,
	}
	writeTree(t, req.ArtifactPath, files)
	inv, err := (Adapter{}).Inventory(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]coverage.Member{}
	for _, m := range inv.Members {
		members[m.Name] = m
	}
	if m := members["ASN1_INTEGER_it"]; m.ReturnType != "const ASN1_ITEM *" || !slices.Equal(m.Platforms, []string{"EXPORT_VAR_AS_FUNCTION"}) {
		t.Fatalf("generated ASN.1 accessor: %+v", m)
	}
	if m := members["RSA_generate_key"]; m.ReturnType != "RSA *" || !slices.Equal(m.Parameters, []string{"int", "unsigned long", "void (*)(int, int, void *)", "void *"}) {
		t.Fatalf("deprecated callback prototype: %+v", m)
	}
	if len(inv.Members) != 7 || !members["BIO_printf"].Variadic || members["OCSP_RESPID_set_by_name"].Owner != libcrypto ||
		members["SSLv3_method"].ReturnType != "const SSL_METHOD *" || members["SSL_CTX_ctrl"].Owner != libssl ||
		!members["SSL_CTX_set_min_proto_version"].Macro || members["SSL_CTX_set_min_proto_version"].Owner != libssl {
		t.Fatalf("historical declarations: %+v", inv.Members)
	}
	req.InventoryPath = filepath.Join(t.TempDir(), "saved.json")
	if err := coverage.WriteJSON(req.InventoryPath, inv); err != nil {
		t.Fatal(err)
	}
	req.Namespaces = []coverage.Namespace{{Name: ssl}}
	if _, err := (Adapter{}).Inventory(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	req.Version = "1.1.0"
	if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "differs from") {
		t.Fatalf("replayed a different patch: %v", err)
	}
	req.Version = "1.1.0l"
	writeTree(t, req.ArtifactPath, map[string]string{versionHeader: header110})
	if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("replayed after opensslv.h changed: %v", err)
	}
}

func TestHistoricalReleaseIdentity(t *testing.T) {
	for _, tc := range []struct{ header, want string }{
		{header110, "differs from"},
		{"", "opensslv.h"},
		{"/*\n" + header111w + "\n*/", "opensslv.h"},
		{strings.ReplaceAll(header111w, "1.1.1w", "1.1.1"), "OPENSSL_VERSION_TEXT"},
		{strings.ReplaceAll(header111w, "0x1010117f", "0x10101170"), "OPENSSL_VERSION_NUMBER"},
		{strings.ReplaceAll(header111w, "0x1010117f", "0x10101171"), "OPENSSL_VERSION_NUMBER"},
		{header111w + "\n" + header111w, "duplicate"},
		{strings.ReplaceAll(header110, "1.1.0-fips", "1.1.0a-fips"), "OPENSSL_VERSION_TEXT"},
	} {
		req := request()
		req.Version, req.ArtifactPath = "1.1.1w", filepath.Join(t.TempDir(), "source.tar.gz")
		files := fixture()
		delete(files, versionFile)
		files[versionHeader] = tc.header
		if err := os.WriteFile(req.ArtifactPath, archive(t, files), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := (Adapter{}).Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("header %q: expected %q, got %v", tc.header, tc.want, err)
		}
	}
}

func TestUnsupportedAndLocalOnlyReleases(t *testing.T) {
	req := request()
	a := Adapter{Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected request %s", r.URL)
	})}}
	for _, v := range []string{"1.0.2", "1.1", "1.1.0m", "1.1.1x", "1.1.1W", "1.1.1-pre9", "1.1.1w-dev", "1.1.2", "v1.1.1", "3.0", "3.0.0a"} {
		req.Version = v
		if _, err := a.Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "stable OpenSSL") {
			t.Fatalf("unsupported release %s: %v", v, err)
		}
	}
	req.Version = "1.1.1r"
	if _, err := a.Inventory(context.Background(), req); err == nil || !strings.Contains(err.Error(), "--artifact") {
		t.Fatalf("1.1.1r without local artifact: %v", err)
	}
	req.ArtifactPath = t.TempDir()
	files := fixture()
	delete(files, versionFile)
	files[versionHeader] = strings.NewReplacer("1.1.1w", "1.1.1r", "0x1010117f", "0x1010112f").Replace(header111w)
	writeTree(t, req.ArtifactPath, files)
	if _, err := a.Inventory(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseVerification(t *testing.T) {
	for _, tc := range []struct{ version, tag, header string }{
		{"3.6.0", "openssl-3.6.0", ""},
		{"1.1.0", "OpenSSL_1_1_0", header110},
		{"1.1.1w", "OpenSSL_1_1_1w", header111w},
	} {
		t.Run(tc.version, func(t *testing.T) {
			files := fixture()
			if tc.header != "" {
				delete(files, versionFile)
				files[versionHeader] = tc.header
			}
			checkRelease(t, tc.version, tc.tag, archive(t, files))
		})
	}
}

func checkRelease(t *testing.T, version, tag string, tarball []byte) {
	t.Helper()
	filename := "openssl-" + version + ".tar.gz"
	url := "https://github.com/openssl/openssl/releases/download/" + tag + "/" + filename
	digest := coverage.SHA256(tarball)
	for _, tc := range []struct{ checksum, want string }{
		{digest + " *" + filename + "\n", ""},
		{" " + digest + "\n", ""},
		{strings.Repeat("0", 64), "checksum mismatch"},
		{digest + " *other.tar.gz", "invalid OpenSSL .sha256"},
		{"garbage", "invalid OpenSSL .sha256"},
	} {
		req := request()
		req.Version, req.CacheDirectory = version, t.TempDir()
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

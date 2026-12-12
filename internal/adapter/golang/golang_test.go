package golang

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func member(inventory coverage.Inventory, owner, name string) *coverage.Member {
	for index := range inventory.Members {
		if inventory.Members[index].Owner == owner && inventory.Members[index].Name == name {
			return &inventory.Members[index]
		}
	}
	return nil
}

func TestModuleSourceInventory(t *testing.T) {
	// A module tree exercises receivers, promotion, literals, constraints, and visibility.
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod": "module example.com/crypto\n\ngo 1.22\n",
		"cipher/cipher.go": `package cipher

import (
	"archive/zip"
	"context"
	"io"
	"math/big"
	"example.com/crypto/internal/impl"
)

type Block interface {
	BlockSize() int
	Encrypt(dst, src []byte)
}

type base struct{}

func (base) Reset() {}

type Engine struct {
	base
	Key  []byte
	Size int
	private int
}

func (e *Engine) Encrypt(dst, src []byte) {}

func NewCipher(key []byte) (Block, error) { return nil, nil }
func Sign(rand io.Reader, values ...*big.Int) []byte { return nil }
func Generic[T Block](value T) T { return value }

var Reader io.Reader

type Alias = Engine

func hidden() {}

var _ = impl.Value
`,
		"cipher/cipher_windows.go": "package cipher\n\nfunc WindowsOnly() {}\n",
		"cipher/cipher_test.go":    "package cipher\n\nfunc TestOnly() {}\n",
		"internal/impl/impl.go":    "package impl\n\nvar Value = 1\n",
		"nested/go.mod":            "module example.com/crypto/nested\n",
		"nested/nested.go":         "package nested\n\nfunc Other() {}\n",
	})
	request := adapter.Request{Library: coverage.Library{ID: "example", Adapter: "go", Artifact: &coverage.Artifact{Ecosystem: "go", Coordinates: "example.com/crypto"}}, Language: "go", Version: "v1.2.0", ArtifactPath: root, Namespaces: []coverage.Namespace{{Name: "example.com/crypto", Recursive: true}}}

	// A plain source tree records no release, so only a proxy-format module zip is verifiable.
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "no verifiable release") {
		t.Fatalf("unversioned source tree accepted: %v", err)
	}
	request.ArtifactPath = moduleZip(t, root, "example.com/crypto@v1.2.0")
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range inventory.Types {
		names = append(names, entry.Name)
	}
	if !slices.Equal(names, []string{"example.com/crypto/cipher", "example.com/crypto/cipher.Block", "example.com/crypto/cipher.Engine"}) {
		t.Fatalf("unexpected public types: %v", names)
	}
	if found := member(inventory, "example.com/crypto/cipher", "NewCipher"); found == nil || found.Kind != "function" || !slices.Equal(found.Parameters, []string{"[]byte"}) || found.ReturnType != "example.com/crypto/cipher.Block" {
		t.Fatalf("package function: %+v", found)
	}
	if found := member(inventory, "example.com/crypto/cipher", "Sign"); found == nil || !found.Variadic || !slices.Equal(found.Parameters, []string{"io.Reader"}) {
		t.Fatalf("variadic function: %+v", found)
	}
	if found := member(inventory, "example.com/crypto/cipher", "Generic"); found == nil || found.Parameters[0] != "example.com/crypto/cipher.Block" {
		t.Fatalf("type parameter constraint: %+v", found)
	}
	if found := member(inventory, "example.com/crypto/cipher", "Reader"); found == nil || found.Kind != "variable" || found.ReturnType != "io.Reader" {
		t.Fatalf("package variable: %+v", found)
	}
	if found := member(inventory, "example.com/crypto/cipher.Engine", "Reset"); found == nil || found.DeclaredBy != "example.com/crypto/cipher.base" {
		t.Fatalf("promoted method: %+v", found)
	}
	constructor := member(inventory, "example.com/crypto/cipher.Engine", "<init>")
	if constructor == nil || len(constructor.ParameterDetails) != 2 || constructor.ParameterDetails[0].Name != "Key" {
		t.Fatalf("struct literal constructor: %+v", constructor)
	}
	for _, absent := range []string{"WindowsOnly", "TestOnly", "hidden", "Other"} {
		if member(inventory, "example.com/crypto/cipher", absent) != nil || member(inventory, "example.com/crypto/nested", absent) != nil {
			t.Fatalf("%s should be excluded", absent)
		}
	}
	if inventory.Aliases["example.com/crypto/cipher.Alias"] != "example.com/crypto/cipher.Engine" {
		t.Fatalf("type alias: %v", inventory.Aliases)
	}

	// The zip's module@version root is the release; a mismatched request is rejected.
	request.Version = "v1.3.0"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "differs from the requested version") {
		t.Fatalf("wrong module version accepted: %v", err)
	}
	request.Version = "v1.2.0"

	// Requested namespaces that match nothing fail instead of shrinking the denominator.
	missing := request
	missing.Namespaces = []coverage.Namespace{{Name: "example.com/crypto/typo"}}
	if _, err := (Adapter{}).Inventory(context.Background(), missing); err == nil || !strings.Contains(err.Error(), "no public Go package") {
		t.Fatalf("absent namespace accepted: %v", err)
	}

	// Saved inventories are bound to the archive's bytes.
	saved := filepath.Join(t.TempDir(), "inventory.json")
	if err := coverage.WriteJSON(saved, inventory); err != nil {
		t.Fatal(err)
	}
	request.InventoryPath = saved
	if _, err := (Adapter{}).Inventory(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	writeTree(t, root, map[string]string{"cipher/extra.go": "package cipher\n\nfunc Extra() {}\n"})
	request.ArtifactPath = moduleZip(t, root, "example.com/crypto@v1.2.0")
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("changed module accepted: %v", err)
	}
}

// moduleZip packs a source tree in the module proxy layout, module@version/<files>.
func moduleZip(t *testing.T, root, prefix string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "module.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	err = filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, _ := filepath.Rel(root, name)
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		target, err := writer.Create(prefix + "/" + filepath.ToSlash(relative))
		if err != nil {
			return err
		}
		_, err = target.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestArchiveEntriesStayInside(t *testing.T) {
	for _, name := range []string{"../escape.go", "/abs/escape.go", "a/../../escape.go", `..\escape.go`, `a\b.go`} {
		if _, err := safeName(name); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	if name, err := safeName("example.com/m@v1.0.0/a.go"); err != nil || name != filepath.FromSlash("example.com/m@v1.0.0/a.go") {
		t.Fatalf("rejected valid entry: %q %v", name, err)
	}
}

func TestStandardLibraryFromGOROOT(t *testing.T) {
	// The local toolchain's GOROOT is a complete standard-library artifact.
	goroot := runtime.GOROOT()
	data, err := os.ReadFile(filepath.Join(goroot, "VERSION"))
	if err != nil {
		t.Skipf("GOROOT sources unavailable: %v", err)
	}
	release := strings.TrimPrefix(firstLine(data), "go")
	request := adapter.Request{Library: coverage.Library{ID: "gocrypto", Adapter: "go", Artifact: &coverage.Artifact{Ecosystem: "go", Coordinates: "std"}}, Language: "go", Version: release, ArtifactPath: goroot, Namespaces: []coverage.Namespace{{Name: "crypto", Recursive: true}}}
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if found := member(inventory, "crypto/aes", "NewCipher"); found == nil || found.ReturnType != "crypto/cipher.Block" {
		t.Fatalf("aes.NewCipher: %+v", found)
	}
	if found := member(inventory, "crypto/rand", "Reader"); found == nil || found.Kind != "variable" {
		t.Fatalf("rand.Reader: %+v", found)
	}
	if found := member(inventory, "crypto/tls.Config", "<init>"); found == nil || len(found.ParameterDetails) < 10 {
		t.Fatalf("tls.Config literal: %+v", found)
	}
	for _, entry := range inventory.Types {
		if strings.Contains(entry.Name, "/internal/") {
			t.Fatalf("internal package exposed: %s", entry.Name)
		}
	}
}

func TestEscapePathAndReleases(t *testing.T) {
	if escaped, _ := escapePath("github.com/Azure/SDK"); escaped != "github.com/!azure/!s!d!k" {
		t.Fatalf("escaped %q", escaped)
	}
	if !sameRelease("v0.31.0", "v0.31.0") || !sameRelease("1.24", "1.24.0") || sameRelease("1.24.1", "1.24.0") {
		t.Fatal("release comparison")
	}
}

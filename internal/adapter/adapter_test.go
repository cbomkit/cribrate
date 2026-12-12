package adapter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (transport roundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func client(status int, body string, calls *int) *http.Client {
	return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		*calls++
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func TestFetchPublishesOnlyVerifiedBytes(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "cache", "artifact.bin")
	calls := 0
	rejected := errors.New("rejected")
	if err := Fetch(context.Background(), client(http.StatusOK, "bad", &calls), "https://example.invalid/a", destination, func(string) error { return rejected }); !errors.Is(err, rejected) {
		t.Fatalf("verification failure not returned: %v", err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("unverified download was published")
	}
	if err := Fetch(context.Background(), client(http.StatusNotFound, "", &calls), "https://example.invalid/a", destination, nil); !NotFound(err) {
		t.Fatalf("missing artifact: %v", err)
	}

	// A verified download is published once and then served from the cache.
	if err := Fetch(context.Background(), client(http.StatusOK, "good", &calls), "https://example.invalid/a", destination, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	before := calls
	if err := Fetch(context.Background(), client(http.StatusOK, "other", &calls), "https://example.invalid/a", destination, nil); err != nil || calls != before {
		t.Fatalf("cached artifact downloaded again: %v", err)
	}
	if data, _ := os.ReadFile(destination); string(data) != "good" {
		t.Fatalf("cache content %q", data)
	}
}

func TestCachePathRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	if path, err := CachePath(root, "org/example", "crypto", "1.0", "crypto-1.0.jar"); err != nil || !strings.HasPrefix(path, root) {
		t.Fatalf("valid path: %q %v", path, err)
	}
	for _, component := range []string{"..", "a/../b", "", "a\\b", "c:d", "./a"} {
		if _, err := CachePath(root, component); err == nil {
			t.Fatalf("accepted %q", component)
		}
	}
}

func TestLocalArtifactAndTreeDigestFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "tree")
	if err := os.MkdirAll(filepath.Join(tree, "pkg"), 0755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(tree, "pkg", "a.go")
	if err := os.WriteFile(source, []byte("package pkg"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(tree, link); err != nil {
		t.Skip(err)
	}
	resolved, err := LocalArtifact(link, true)
	if err != nil {
		t.Fatal(err)
	}
	keep := func(relative string) bool { return strings.HasSuffix(relative, ".go") }
	first, err := TreeDigest(resolved, keep, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first == coverage.SHA256(nil) {
		t.Fatal("symlinked tree produced the empty digest")
	}
	if err := os.WriteFile(source, []byte("package pkg // changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if second, _ := TreeDigest(resolved, keep, nil); second == first {
		t.Fatal("content change did not change the digest")
	}
	if _, err := TreeDigest(resolved, func(string) bool { return false }, nil); err == nil {
		t.Fatal("empty selection produced a digest")
	}
	if _, err := LocalArtifact(tree, false); err == nil {
		t.Fatal("directory accepted where a file is required")
	}
}

func TestVerifyBindsInventoryToRequest(t *testing.T) {
	identity := Identity{Language: "go", Adapter: "go", Version: "1", Separator: "/", SameRelease: NumericRelease}
	inventory := coverage.Inventory{Language: "go", Adapter: coverage.Producer{Name: "go", Version: "1"}, NamespaceSeparator: "/",
		Library: coverage.InventoryLibrary{ID: "lib", Version: "1.2.0"}, ArtifactVersion: "1.2", ArtifactSHA256: "abc",
		Namespaces: []coverage.Namespace{{Name: "crypto", Recursive: true}}}
	request := Request{Library: coverage.Library{ID: "lib"}, Version: "1.2", Namespaces: []coverage.Namespace{{Name: "crypto/aes"}}}
	if err := Verify(inventory, request, "abc", identity); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*coverage.Inventory, *Request, *string){
		"adapter":  func(i *coverage.Inventory, _ *Request, _ *string) { i.Adapter.Version = "2" },
		"library":  func(_ *coverage.Inventory, r *Request, _ *string) { r.Library.ID = "other" },
		"checksum": func(_ *coverage.Inventory, _ *Request, digest *string) { *digest = "def" },
		"version":  func(_ *coverage.Inventory, r *Request, _ *string) { r.Version = "1.3" },
		"namespace": func(_ *coverage.Inventory, r *Request, _ *string) {
			r.Namespaces = []coverage.Namespace{{Name: "golang.org/x"}}
		},
	}
	for name, change := range tests {
		copied, request, digest := inventory, request, "abc"
		change(&copied, &request, &digest)
		if err := Verify(copied, request, digest, identity); err == nil {
			t.Fatalf("%s mismatch accepted", name)
		}
	}
}

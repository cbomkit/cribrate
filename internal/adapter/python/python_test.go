package python

import (
	"archive/zip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/adapter"
	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

func wheel(t *testing.T, files map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pkg-1.0-py3-none-any.whl")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWheelInventory(t *testing.T) {
	if _, err := exec.LookPath(interpreter()); err != nil {
		t.Skipf("Python unavailable: %v", err)
	}
	artifact := wheel(t, map[string]string{
		"pkg-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\n",
		"pkg/__init__.py":            "",
		"pkg/hashes.py": `import typing
Buffer = typing.Union[bytes, bytearray]

class HashAlgorithm:
    pass

class SHA256(HashAlgorithm):
    def __init__(self, data: Buffer, *, strict: bool = False) -> None: ...

def digest(algorithm: HashAlgorithm, data: bytes) -> bytes: ...
`,
	})
	request := adapter.Request{Library: coverage.Library{ID: "pkg", Adapter: "python"}, Language: "python", Version: "1.0", ArtifactPath: artifact, Namespaces: []coverage.Namespace{{Name: "pkg", Recursive: true}}}
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	var constructor, function *coverage.Member
	for index := range inventory.Members {
		member := &inventory.Members[index]
		if member.Owner == "pkg.hashes.SHA256" && member.Kind == "constructor" {
			constructor = member
		}
		if member.Owner == "pkg.hashes" && member.Name == "digest" {
			function = member
		}
	}
	if constructor == nil || constructor.Parameters[0] != "bytes | bytearray" || !constructor.ParameterDetails[1].KeywordOnly {
		t.Fatalf("constructor: %+v", constructor)
	}
	if function == nil || function.Kind != "function" || function.ReturnType != "bytes" {
		t.Fatalf("module function: %+v", function)
	}

	// A saved inventory is reused only for the same archive bytes.
	saved := filepath.Join(t.TempDir(), "inventory.json")
	if err := coverage.WriteJSON(saved, inventory); err != nil {
		t.Fatal(err)
	}
	request.InventoryPath = saved
	t.Setenv("CBOMKIT_PYTHON", filepath.Join(t.TempDir(), "absent-python"))
	if _, err := (Adapter{}).Inventory(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	request.Version = "2.0"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "differs from the requested version") {
		t.Fatalf("wrong version accepted: %v", err)
	}

	// A local artifact must contain the project the profile declares.
	t.Setenv("CBOMKIT_PYTHON", "")
	request.Version, request.InventoryPath = "1.0", ""
	request.Library.Artifact = &coverage.Artifact{Ecosystem: "pypi", Coordinates: "other-project"}
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "differs from the declared project") {
		t.Fatalf("project identity not checked: %v", err)
	}
	request.Library.Artifact.Coordinates = "PKG"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err != nil {
		t.Fatalf("normalized project name rejected: %v", err)
	}
}

func TestHelperFailuresAreReported(t *testing.T) {
	if _, err := exec.LookPath(interpreter()); err != nil {
		t.Skipf("Python unavailable: %v", err)
	}
	artifact := wheel(t, map[string]string{
		"pkg-1.0.dist-info/METADATA": "Name: pkg\nVersion: 1.0\n",
		"pkg/__init__.py":            "def broken(:\n",
	})
	request := adapter.Request{Library: coverage.Library{ID: "pkg", Adapter: "python"}, Language: "python", Version: "1.0", ArtifactPath: artifact, Namespaces: []coverage.Namespace{{Name: "pkg", Recursive: true}}}
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "Python inventory failed") {
		t.Fatalf("syntax error accepted: %v", err)
	}
	missing := wheel(t, map[string]string{"pkg/__init__.py": ""})
	request.ArtifactPath = missing
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "METADATA") {
		t.Fatalf("wheel without metadata accepted: %v", err)
	}
}

func TestReleaseComparison(t *testing.T) {
	if !sameRelease("46.0", "46.0.0") || sameRelease("46.0.3", "46.0.2") || !sameRelease("1.0rc1", "1.0RC1") {
		t.Fatal("release comparison")
	}
	for _, version := range []string{"46.0.3", "1.0rc1", "2.0.post1", "1.0.dev3"} {
		if !versionPattern.MatchString(version) {
			t.Fatalf("rejected %s", version)
		}
	}
	if versionPattern.MatchString("../1.0") {
		t.Fatal("accepted traversal")
	}
}

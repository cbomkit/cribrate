package python

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

func wheel(t *testing.T, files map[string]string) string {
	t.Helper()
	return zipArtifact(t, "pkg-1.0-py3-none-any.whl", files)
}

func zipArtifact(t *testing.T, filename string, files map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), filename)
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

func TestPreferredPyPIFile(t *testing.T) {
	cp34 := releaseFile{Filename: "pkg-1.0-cp34-none-win_amd64.whl", PackageType: "bdist_wheel"}
	cp35 := releaseFile{Filename: "pkg-1.0-cp35-cp35m-manylinux1_x86_64.whl", PackageType: "bdist_wheel"}
	py2 := releaseFile{Filename: "pkg-1.0-py2-none-any.whl", PackageType: "bdist_wheel"}
	universal := releaseFile{Filename: "pkg-1.0-py2.py3-none-any.whl", PackageType: "bdist_wheel"}
	abi3 := releaseFile{Filename: "pkg-1.0-cp39-abi3-manylinux_2_17_x86_64.whl", PackageType: "bdist_wheel"}
	yanked := releaseFile{Filename: "pkg-1.0-py3-none-any.whl", PackageType: "bdist_wheel", Yanked: true}
	tarSdist := releaseFile{Filename: "pkg-1.0.tar.gz", PackageType: "sdist"}
	zipSdist := releaseFile{Filename: "pkg-1.0.zip", PackageType: "sdist"}
	unsupported := releaseFile{Filename: "pkg-1.0.tar.bz2", PackageType: "sdist"}

	for _, test := range []struct {
		name  string
		files []releaseFile
		want  string
	}{
		{"platform before tar", []releaseFile{py2, tarSdist, cp35}, cp35.Filename},
		{"platform before zip", []releaseFile{zipSdist, cp34, yanked}, cp34.Filename},
		{"filename breaks ties", []releaseFile{cp35, cp34}, cp34.Filename},
		{"abi3 before platform", []releaseFile{cp34, abi3}, abi3.Filename},
		{"universal before abi3", []releaseFile{abi3, universal}, universal.Filename},
		{"sdist only", []releaseFile{unsupported, zipSdist}, zipSdist.Filename},
		{"no usable artifact", []releaseFile{py2, unsupported, yanked}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var got string
			if chosen := (release{URLs: test.files}).preferredFile(); chosen != nil {
				got = chosen.Filename
			}
			if got != test.want {
				t.Fatalf("chose %q, want %q", got, test.want)
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (transport roundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestPyPIInventory(t *testing.T) {
	if _, err := exec.LookPath(interpreter()); err != nil {
		t.Skipf("Python unavailable: %v", err)
	}
	const filename = "pkg-1.0-cp34-none-win_amd64.whl"
	artifact := zipArtifact(t, filename, map[string]string{
		"pkg-1.0.dist-info/METADATA": "Name: pkg\nVersion: 1.0\n",
		"Crypto/Hash/SHA256.py":      "raise RuntimeError('must not import')\ndef new(data=None): pass\n",
	})
	data, err := os.ReadFile(artifact)
	if err != nil {
		t.Fatal(err)
	}
	digest := coverage.SHA256(data)
	index := fmt.Sprintf(`{"urls":[
		{"filename":"pkg-1.0-cp27-none-win32.whl","packagetype":"bdist_wheel"},
		{"filename":"pkg-1.0.zip","packagetype":"sdist"},
		{"filename":%q,"packagetype":"bdist_wheel","url":"https://files.example/%s","digests":{"sha256":%q}}
	]}`, filename, filename, digest)
	client := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://pypi.org/pypi/pkg/1.0/json":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(index))}, nil
		case "https://files.example/" + filename:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
		default:
			return nil, fmt.Errorf("unexpected download: %s", req.URL)
		}
	})}
	request := adapter.Request{
		Library:  coverage.Library{ID: "pkg", Adapter: "python", Artifact: &coverage.Artifact{Ecosystem: "pypi", Coordinates: "pkg"}},
		Language: "python", Version: "1.0", CacheDirectory: t.TempDir(),
		Namespaces: []coverage.Namespace{{Name: "Crypto.Hash", Recursive: true}},
	}
	a := Adapter{Client: client}
	inventory, err := a.Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.ArtifactSHA256 != digest {
		t.Fatalf("wheel digest: got %s, want %s", inventory.ArtifactSHA256, digest)
	}
	if len(inventory.Members) != 1 || inventory.Members[0].Owner != "Crypto.Hash.SHA256" || inventory.Members[0].Name != "new" {
		t.Fatalf("unexpected wheel members: %+v", inventory.Members)
	}
	cached := filepath.Join(request.CacheDirectory, "pypi", "pkg", request.Version, filename)
	if err := os.WriteFile(cached, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("cached wheel checksum not checked: %v", err)
	}
}

func TestZipSdistInventory(t *testing.T) {
	if _, err := exec.LookPath(interpreter()); err != nil {
		t.Skipf("Python unavailable: %v", err)
	}
	artifact := zipArtifact(t, "pkg-1.0.zip", map[string]string{
		"pkg-1.0/PKG-INFO":                  "Name: pkg\nVersion: 1.0\n",
		"pkg-1.0/setup.py":                  "raise RuntimeError('must not run')\n",
		"pkg-1.0/lib/Crypto/Hash/SHA256.py": "def new(data=None): pass\n",
	})
	request := adapter.Request{
		Library:  coverage.Library{ID: "pkg", Adapter: "python"},
		Language: "python", Version: "1.0", ArtifactPath: artifact,
		Namespaces: []coverage.Namespace{{Name: "Crypto.Hash", Recursive: true}},
	}
	inventory, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Members) != 1 || inventory.Members[0].Owner != "Crypto.Hash.SHA256" {
		t.Fatalf("unexpected sdist members: %+v", inventory.Members)
	}
	request.Version = "2.0"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "differs from the requested version") {
		t.Fatalf("sdist version not checked: %v", err)
	}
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

def digest(algorithm: HashAlgorithm, data: bytes, **kwargs) -> bytes: ...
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
	if function == nil || function.Kind != "function" || function.ReturnType != "bytes" || !function.VariadicKeywords || function.Variadic {
		t.Fatalf("module function: %+v", function)
	}

	// A saved inventory is reused only for the same archive bytes.
	saved := filepath.Join(t.TempDir(), "inventory.json")
	if err := coverage.WriteJSON(saved, inventory); err != nil {
		t.Fatal(err)
	}
	request.InventoryPath = saved
	t.Setenv("CRIBRATE_PYTHON", filepath.Join(t.TempDir(), "absent-python"))
	reused, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(reused.Members, inventory.Members, func(a, b coverage.Member) bool {
		return coverage.Signature(a) == coverage.Signature(b)
	}) {
		t.Fatal("saved inventory changed callable signatures")
	}
	request.Version = "2.0"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "differs from the requested version") {
		t.Fatalf("wrong version accepted: %v", err)
	}

	// A local artifact must contain the project the profile declares.
	t.Setenv("CRIBRATE_PYTHON", "")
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

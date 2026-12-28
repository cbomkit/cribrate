package python

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

func hashlibRequest(version string) adapter.Request {
	return adapter.Request{
		Library: coverage.Library{
			ID: "python", Adapter: "python",
			Artifact: &coverage.Artifact{Ecosystem: "cpython", Coordinates: "hashlib"},
		},
		Language: "python", Version: version,
		Namespaces: []coverage.Namespace{{Name: "hashlib"}},
	}
}

func TestCPythonHashlib(t *testing.T) {
	// Use the installed CPython so the test needs neither a download nor a fixed patch.
	python, err := exec.LookPath(interpreter())
	if err != nil {
		t.Skipf("Python unavailable: %v", err)
	}
	out, err := exec.Command(python, "-I", "-S", "-c", `import sys
if sys.implementation.name == "cpython" and sys.version_info >= (3, 11) and sys.version_info.releaselevel == "final":
    print("%d.%d.%d" % sys.version_info[:3])`).Output()
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimSpace(string(out))
	if version == "" {
		t.Skip("needs final CPython 3.11+ with inspectable hashlib signatures")
	}

	// A version-specific runtime takes precedence over the default interpreter.
	line := version[:strings.LastIndex(version, ".")]
	t.Setenv("CRIBRATE_PYTHON_"+strings.ReplaceAll(line, ".", "_"), python)
	t.Setenv("CRIBRATE_PYTHON", filepath.Join(t.TempDir(), "absent"))
	request := hashlibRequest(version)
	got, err := (Adapter{}).Inventory(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}

	// Dynamic constructors, the named factory and helpers all belong to the public module.
	members := map[string]coverage.Member{}
	for _, m := range got.Members {
		if m.Owner != "hashlib" || m.Kind != "function" || strings.HasPrefix(m.Name, "_") {
			t.Fatalf("unexpected member: %+v", m)
		}
		members[m.Name] = m
	}
	for _, name := range []string{"md5", "sha256", "sha3_256", "shake_128", "blake2b", "new", "file_digest"} {
		if _, exists := members[name]; !exists {
			t.Errorf("missing hashlib.%s", name)
		}
	}
	if details := members["new"].ParameterDetails; len(details) == 0 || details[0].Name != "name" || details[0].Optional {
		t.Fatalf("new parameters: %+v", details)
	}

	// Reuse requires the same declarations and the exact requested patch.
	request.InventoryPath = filepath.Join(t.TempDir(), "api.json")
	if err := coverage.WriteJSON(request.InventoryPath, got); err != nil {
		t.Fatal(err)
	}
	if _, err := (Adapter{}).Inventory(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	got.ArtifactSHA256 = strings.Repeat("0", 64)
	if err := coverage.WriteJSON(request.InventoryPath, got); err != nil {
		t.Fatal(err)
	}
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("changed snapshot accepted: %v", err)
	}
	request.Version = line + ".999"
	if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), "expected CPython") {
		t.Fatalf("wrong patch accepted: %v", err)
	}
}

func TestCPythonRejectsUnsupportedRequests(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*adapter.Request)
		want   string
	}{
		{"coordinates", func(r *adapter.Request) { r.Library.Artifact.Coordinates = "other" }, "coordinates"},
		{"namespace", func(r *adapter.Request) { r.Namespaces = append(r.Namespaces, coverage.Namespace{Name: "other"}) }, "namespace"},
		{"artifact", func(r *adapter.Request) { r.ArtifactPath = "local.py" }, "--artifact"},
		{"prerelease", func(r *adapter.Request) { r.Version = "3.12.0rc1" }, "final CPython"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := hashlibRequest("3.12.0")
			test.change(&request)
			if _, err := (Adapter{}).Inventory(context.Background(), request); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

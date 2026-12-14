// Package cpp inventories OpenSSL's public C API from a source release.
package cpp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

type Adapter struct {
	Client *http.Client
}

var identity = adapter.Identity{
	Language: "cpp", Adapter: "cpp", Version: "2", Separator: "/",
	SameRelease: func(requested, actual string) bool { return requested == actual },
}

var (
	stable3 = regexp.MustCompile(`^3\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	// The last public releases of the two historical branches were 1.1.0l and 1.1.1w.
	stable11 = regexp.MustCompile(`^1\.1\.(?:0[a-l]?|1[a-w]?)$`)
)

func (a Adapter) Inventory(ctx context.Context, req adapter.Request) (coverage.Inventory, error) {
	if req.Language != identity.Language || req.Library.Adapter != identity.Adapter {
		return coverage.Inventory{}, fmt.Errorf("OpenSSL adapter requires language and adapter cpp")
	}
	artifact := req.Library.Artifact
	if artifact == nil || artifact.Ecosystem != "openssl" || artifact.Coordinates != "openssl/openssl" {
		return coverage.Inventory{}, fmt.Errorf("cpp adapter requires artifact {ecosystem: openssl, coordinates: openssl/openssl}")
	}
	if !stable3.MatchString(req.Version) && !stable11.MatchString(req.Version) {
		return coverage.Inventory{}, fmt.Errorf("expected a stable OpenSSL release (1.1.0 through 1.1.0l, 1.1.1 through 1.1.1w or 3.x.y), got %q", req.Version)
	}
	if len(req.Namespaces) == 0 {
		return coverage.Inventory{}, fmt.Errorf("OpenSSL inventory needs at least one header namespace")
	}
	if req.InventoryPath != "" && req.ArtifactPath == "" {
		return coverage.Inventory{}, fmt.Errorf("--inventory requires the original --artifact for checksum verification")
	}
	source, digest, err := a.resolve(ctx, req)
	if err != nil {
		return coverage.Inventory{}, err
	}
	var inventory coverage.Inventory
	if req.InventoryPath != "" {
		if _, err := coverage.Load(req.InventoryPath, "api-inventory", &inventory); err != nil {
			return coverage.Inventory{}, err
		}
		if inventory.SchemaVersion != 4 {
			return coverage.Inventory{}, fmt.Errorf("cpp adapter requires a v4 API inventory")
		}
	} else {
		files, err := readSource(ctx, source)
		if err != nil {
			return coverage.Inventory{}, fmt.Errorf("read OpenSSL source: %w", err)
		}
		inventory, err = inspect(ctx, files, req)
		if err != nil {
			return coverage.Inventory{}, err
		}
		inventory.ArtifactSHA256 = digest
		data, err := json.Marshal(inventory)
		if err != nil {
			return coverage.Inventory{}, err
		}
		if err := coverage.Validate(data, "api-inventory"); err != nil {
			return coverage.Inventory{}, err
		}
	}
	if err := adapter.Verify(inventory, req, digest, identity); err != nil {
		return coverage.Inventory{}, err
	}
	return inventory, nil
}

func (a Adapter) resolve(ctx context.Context, req adapter.Request) (string, string, error) {
	name := "openssl-" + req.Version
	filename := name + ".tar.gz"
	var source, expected string
	var err error
	if req.ArtifactPath != "" {
		source, err = adapter.LocalArtifact(req.ArtifactPath, true)
		if err != nil {
			return "", "", err
		}
		info, err := os.Stat(source)
		if err != nil {
			return "", "", err
		}
		if info.IsDir() {
			digest, err := adapter.TreeDigest(source, wanted, nil)
			return source, digest, err
		}
		expected, err = checksum(source+".sha256", filename)
		if err != nil && !os.IsNotExist(err) {
			return "", "", err
		}
	} else {
		if req.Version == "1.1.1r" {
			return "", "", fmt.Errorf("OpenSSL 1.1.1r has no published archive and checksum pair; use measure or review with --artifact and a local tarball or source tree")
		}
		source, err = adapter.CachePath(req.CacheDirectory, "openssl", req.Version, filename)
		if err != nil {
			return "", "", err
		}
		tag := name
		if stable11.MatchString(req.Version) {
			tag = "OpenSSL_" + strings.ReplaceAll(req.Version, ".", "_")
		}
		url := "https://github.com/openssl/openssl/releases/download/" + tag + "/" + filename
		if err := adapter.Fetch(ctx, a.Client, url+".sha256", source+".sha256", func(path string) error {
			_, err := checksum(path, filename)
			return err
		}); err != nil {
			return "", "", err
		}
		expected, err = checksum(source+".sha256", filename)
		if err != nil {
			return "", "", err
		}
		if err := adapter.Fetch(ctx, a.Client, url, source, func(path string) error {
			_, err := verifiedDigest(path, expected)
			return err
		}); err != nil {
			return "", "", err
		}
	}
	// Fetch skips its verifier on cache hits. Always check the bytes we use.
	digest, err := verifiedDigest(source, expected)
	return source, digest, err
}

func verifiedDigest(path, expected string) (string, error) {
	digest, err := coverage.FileSHA256(path)
	if err == nil && expected != "" && digest != expected {
		return "", fmt.Errorf("OpenSSL SHA-256 checksum mismatch: got %s, expected %s", digest, expected)
	}
	return digest, err
}

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// Older OpenSSL releases publish a bare digest; newer ones use sha256sum format.
func checksum(path, filename string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(data))
	if len(data) > 4096 || len(fields) == 0 || len(fields) > 2 || !sha256Hex.MatchString(fields[0]) ||
		len(fields) == 2 && strings.TrimPrefix(fields[1], "*") != filename {
		return "", fmt.Errorf("invalid OpenSSL .sha256 for %s", filename)
	}
	return strings.ToLower(fields[0]), nil
}

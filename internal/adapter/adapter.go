// Package adapter defines the boundary implemented by each supported ecosystem.
package adapter

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

// Request supplies identity, inventory scope, and acquisition options.
// Profiles and detector rules stay in the core; adapters never compute coverage.
type Request struct {
	Library        coverage.Library
	Language       string
	Version        string
	Namespaces     []coverage.Namespace
	ArtifactPath   string
	CacheDirectory string
	InventoryPath  string
	Log            io.Writer
}

// Adapter resolves an exact artifact and inventories its public API. Implementations
// return complete results or an error, never a silently truncated inventory.
// The returned document must conform to schemas/api-inventory.schema.json.
type Adapter interface {
	Inventory(context.Context, Request) (coverage.Inventory, error)
}

// Identity is the producer contract a saved inventory must satisfy before reuse.
type Identity struct {
	Language  string
	Adapter   string
	Version   string
	Separator string
	// SameRelease compares a requested and an inspected release in ecosystem terms.
	SameRelease func(requested, actual string) bool
}

// Verify binds an inventory to the request's ecosystem, library, version, bytes, and scope.
func Verify(inventory coverage.Inventory, request Request, digest string, identity Identity) error {
	if inventory.Language != identity.Language || inventory.Adapter.Name != identity.Adapter || inventory.Adapter.Version != identity.Version || inventory.NamespaceSeparator != identity.Separator {
		return fmt.Errorf("inventory was not produced by supported %s adapter v%s", identity.Adapter, identity.Version)
	}
	if inventory.Library.ID != request.Library.ID {
		return fmt.Errorf("inventory library differs from requested library")
	}
	if inventory.ArtifactSHA256 != digest {
		return fmt.Errorf("inventory checksum does not match the supplied artifact")
	}
	for _, version := range []string{inventory.ArtifactVersion, inventory.Library.Version} {
		if !identity.SameRelease(request.Version, version) {
			return fmt.Errorf("artifact version %q differs from the requested version %q", version, request.Version)
		}
	}
	for _, scope := range request.Namespaces {
		if !coverage.CoversNamespace(scope, inventory.Namespaces, identity.Separator) {
			return fmt.Errorf("inventory lacks a requested package; regenerate it without --inventory")
		}
	}
	return nil
}

// NumericRelease treats trailing zero components as equivalent, so 1.81 matches 1.81.0.
func NumericRelease(requested, actual string) bool {
	left, err := coverage.NormalizeVersion(requested)
	if err != nil {
		return false
	}
	right, err := coverage.NormalizeVersion(actual)
	return err == nil && left == right
}

// LocalArtifact resolves a user-supplied artifact, including symlinks, to an absolute
// regular file or directory. Resolution matters because directory walks do not follow
// a symlinked root, which would make digests and package discovery silently empty.
func LocalArtifact(path string, directories bool) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absolute, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", err
	}
	if info.IsDir() && directories {
		return absolute, nil
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("artifact must be a regular file")
	}
	return absolute, nil
}

// TreeDigest identifies a source directory by the relative paths and contents of the
// files that keep reports. An empty selection is an error, never an empty-input digest.
func TreeDigest(root string, keep func(relative string) bool, skipDirectory func(name string) bool) (string, error) {
	var builder strings.Builder
	files := 0
	err := filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(root, name)
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			if name != root && skipDirectory != nil && skipDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !keep(relative) {
			return nil
		}
		digest, err := coverage.FileSHA256(name)
		if err != nil {
			return err
		}
		builder.WriteString(relative + "\x00" + digest + "\n")
		files++
		return nil
	})
	if err != nil {
		return "", err
	}
	if files == 0 {
		return "", fmt.Errorf("artifact directory %s contains no source files", root)
	}
	return coverage.SHA256([]byte(builder.String())), nil
}

// CachePath joins cache components after rejecting traversal through any of them.
func CachePath(root string, components ...string) (string, error) {
	parts := []string{root}
	for _, component := range components {
		for _, part := range strings.Split(component, "/") {
			if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `\:`) {
				return "", fmt.Errorf("invalid artifact path component %q", component)
			}
			parts = append(parts, part)
		}
	}
	return filepath.Join(parts...), nil
}

// MaxDownload bounds a single artifact download; the largest supported artifacts,
// such as .NET reference packs and Go source releases, are well below it.
const MaxDownload = 1 << 30

// Fetch downloads url to destination unless it is cached. The verify callback inspects
// the complete staged file, and only verified bytes are published to the cache.
func Fetch(ctx context.Context, client *http.Client, url, destination string, verify func(path string) error) error {
	if _, err := os.Stat(destination); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, response.Status)
	}
	if response.ContentLength > MaxDownload {
		return fmt.Errorf("download %s exceeds %d bytes", url, MaxDownload)
	}
	return coverage.WriteAtomic(destination, func(writer io.Writer) error {
		file := writer.(*os.File)
		written, err := io.Copy(file, io.LimitReader(response.Body, MaxDownload+1))
		if err != nil {
			return err
		}
		if written > MaxDownload {
			return fmt.Errorf("download %s exceeds %d bytes", url, MaxDownload)
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if verify == nil {
			return nil
		}
		return verify(file.Name())
	})
}

// NotFound reports a download failure that another repository might satisfy.
func NotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), http.StatusText(http.StatusNotFound))
}

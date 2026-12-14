package cpp

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	versionFile = "VERSION.dat"
	headerDir   = "include/openssl"
	libcrypto   = "libcrypto"
	libssl      = "libssl"
)

func exportFile(owner string) string { return "util/" + owner + ".num" }

func wanted(name string) bool {
	return name == versionFile || name == exportFile(libcrypto) || name == exportFile(libssl) ||
		path.Dir(name) == headerDir && (strings.HasSuffix(name, ".h") || strings.HasSuffix(name, ".h.in"))
}

// Read just the inputs to inspection. No archive entry is extracted or executed.
func readSource(ctx context.Context, source string) (map[string]string, error) {
	files := map[string]string{}
	remaining := int64(32 << 20)
	add := func(name string, size int64, reader io.Reader) error {
		if _, exists := files[name]; exists {
			return fmt.Errorf("duplicate OpenSSL source %s", name)
		}
		if size > remaining {
			return fmt.Errorf("OpenSSL source exceeds size limit at %s", name)
		}
		data, err := io.ReadAll(io.LimitReader(reader, size+1))
		if err != nil {
			return err
		}
		if int64(len(data)) != size {
			return fmt.Errorf("unexpected size for %s", name)
		}
		remaining -= size
		files[name] = string(data)
		return nil
	}
	info, err := os.Stat(source)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		err := filepath.WalkDir(source, func(filename string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(source, filename)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(rel)
			if !wanted(name) {
				return nil
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("expected a regular file for %s", name)
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			file, err := os.Open(filename)
			if err != nil {
				return err
			}
			defer file.Close()
			return add(name, info.Size(), file)
		})
		return files, err
	}

	file, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	stream := &io.LimitedReader{R: compressed, N: 1 << 30}
	archive := tar.NewReader(stream)
	root := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := archive.Next()
		if err == io.EOF {
			// Read through the gzip trailer to verify its checksum.
			if _, err := io.Copy(io.Discard, stream); err != nil {
				return nil, err
			}
			if stream.N == 0 {
				return nil, fmt.Errorf("OpenSSL archive exceeds size limit")
			}
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(strings.TrimSuffix(header.Name, "/"), "./")
		if !fs.ValidPath(name) || strings.Contains(name, `\`) {
			return nil, fmt.Errorf("invalid OpenSSL archive path %q", header.Name)
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		prefix, relative, _ := strings.Cut(name, "/")
		if wanted(name) {
			prefix, relative = ".", name
		}
		if !wanted(relative) {
			continue
		}
		if root != "" && root != prefix {
			return nil, fmt.Errorf("multiple OpenSSL source roots")
		}
		root = prefix
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("expected a regular file for %s", name)
		}
		if err := add(relative, header.Size, archive); err != nil {
			return nil, err
		}
	}
}

func releaseOf(data string) (string, error) {
	values := map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if _, exists := values[key]; exists {
			return "", fmt.Errorf("duplicate %s in %s", key, versionFile)
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	version := values["MAJOR"] + "." + values["MINOR"] + "." + values["PATCH"]
	if !stableRelease.MatchString(version) || values["PRE_RELEASE_TAG"] != "" || values["BUILD_METADATA"] != "" {
		return "", fmt.Errorf("missing or invalid %s: expected a stable OpenSSL 3.x release", versionFile)
	}
	return version, nil
}

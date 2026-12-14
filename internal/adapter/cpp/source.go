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
	"regexp"
	"strconv"
	"strings"
)

const (
	versionFile   = "VERSION.dat"
	headerDir     = "include/openssl"
	versionHeader = headerDir + "/opensslv.h"
	libcrypto     = "libcrypto"
	libssl        = "libssl"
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

func sourceRelease(files map[string]string, requested string) (string, error) {
	file, parse := versionFile, releaseOf
	if stable11.MatchString(requested) {
		if _, exists := files[versionFile]; exists {
			return "", fmt.Errorf("unexpected %s in OpenSSL %s source", versionFile, requested)
		}
		file, parse = versionHeader, legacyReleaseOf
	}
	version, err := parse(files[file])
	if err != nil {
		return "", err
	}
	if version != requested {
		return "", fmt.Errorf("OpenSSL %s version %q differs from the requested version %q", file, version, requested)
	}
	return version, nil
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
	if !stable3.MatchString(version) || values["PRE_RELEASE_TAG"] != "" || values["BUILD_METADATA"] != "" {
		return "", fmt.Errorf("missing or invalid %s: expected a stable OpenSSL 3.x release", versionFile)
	}
	return version, nil
}

var (
	versionDefine = regexp.MustCompile(`^#\s*define\s+OPENSSL_VERSION_(NUMBER|TEXT)\b(.*)$`)
	versionNumber = regexp.MustCompile(`^0[xX]1010([01])([[:xdigit:]]{2})[fF][lL]?$`)
	versionText   = regexp.MustCompile(`^"OpenSSL ([^ "]+)(?:\s+[^"]*)?"$`)
	headerComment = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
)

// OpenSSL 1.1 encodes MNNFFPPS in hex: PP is the patch letter (a = 1),
// and only status f denotes a final release. 1.1.0 also has a -fips text
// branch; both spellings must agree with the same numeric release.
func legacyReleaseOf(data string) (string, error) {
	var version, text, fips string
	for _, line := range strings.Split(headerComment.ReplaceAllString(data, " "), "\n") {
		match := versionDefine.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		value := strings.TrimSpace(match[2])
		if match[1] == "NUMBER" {
			number := versionNumber.FindStringSubmatch(value)
			if number == nil || version != "" {
				return "", fmt.Errorf("invalid or duplicate OPENSSL_VERSION_NUMBER in %s: expected a stable OpenSSL 1.1 release", versionHeader)
			}
			version = "1.1." + number[1]
			if patch, _ := strconv.ParseUint(number[2], 16, 8); patch != 0 {
				version += string(rune('a' + patch - 1))
			}
			continue
		}
		label := versionText.FindStringSubmatch(value)
		switch {
		case label == nil:
			return "", fmt.Errorf("invalid OPENSSL_VERSION_TEXT in %s", versionHeader)
		case strings.HasSuffix(label[1], "-fips") && fips == "":
			fips = label[1]
		case text == "":
			text = label[1]
		default:
			return "", fmt.Errorf("duplicate OPENSSL_VERSION_TEXT in %s", versionHeader)
		}
	}
	if !stable11.MatchString(version) || text != version || fips != "" && fips != version+"-fips" {
		return "", fmt.Errorf("missing or invalid %s: OPENSSL_VERSION_NUMBER and OPENSSL_VERSION_TEXT must identify the same stable OpenSSL 1.1 release", versionHeader)
	}
	return version, nil
}

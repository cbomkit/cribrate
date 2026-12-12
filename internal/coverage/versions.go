package coverage

import (
	"fmt"
	"regexp"
	"strings"
)

// Bounds limit a profile decision to the half-open release range [Since, Until).
// An empty bound is open, so a decision without bounds applies to every release.
type Bounds struct {
	Since string `json:"since,omitempty"`
	Until string `json:"until,omitempty"`
}

func (b Bounds) bounded() bool {
	return b.Since != "" || b.Until != ""
}

// Includes reports whether version falls inside the bounds.
func (b Bounds) Includes(version string) (bool, error) {
	if b.Since != "" {
		order, err := CompareVersions(version, b.Since)
		if err != nil {
			return false, err
		}
		if order < 0 {
			return false, nil
		}
	}
	if b.Until != "" {
		order, err := CompareVersions(version, b.Until)
		if err != nil {
			return false, err
		}
		if order >= 0 {
			return false, nil
		}
	}
	return true, nil
}

func (b Bounds) validate(subject string) error {
	for _, bound := range []string{b.Since, b.Until} {
		if bound != "" {
			if _, err := parseVersion(bound); err != nil {
				return fmt.Errorf("%s: %w", subject, err)
			}
		}
	}
	if b.Since != "" && b.Until != "" {
		if order, _ := CompareVersions(b.Since, b.Until); order >= 0 {
			return fmt.Errorf("%s: since %q must precede until %q", subject, b.Since, b.Until)
		}
	}
	return nil
}

type version struct {
	release []string
	// suffix orders a release qualifier: -1 for pre-releases, 0 for none or build
	// metadata, and 1 for post-releases.
	suffix    int
	qualifier string
}

var versionPrefix = regexp.MustCompile(`^(?:v|go)?([0-9]+(?:\.[0-9]+)*)(.*)$`)

// parseVersion reads the numeric release shared by Maven, PyPI, NuGet, Go, and JDK
// versions. Trailing zero components are insignificant, so 1.81 equals 1.81.0.
func parseVersion(value string) (version, error) {
	match := versionPrefix.FindStringSubmatch(value)
	if match == nil {
		return version{}, fmt.Errorf("version %q has no numeric release", value)
	}
	parts := strings.Split(match[1], ".")
	for index, part := range parts {
		parts[index] = strings.TrimLeft(part, "0")
		if parts[index] == "" {
			parts[index] = "0"
		}
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	parsed := version{release: parts, qualifier: strings.ToLower(match[2])}
	switch {
	case parsed.qualifier == "" || strings.HasPrefix(parsed.qualifier, "+"):
		parsed.qualifier = ""
	case strings.Contains(parsed.qualifier, "post"):
		parsed.suffix = 1
	default:
		parsed.suffix = -1
	}
	return parsed, nil
}

// CompareVersions orders two releases by their numeric components. A pre-release such
// as 2.0-rc1 or 2.0rc1 precedes 2.0, and a post-release such as 2.0.post1 follows it.
func CompareVersions(left, right string) (int, error) {
	a, err := parseVersion(left)
	if err != nil {
		return 0, err
	}
	b, err := parseVersion(right)
	if err != nil {
		return 0, err
	}
	for index := 0; index < len(a.release) || index < len(b.release); index++ {
		x, y := "0", "0"
		if index < len(a.release) {
			x = a.release[index]
		}
		if index < len(b.release) {
			y = b.release[index]
		}
		if len(x) != len(y) {
			return sign(len(x) - len(y)), nil
		}
		if x != y {
			return strings.Compare(x, y), nil
		}
	}
	if a.suffix != b.suffix {
		return sign(a.suffix - b.suffix), nil
	}
	return strings.Compare(a.qualifier, b.qualifier), nil
}

func sign(value int) int {
	switch {
	case value < 0:
		return -1
	case value > 0:
		return 1
	}
	return 0
}

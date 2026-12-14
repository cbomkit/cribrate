package cpp

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

const library = "libcrypto"

type export struct {
	platforms  []string
	conditions []string
}

// Each ordinal can have different names on different platforms. The name,
// rather than the ordinal, is the identity visible to callers.
var exportLine = regexp.MustCompile(`^([A-Za-z_]\w*)\s+\d+\s+\d+(?:_\d+)*\s+(EXIST|NOEXIST):([!\w,]*):(FUNCTION|VARIABLE):([!\w,]*)$`)

func exports(data string) (map[string]export, error) {
	result := map[string]export{}
	for index, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		match := exportLine.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("%s:%d: malformed export %q", exportFile, index+1, line)
		}
		if match[2] == "NOEXIST" || match[4] != "FUNCTION" {
			continue
		}
		name := match[1]
		if _, exists := result[name]; exists {
			return nil, fmt.Errorf("%s:%d: duplicate export %s", exportFile, index+1, name)
		}
		entry := export{}
		if match[3] != "" {
			entry.platforms = strings.Split(match[3], ",")
		}
		if match[5] != "" {
			entry.conditions = strings.Split(match[5], ",")
		}
		result[name] = entry
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("missing or empty %s: no live function exports", exportFile)
	}
	return result, nil
}

type collector struct {
	exports map[string]export
	members map[string]coverage.Member
}

func (c *collector) add(header string, member coverage.Member) error {
	if previous, ok := c.members[member.Name]; ok {
		if previous.ReturnType != member.ReturnType || previous.Variadic != member.Variadic ||
			!slices.Equal(previous.Parameters, member.Parameters) {
			return fmt.Errorf("%s: conflicting declarations of %s in %v", header, member.Name, previous.Headers)
		}
		if !slices.Contains(previous.Headers, header) {
			previous.Headers = append(previous.Headers, header)
			c.members[member.Name] = previous
		}
		return nil
	}
	member.Owner, member.DeclaredBy = library, library
	member.Kind, member.Static = "function", true
	member.Headers = []string{header}
	entry := c.exports[member.Name]
	member.Conditions, member.Platforms = entry.conditions, entry.platforms
	c.members[member.Name] = member
	return nil
}

func inspect(ctx context.Context, files map[string]string, req adapter.Request) (coverage.Inventory, error) {
	version, err := releaseOf(files[versionFile])
	if err != nil {
		return coverage.Inventory{}, err
	}
	if version != req.Version {
		return coverage.Inventory{}, fmt.Errorf("OpenSSL %s version %q differs from the requested version %q", versionFile, version, req.Version)
	}
	live, err := exports(files[exportFile])
	if err != nil {
		return coverage.Inventory{}, err
	}
	c := collector{exports: live, members: map[string]coverage.Member{}}
	headers, macros := readHeaders(files)
	scopes := []coverage.Namespace{}
	all := false
	for _, scope := range req.Namespaces {
		if scope.Recursive && scope.Name == headerDir && len(headers) != 0 {
			all = true
		} else if _, exists := headers[scope.Name]; !exists || scope.Recursive {
			return coverage.Inventory{}, fmt.Errorf("no public OpenSSL header matches requested namespace %q", scope.Name)
		}
	}
	if all {
		scopes = append(scopes, coverage.Namespace{Name: headerDir, Recursive: true})
	}
	// Declaration macros often live outside the requested headers. Only their
	// invocations determine which public package declares a function.
	for _, header := range slices.Sorted(maps.Keys(headers)) {
		if err := ctx.Err(); err != nil {
			return coverage.Inventory{}, err
		}
		if !coverage.CoversNamespace(coverage.Namespace{Name: header}, req.Namespaces, "/") {
			continue
		}
		scopes = append(scopes, coverage.Namespace{Name: header})
		code, err := macros.expand(headers[header])
		if err != nil {
			return coverage.Inventory{}, fmt.Errorf("%s: %w", header, err)
		}
		if err := c.declarations(header, code); err != nil {
			return coverage.Inventory{}, fmt.Errorf("%s: %w", header, err)
		}
	}
	if err := c.aliases(macros, scopes); err != nil {
		return coverage.Inventory{}, err
	}
	if all && req.Log != nil {
		var missing []string
		for name := range live {
			if _, found := c.members[name]; !found {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			fmt.Fprintf(req.Log, "OpenSSL: %d libcrypto exports without public declarations: %s\n", len(missing), strings.Join(missing, ", "))
		}
	}
	inventory := coverage.Inventory{
		SchemaVersion: 4, Language: identity.Language,
		Library:         coverage.InventoryLibrary{ID: req.Library.ID, Version: version},
		Adapter:         coverage.Producer{Name: identity.Adapter, Version: identity.Version},
		Runtime:         coverage.Producer{Name: "Go", Version: runtime.Version()},
		ArtifactVersion: version, NamespaceSeparator: identity.Separator, Namespaces: scopes,
		UniversalTypes: []string{}, Symbols: []string{library}, Hierarchy: map[string][]string{library: {}},
		Types:   []coverage.Type{{Name: library, Namespace: library, Module: true}},
		Members: []coverage.Member{},
	}
	for _, name := range slices.Sorted(maps.Keys(c.members)) {
		member := c.members[name]
		slices.Sort(member.Headers)
		inventory.Members = append(inventory.Members, member)
		inventory.Hierarchy[member.ReturnType] = []string{}
		for _, parameter := range member.Parameters {
			inventory.Hierarchy[parameter] = []string{}
		}
	}
	return inventory, nil
}

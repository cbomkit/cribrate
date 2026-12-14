package cpp

import (
	"context"
	"fmt"
	"io"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/cbomkit/cribrate/internal/adapter"
	"github.com/cbomkit/cribrate/internal/coverage"
)

type export struct {
	owner      string
	platforms  []string
	conditions []string
}

type collector struct {
	exports map[string]export                     // public C name -> export
	members map[string]map[string]coverage.Member // module -> public C name -> declaration
}

// Each ordinal can have different names on different platforms. The name,
// rather than the ordinal, is the identity visible to callers.
var exportLine = regexp.MustCompile(`^([A-Za-z_]\w*)\s+\d+\s+\d+(?:_\d+)*\s+(EXIST|NOEXIST):([!\w,]*):(FUNCTION|VARIABLE):([!\w,]*)$`)

func (c *collector) readExports(owner, data string) error {
	filename := exportFile(owner)
	before := len(c.exports)
	for index, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		match := exportLine.FindStringSubmatch(line)
		if match == nil {
			return fmt.Errorf("%s:%d: malformed export %q", filename, index+1, line)
		}
		if match[2] == "NOEXIST" || match[4] != "FUNCTION" {
			continue
		}
		name := match[1]
		if previous, exists := c.exports[name]; exists {
			return fmt.Errorf("%s:%d: duplicate export %s already listed in %s", filename, index+1, name, exportFile(previous.owner))
		}
		entry := export{owner: owner}
		if match[3] != "" {
			entry.platforms = strings.Split(match[3], ",")
		}
		if match[5] != "" {
			entry.conditions = strings.Split(match[5], ",")
		}
		c.exports[name] = entry
	}
	if len(c.exports) == before {
		return fmt.Errorf("missing or empty %s: no live function exports", filename)
	}
	return nil
}

func (c *collector) module(owner string) map[string]coverage.Member {
	if c.members[owner] == nil {
		c.members[owner] = map[string]coverage.Member{}
	}
	return c.members[owner]
}

func (c *collector) add(header string, member coverage.Member) error {
	entry := c.exports[member.Name]
	owner := entry.owner
	if member.Macro {
		owner = headerModule(header)
	}
	members := c.module(owner)
	if previous, ok := members[member.Name]; ok {
		if previous.ReturnType != member.ReturnType || previous.Variadic != member.Variadic ||
			!slices.Equal(previous.Parameters, member.Parameters) {
			return fmt.Errorf("%s: conflicting declarations of %s in %v", header, member.Name, previous.Headers)
		}
		if !slices.Contains(previous.Headers, header) {
			previous.Headers = append(previous.Headers, header)
			members[member.Name] = previous
		}
		return nil
	}
	member.Owner, member.DeclaredBy = owner, owner
	member.Kind, member.Static = "function", true
	member.Headers = []string{header}
	member.Conditions, member.Platforms = entry.conditions, entry.platforms
	members[member.Name] = member
	return nil
}

// Only a recursive scan can tell that an export has no public declaration.
func (c *collector) reportMissing(log io.Writer) {
	missing := map[string][]string{}
	for name, entry := range c.exports {
		if _, found := c.members[entry.owner][name]; !found {
			missing[entry.owner] = append(missing[entry.owner], name)
		}
	}
	for _, owner := range slices.Sorted(maps.Keys(missing)) {
		names := missing[owner]
		slices.Sort(names)
		fmt.Fprintf(log, "OpenSSL: %d %s exports without public declarations: %s\n", len(names), owner, strings.Join(names, ", "))
	}
}

func inspect(ctx context.Context, files map[string]string, req adapter.Request) (coverage.Inventory, error) {
	version, err := releaseOf(files[versionFile])
	if err != nil {
		return coverage.Inventory{}, err
	}
	if version != req.Version {
		return coverage.Inventory{}, fmt.Errorf("OpenSSL %s version %q differs from the requested version %q", versionFile, version, req.Version)
	}
	c := collector{exports: map[string]export{}, members: map[string]map[string]coverage.Member{}}
	if err := c.readExports(libcrypto, files[exportFile(libcrypto)]); err != nil {
		return coverage.Inventory{}, err
	}
	headers, macros := readHeaders(files)
	scopes := []coverage.Namespace{}
	all := false
	for _, scope := range req.Namespaces {
		if scope.Recursive && scope.Name == headerDir && len(headers) != 0 {
			all = true
		} else if _, exists := headers[scope.Name]; !exists || scope.Recursive {
			return coverage.Inventory{}, fmt.Errorf("no public OpenSSL header matches requested namespace %q", scope.Name)
		} else {
			// Even an empty header has a module for missing-method diagnostics.
			c.module(headerModule(scope.Name))
		}
	}
	if all {
		scopes = append(scopes, coverage.Namespace{Name: headerDir, Recursive: true})
		c.module(libcrypto)
		c.module(libssl)
	}
	// A partial libcrypto-only source tree may omit libssl.num. When available,
	// use both lists, since export ownership is independent of header location.
	if data, present := files[exportFile(libssl)]; present || c.members[libssl] != nil {
		if err := c.readExports(libssl, data); err != nil {
			return coverage.Inventory{}, err
		}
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
		c.reportMissing(req.Log)
	}

	inventory := coverage.Inventory{
		SchemaVersion: 4, Language: identity.Language,
		Library:         coverage.InventoryLibrary{ID: req.Library.ID, Version: version},
		Adapter:         coverage.Producer{Name: identity.Adapter, Version: identity.Version},
		Runtime:         coverage.Producer{Name: "Go", Version: runtime.Version()},
		ArtifactVersion: version, NamespaceSeparator: identity.Separator, Namespaces: scopes,
		UniversalTypes: []string{}, Hierarchy: map[string][]string{},
		Members: []coverage.Member{},
	}
	for _, owner := range slices.Sorted(maps.Keys(c.members)) {
		inventory.Symbols = append(inventory.Symbols, owner)
		inventory.Hierarchy[owner] = []string{}
		inventory.Types = append(inventory.Types, coverage.Type{Name: owner, Namespace: owner, Module: true})
		members := c.members[owner]
		for _, name := range slices.Sorted(maps.Keys(members)) {
			member := members[name]
			slices.Sort(member.Headers)
			inventory.Members = append(inventory.Members, member)
			inventory.Hierarchy[member.ReturnType] = []string{}
			for _, parameter := range member.Parameters {
				inventory.Hierarchy[parameter] = []string{}
			}
		}
	}
	return inventory, nil
}

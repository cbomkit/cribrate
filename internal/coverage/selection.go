package coverage

import (
	"fmt"
	"strings"
)

func LibraryFor(manifest Manifest, id string) (Library, error) {
	libraries := manifest.Libraries
	if manifest.Library != nil {
		libraries = []Library{*manifest.Library}
	}
	available := []string{}
	for _, library := range libraries {
		if library.ID == id {
			return library, nil
		}
		available = append(available, library.ID)
	}
	return Library{}, fmt.Errorf("requested library differs from manifest libraries; available IDs: %s", strings.Join(available, ", "))
}

// ProfileLibrary applies a profile's acquisition overrides to the manifest's descriptor.
// A detector library group, such as auth, can span artifacts that profiles measure separately.
func ProfileLibrary(manifest Manifest, profile Profile) (Library, error) {
	library, err := LibraryFor(manifest, profile.Library)
	if err != nil {
		return Library{}, err
	}
	if profile.Adapter != "" {
		library.Adapter = profile.Adapter
	}
	if profile.Artifact != nil {
		artifact := *profile.Artifact
		library.Artifact = &artifact
	}
	return library, nil
}

// SelectRules is the policy boundary for future @LibraryVersions integration.
// Today every dependency reachable from the selected library roots is retained.
func SelectRules(manifest Manifest, id, version string) (Selection, error) {
	if _, err := LibraryFor(manifest, id); err != nil {
		return Selection{}, err
	}

	// Start at the library's entries, including dependencies from other bundles.
	roots := manifest.Roots
	if manifest.LibraryRoots != nil {
		roots = manifest.LibraryRoots[id]
	}
	byID := map[string]Rule{}
	for _, rule := range manifest.Rules {
		byID[rule.ID] = rule
	}
	pending := append([]string{}, roots...)
	reachable := map[string]bool{}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if reachable[id] {
			continue
		}
		rule, ok := byID[id]
		if !ok {
			return Selection{}, fmt.Errorf("unknown rule reference %q", id)
		}
		reachable[id] = true
		pending = append(pending, rule.Children...)
		for _, parameter := range rule.Parameters {
			pending = append(pending, parameter.Children...)
		}
	}

	// Preserve export order and identify the policy in every report.
	rules := []Rule{}
	for _, rule := range manifest.Rules {
		if reachable[rule.ID] {
			rules = append(rules, rule)
		}
	}
	return Selection{Roots: roots, Rules: rules, Policy: "library-dependency-closure", Library: id, Version: version}, nil
}

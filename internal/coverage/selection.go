package coverage

import (
	"fmt"
	"sort"
	"strings"
)

// Tags maps each declaring rule set to its @LibraryVersions tag.
func Tags(manifest Manifest) map[string]LibraryTag {
	tags := map[string]LibraryTag{}
	for _, set := range manifest.RuleSets {
		if set.Versions != nil && set.Versions.Library != nil {
			tags[set.ID] = *set.Versions
		}
	}
	return tags
}

// TaggedLibraries lists the library and platform ids declared by the manifest's rule sets.
func TaggedLibraries(manifest Manifest) []string {
	seen := map[string]bool{}
	for _, tag := range Tags(manifest) {
		seen[*tag.Library] = true
	}
	return sortedKeys(seen)
}

// ProfileLibrary describes the artifact a profile measures. Acquisition comes from the
// profile alone; the manifest supplies only the language and the rule-set tags.
func ProfileLibrary(manifest Manifest, profile Profile) (Library, error) {
	if !slicesContains(TaggedLibraries(manifest), profile.Library) {
		return Library{}, fmt.Errorf("library %q is not tagged by any rule set in the %s manifest; known libraries: %s", profile.Library, manifest.Language, strings.Join(TaggedLibraries(manifest), ", "))
	}
	library := Library{ID: profile.Library, Adapter: profile.Adapter}
	if library.Adapter == "" {
		library.Adapter = manifest.Language
	}
	if profile.Artifact != nil {
		artifact := *profile.Artifact
		library.Artifact = &artifact
	}
	return library, nil
}

func slicesContains(values []string, value string) bool {
	index := sort.SearchStrings(values, value)
	return index < len(values) && values[index] == value
}

// selects mirrors the engine's LibrarySelection for one release of one library or
// platform: a set of the selected id runs within its range; another platform's set
// runs, as the selection does not name its platform; another library's set does not.
func (o versionOrder) selects(tag LibraryTag, library, version string) (bool, error) {
	if *tag.Library != library {
		return tag.Platform, nil
	}
	bounds := Bounds{}
	if tag.Since != nil {
		bounds.Since = *tag.Since
	}
	if tag.Until != nil {
		bounds.Until = *tag.Until
	}
	return o.includes(bounds, version)
}

// SelectRules keeps the rules a scan runs for one library release. Like the engine, it
// filters the module roots and every rule followed from a selected rule, so a rule
// reachable only through deselected rules is never reached.
func SelectRules(manifest Manifest, library, version string) (Selection, error) {
	order := orderFor(manifest.Language, library)
	tags := Tags(manifest)
	byID := map[string]Rule{}
	for _, rule := range manifest.Rules {
		byID[rule.ID] = rule
	}
	selection := Selection{Policy: "library-release", Library: library, Version: version, VersionAware: true, Roots: []string{}, Dropped: map[string]int{}}
	decided := map[string]bool{}
	selected := func(id string) (bool, error) {
		if result, ok := decided[id]; ok {
			return result, nil
		}
		rule, ok := byID[id]
		if !ok {
			return false, fmt.Errorf("unknown rule reference %q", id)
		}
		if rule.DeclaringRuleSet == nil {
			return false, fmt.Errorf("rule %s has no declaring rule set; re-export the manifest with a current sonar-cryptography", id)
		}
		tag, ok := tags[*rule.DeclaringRuleSet]
		if !ok {
			return false, fmt.Errorf("rule set %s has no library", *rule.DeclaringRuleSet)
		}
		result, err := order.selects(tag, library, version)
		if err != nil {
			return false, fmt.Errorf("rule set %s: %w", *rule.DeclaringRuleSet, err)
		}
		decided[id] = result
		return result, nil
	}

	// Follow only selected edges, as the engine never reaches a deselected rule.
	pending := []string{}
	for _, root := range manifest.Roots {
		ok, err := selected(root)
		if err != nil {
			return Selection{}, err
		}
		if ok {
			selection.Roots = append(selection.Roots, root)
			pending = append(pending, root)
		}
	}
	reachable := map[string]bool{}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if reachable[id] {
			continue
		}
		reachable[id] = true
		rule := byID[id]
		children := append([]string{}, rule.Children...)
		for _, parameter := range rule.Parameters {
			children = append(children, parameter.Children...)
		}
		for _, child := range children {
			ok, err := selected(child)
			if err != nil {
				return Selection{}, err
			}
			if ok && !reachable[child] {
				pending = append(pending, child)
			}
		}
	}

	// Rule edges to deselected rules are cut so matching cannot follow them.
	for _, rule := range manifest.Rules {
		if !reachable[rule.ID] {
			continue
		}
		rule.Children = filterReachable(rule.Children, reachable)
		parameters := make([]Parameter, len(rule.Parameters))
		for index, parameter := range rule.Parameters {
			parameter.Children = filterReachable(parameter.Children, reachable)
			parameters[index] = parameter
		}
		rule.Parameters = parameters
		selection.Rules = append(selection.Rules, rule)
	}
	if selection.Rules == nil {
		selection.Rules = []Rule{}
	}
	selection.SelectedRules = len(selection.Rules)

	// Count every deselected rule, including those only reachable through other deselected ones.
	selection.Dropped = map[string]int{}
	for _, rule := range manifest.Rules {
		ok, err := selected(rule.ID)
		if err != nil {
			return Selection{}, err
		}
		if !ok {
			selection.Dropped[*rule.DeclaringRuleSet]++
			selection.DroppedRules++
		}
	}
	return selection, nil
}

func filterReachable(ids []string, reachable map[string]bool) []string {
	result := []string{}
	for _, id := range ids {
		if reachable[id] {
			result = append(result, id)
		}
	}
	return result
}

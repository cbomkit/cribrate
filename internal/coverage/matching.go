package coverage

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
)

func IsType(actual, expected string, hierarchy map[string][]string, exact bool) bool {
	// Follow erased ancestry while protecting callers from cyclic unvalidated data.
	seen := map[string]bool{}
	var match func(string, string) bool
	match = func(actual, expected string) bool {
		if actual == expected || expected == "*" {
			return true
		}
		if exact {
			return false
		}
		key := actual + "\x00" + expected
		if seen[key] {
			return false
		}
		seen[key] = true
		if strings.HasSuffix(actual, "[]") && strings.HasSuffix(expected, "[]") {
			return match(strings.TrimSuffix(actual, "[]"), strings.TrimSuffix(expected, "[]"))
		}
		for _, parent := range hierarchy[actual] {
			if match(parent, expected) {
				return true
			}
		}
		return false
	}
	return match(actual, expected)
}

func matchSignature(member Member, rule Rule, hierarchy map[string][]string) string {
	// Establish receiver compatibility before checking ordered parameters.
	ownerMatches := false
	for _, owner := range rule.Owners {
		ownerMatches = ownerMatches || IsType(member.Owner, owner, hierarchy, rule.ExactOwner)
	}
	if !ownerMatches {
		return ""
	}
	if rule.ArgumentMode == "any" {
		return "compatible"
	}
	if rule.NamedParameters {
		return "review"
	}
	if len(member.Parameters) != len(rule.Parameters) {
		return ""
	}

	// A narrower rule parameter can describe only some callers of the broader API.
	result := "compatible"
	for index, parameter := range rule.Parameters {
		declared := member.Parameters[index]
		if IsType(declared, parameter.Type, hierarchy, parameter.Exact) {
			continue
		}
		if !IsType(parameter.Type, declared, hierarchy, false) {
			return ""
		}
		result = "review"
	}
	return result
}

func Signature(member Member) string {
	return member.Owner + "#" + member.Name + "(" + strings.Join(member.Parameters, ", ") + ")"
}

type visit struct {
	Rule   string
	Scope  []string
	Path   []Edge
	Review bool
}

func Compare(inventory Inventory, selection Selection) []MatchedMember {
	// Deduplicate reflection entries without losing first-seen candidate order.
	members := []MatchedMember{}
	positions := map[string]int{}
	for _, member := range inventory.Members {
		key := Signature(member)
		entry := MatchedMember{Member: member, Signature: key, Matches: []Match{}, Status: "missing", Verification: "untested"}
		if member.Exclusion != "" {
			entry.Status = "excluded"
		}
		if position, ok := positions[key]; ok {
			members[position] = entry
		} else {
			positions[key] = len(members)
			members = append(members, entry)
		}
	}
	byName := map[string][]int{}
	all := []int{}
	for index, member := range members {
		byName[member.Name] = append(byName[member.Name], index)
		all = append(all, index)
	}

	// Each traversal carries the receiver scope and a witness path from its root.
	rules := map[string]Rule{}
	for _, rule := range selection.Rules {
		rules[rule.ID] = rule
	}
	pending := []visit{}
	for _, root := range selection.Roots {
		pending = append(pending, visit{Rule: root, Path: []Edge{}})
	}
	visited := map[string]bool{}
	for cursor := 0; cursor < len(pending); cursor++ {
		current := pending[cursor]
		state, _ := json.Marshal(struct {
			Rule   string
			Scope  []string
			Review bool
		}{current.Rule, current.Scope, current.Review})
		if visited[string(state)] {
			continue
		}
		visited[string(state)] = true
		rule := rules[current.Rule]
		candidates := all
		if !slices.Contains(rule.Names, "*") {
			candidates = []int{}
			for _, name := range rule.Names {
				candidates = append(candidates, byName[name]...)
			}
		}

		// Preserve first-match group order so uncertain branches retain stable witnesses.
		owners := map[bool]map[string]bool{}
		groups := []bool{}
		for _, index := range candidates {
			member := &members[index]
			if current.Scope != nil && !slices.Contains(current.Scope, member.Owner) {
				continue
			}
			compatibility := matchSignature(member.Member, rule, inventory.Hierarchy)
			if compatibility == "" || member.Status == "excluded" {
				continue
			}
			needsReview := compatibility == "review" || current.Review
			if owners[needsReview] == nil {
				owners[needsReview] = map[string]bool{}
				groups = append(groups, needsReview)
			}
			owners[needsReview][member.Owner] = true
			status := "direct"
			if len(current.Path) > 0 {
				status = "contextual"
			}
			if needsReview {
				status = "review"
			}
			member.Matches = append(member.Matches, Match{Rule: rule.ID, Status: status, Path: current.Path})
		}

		// Receiver edges retain matched owners; parameter edges switch receiver types.
		for _, needsReview := range groups {
			receiverScope := sortedKeys(owners[needsReview])
			for _, child := range rule.Children {
				path := append(append([]Edge{}, current.Path...), Edge{Rule: rule.ID, Via: "receiver"})
				pending = append(pending, visit{Rule: child, Scope: receiverScope, Path: path, Review: needsReview})
			}
			for index, parameter := range rule.Parameters {
				if len(parameter.Children) == 0 {
					continue
				}
				scope := []string{}
				for owner := range inventory.Hierarchy {
					if IsType(owner, parameter.Type, inventory.Hierarchy, parameter.Exact) {
						scope = append(scope, owner)
					}
				}
				sort.Strings(scope)
				for _, child := range parameter.Children {
					position := index
					path := append(append([]Edge{}, current.Path...), Edge{Rule: rule.ID, Via: "parameter", Index: &position})
					pending = append(pending, visit{Rule: child, Scope: scope, Path: path, Review: needsReview})
				}
			}
		}
	}

	// Prefer direct declarations while keeping contextual and uncertain evidence attached.
	priority := map[string]int{"direct": 0, "contextual": 1, "review": 2, "missing": 3}
	for index := range members {
		for _, match := range members[index].Matches {
			if priority[match.Status] < priority[members[index].Status] {
				members[index].Status = match.Status
			}
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Signature < members[j].Signature })
	return members
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

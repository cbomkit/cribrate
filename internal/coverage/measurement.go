package coverage

import (
	"math"
	"slices"
	"sort"
	"strings"
)

type AlgorithmSummary struct {
	Eligible           int      `json:"eligible"`
	Recognized         int      `json:"recognized"`
	Complete           int      `json:"complete"`
	Partial            int      `json:"partial"`
	Review             int      `json:"review"`
	Missing            int      `json:"missing"`
	RecognitionPercent *float64 `json:"recognitionPercent"`
	CompletePercent    *float64 `json:"completePercent"`
}

type Algorithm struct {
	Name               string          `json:"name"`
	Package            string          `json:"package"`
	Families           []string        `json:"families"`
	Status             string          `json:"status"`
	MatchedEntryPoints int             `json:"matchedEntryPoints"`
	TotalEntryPoints   int             `json:"totalEntryPoints"`
	EntryPoints        []MatchedMember `json:"entryPoints"`
	SelectionReason    string          `json:"selectionReason"`
	Verification       string          `json:"verification"`
}

type ScopeDecision struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type Algorithms struct {
	Profile      Profile                     `json:"profile"`
	Summary      AlgorithmSummary            `json:"summary"`
	Provisional  bool                        `json:"provisional"`
	Unclassified int                         `json:"unclassified"`
	Types        []Algorithm                 `json:"types"`
	Selection    []ScopeDecision             `json:"selection"`
	ByFamily     map[string]AlgorithmSummary `json:"byFamily"`
	ByPackage    map[string]AlgorithmSummary `json:"byPackage"`
}

type Gap struct {
	Name        string          `json:"name"`
	Package     string          `json:"package"`
	Families    []string        `json:"families"`
	EntryPoints []MatchedMember `json:"entryPoints"`
}

type Gaps struct {
	Missing      []Gap           `json:"missing"`
	Partial      []Gap           `json:"partial"`
	Review       []Gap           `json:"review"`
	Unclassified []ScopeDecision `json:"unclassified"`
}

type Report struct {
	SchemaVersion    int                       `json:"schemaVersion"`
	Metadata         map[string]any            `json:"metadata"`
	CoveragePercent  *float64                  `json:"coveragePercent"`
	Gaps             Gaps                      `json:"gaps"`
	Algorithms       Algorithms                `json:"algorithms"`
	Scope            map[string]any            `json:"scope"`
	Summary          map[string]any            `json:"summary"`
	ByKind           map[string]map[string]any `json:"byKind"`
	ByPackage        map[string]map[string]any `json:"byPackage"`
	UnresolvedOwners []string                  `json:"unresolvedOwners"`
	Roots            []string                  `json:"roots"`
	Rules            []Rule                    `json:"rules"`
	Members          []MatchedMember           `json:"members"`
	Limitations      []string                  `json:"limitations"`
	RuleSelection    Selection                 `json:"ruleSelection"`
}

func percent(count, total int) *float64 {
	if total == 0 {
		return nil
	}
	value := math.RoundToEven(10000*float64(count)/float64(total)) / 100
	return &value
}

func Summarize(members []MatchedMember) map[string]any {
	counts := map[string]int{}
	for _, member := range members {
		counts[member.Status]++
	}
	eligible := len(members) - counts["excluded"]
	return map[string]any{
		"total": len(members), "eligible": eligible, "direct": counts["direct"],
		"contextual": counts["contextual"], "review": counts["review"], "missing": counts["missing"],
		"excluded": counts["excluded"], "directPercent": percent(counts["direct"], eligible),
		"declarationPercent": percent(counts["direct"]+counts["contextual"], eligible),
	}
}

func SummarizeAlgorithms(algorithms []Algorithm) AlgorithmSummary {
	counts := map[string]int{}
	for _, algorithm := range algorithms {
		counts[algorithm.Status]++
	}
	recognized := counts["complete"] + counts["partial"]
	return AlgorithmSummary{
		Eligible: len(algorithms), Recognized: recognized, Complete: counts["complete"],
		Partial: counts["partial"], Review: counts["review"], Missing: counts["missing"],
		RecognitionPercent: percent(recognized, len(algorithms)), CompletePercent: percent(counts["complete"], len(algorithms)),
	}
}

func MatchesNamespace(namespace string, scope Namespace, separator string) bool {
	return namespace == scope.Name || scope.Recursive && strings.HasPrefix(namespace, scope.Name+separator)
}

func CoversNamespace(requested Namespace, available []Namespace, separator string) bool {
	for _, scope := range available {
		if MatchesNamespace(requested.Name, scope, separator) && (!requested.Recursive || scope.Recursive) {
			return true
		}
	}
	return false
}

func classifyType(descriptor Type, profile Profile, inventory Inventory) (ScopeDecision, []string) {
	// Apply package scope and reviewed exclusions before inferring crypto families.
	decision := ScopeDecision{Name: descriptor.Name, Status: "outside", Reason: "Outside the configured package paths"}
	inside := false
	for _, scope := range profile.Packages {
		inside = inside || MatchesNamespace(descriptor.Namespace, scope, inventory.NamespaceSeparator)
	}
	if !inside {
		return decision, nil
	}
	decision.Status = "excluded"
	if descriptor.Abstract || descriptor.Interface || descriptor.Enum {
		decision.Reason = "Abstract type, interface, or enum"
		return decision, nil
	}
	for _, scope := range profile.ExcludedPackages {
		if MatchesNamespace(descriptor.Namespace, scope, inventory.NamespaceSeparator) {
			decision.Reason = scope.Reason
			return decision, nil
		}
	}
	if reason, ok := profile.ExcludedTypes[descriptor.Name]; ok {
		decision.Reason = reason
		return decision, nil
	}

	// Explicit classifications supplement contracts for static APIs and builders.
	decision.Status = "included"
	if explicit, ok := profile.ExplicitTypes[descriptor.Name]; ok {
		decision.Reason = explicit.Reason
		return decision, []string{explicit.Family}
	}
	families := []string{}
	for _, family := range sortedKeys(profile.Families) {
		for _, contract := range profile.Families[family] {
			if IsType(descriptor.Name, contract, inventory.Hierarchy, false) {
				families = append(families, family)
				break
			}
		}
	}
	if len(families) > 0 {
		decision.Reason = "Implements a configured crypto contract"
		return decision, families
	}

	// New public concrete types remain visible until their scope decision is reviewed.
	for _, contract := range profile.SupportingContracts {
		if IsType(descriptor.Name, contract, inventory.Hierarchy, false) {
			decision.Status, decision.Reason = "excluded", "Supporting parameter or exception type"
			return decision, nil
		}
	}
	decision.Status, decision.Reason = "unclassified", "Public concrete type needs classification in the profile"
	return decision, nil
}

func isFactory(member Member, implementation string, profile Profile, inventory Inventory) bool {
	if !member.Static || !slices.Contains(profile.FactoryMethods, member.Name) {
		return false
	}
	if member.ReturnType == "" || member.ReturnType == "void" || slices.Contains(inventory.UniversalTypes, member.ReturnType) {
		return false
	}
	return IsType(implementation, member.ReturnType, inventory.Hierarchy, false) || IsType(member.ReturnType, implementation, inventory.Hierarchy, false)
}

func entryPoints(name string, byOwner map[string][]MatchedMember, profile Profile, inventory Inventory) []MatchedMember {
	// Builders contribute creation evidence to their implementation's single vote.
	explicit := profile.ExplicitTypes[name]
	creationTypes := append([]string{name}, explicit.CreationTypes...)
	entries := []MatchedMember{}
	for _, owner := range creationTypes {
		for _, member := range byOwner[owner] {
			if member.Kind == "constructor" || isFactory(member.Member, name, profile, inventory) || member.Static && slices.Contains(explicit.Methods, member.Name) {
				entries = append(entries, member)
			}
		}
	}
	return entries
}

func MeasureAlgorithms(inventory Inventory, members []MatchedMember, profile Profile) Algorithms {
	// Index matched signatures to retain all eligible creation overloads as evidence.
	byOwner := map[string][]MatchedMember{}
	for _, member := range members {
		byOwner[member.Owner] = append(byOwner[member.Owner], member)
	}
	result := Algorithms{Profile: profile, Types: []Algorithm{}, Selection: []ScopeDecision{}, ByFamily: map[string]AlgorithmSummary{}, ByPackage: map[string]AlgorithmSummary{}}
	for _, descriptor := range inventory.Types {
		decision, families := classifyType(descriptor, profile, inventory)
		if decision.Status == "included" {
			entries := entryPoints(descriptor.Name, byOwner, profile, inventory)
			eligible := []MatchedMember{}
			matched, review := 0, false
			for _, member := range entries {
				if member.Status == "excluded" {
					continue
				}
				eligible = append(eligible, member)
				if member.Status == "direct" || member.Status == "contextual" {
					matched++
				}
				review = review || member.Status == "review"
			}
			if len(eligible) == 0 {
				decision.Status, decision.Reason = "unclassified", "No configured public creation API; needs scope review"
				if len(entries) > 0 {
					decision.Status, decision.Reason = "excluded", "All creation APIs excluded"
				}
			} else {
				status := "missing"
				switch {
				case matched == len(eligible):
					status = "complete"
				case matched > 0:
					status = "partial"
				case review:
					status = "review"
				}
				result.Types = append(result.Types, Algorithm{Name: descriptor.Name, Package: descriptor.Namespace, Families: families, Status: status, MatchedEntryPoints: matched, TotalEntryPoints: len(eligible), EntryPoints: eligible, SelectionReason: decision.Reason, Verification: "untested"})
			}
		}
		result.Selection = append(result.Selection, decision)
		if decision.Status == "unclassified" {
			result.Unclassified++
		}
	}

	// Derive all percentages from the same implementation records, one vote per type.
	byFamily, byPackage := map[string][]Algorithm{}, map[string][]Algorithm{}
	for _, algorithm := range result.Types {
		for _, family := range algorithm.Families {
			byFamily[family] = append(byFamily[family], algorithm)
		}
		byPackage[algorithm.Package] = append(byPackage[algorithm.Package], algorithm)
	}
	for family, algorithms := range byFamily {
		result.ByFamily[family] = SummarizeAlgorithms(algorithms)
	}
	for namespace, algorithms := range byPackage {
		result.ByPackage[namespace] = SummarizeAlgorithms(algorithms)
	}
	result.Summary = SummarizeAlgorithms(result.Types)
	result.Provisional = result.Unclassified > 0
	sort.Slice(result.Types, func(i, j int) bool { return result.Types[i].Name < result.Types[j].Name })
	sort.Slice(result.Selection, func(i, j int) bool { return result.Selection[i].Name < result.Selection[j].Name })
	return result
}

func BuildReport(inventory Inventory, selection Selection, profile Profile, metadata map[string]any) Report {
	// Share signature evidence between the headline metric and detailed diagnostics.
	members := Compare(inventory, selection)
	algorithms := MeasureAlgorithms(inventory, members, profile)
	report := Report{
		SchemaVersion: 1, Metadata: metadata, CoveragePercent: algorithms.Summary.RecognitionPercent,
		Algorithms: algorithms, Gaps: Gaps{Missing: []Gap{}, Partial: []Gap{}, Review: []Gap{}, Unclassified: []ScopeDecision{}},
		Summary: Summarize(members), ByKind: map[string]map[string]any{}, ByPackage: map[string]map[string]any{},
		UnresolvedOwners: []string{}, Roots: selection.Roots, Rules: selection.Rules, Members: members, RuleSelection: selection,
		Scope: map[string]any{"namespaces": inventory.Namespaces, "members": "Public constructors and methods, including inherited methods. Object methods and synthetic members omitted", "exclusions": []any{}},
		Limitations: []string{
			"Signature compatibility is a declaration-level estimate. Scanner and CBOM behavior remain untested.",
			"Contextual candidates require the recorded receiver or argument flow to occur in application code.",
			"API parameter types are erased. Caller expressions may have more specific types or unresolved values.",
			"Method bodies, algorithm strings, constant values, and correct parameter extraction are outside this measurement.",
			"The signature denominator includes supporting public APIs within the selected namespaces. Exclusions carry reasons.",
			"The Java JAR adapter is the first supported inventory adapter; other ecosystems need their own adapters.",
			"The current selection policy retains all exported rules; version-aware rule filtering is deferred.",
		},
	}

	// Include only missing or uncertain creation signatures in actionable gaps.
	for _, algorithm := range algorithms.Types {
		gap := Gap{Name: algorithm.Name, Package: algorithm.Package, Families: algorithm.Families, EntryPoints: []MatchedMember{}}
		for _, entry := range algorithm.EntryPoints {
			if entry.Status == "missing" || entry.Status == "review" {
				gap.EntryPoints = append(gap.EntryPoints, entry)
			}
		}
		switch algorithm.Status {
		case "missing":
			report.Gaps.Missing = append(report.Gaps.Missing, gap)
		case "partial":
			report.Gaps.Partial = append(report.Gaps.Partial, gap)
		case "review":
			report.Gaps.Review = append(report.Gaps.Review, gap)
		}
	}
	for _, decision := range algorithms.Selection {
		if decision.Status == "unclassified" {
			report.Gaps.Unclassified = append(report.Gaps.Unclassified, decision)
		}
	}

	// Group raw signatures by their adapter-provided namespace and callable kind.
	namespaces := map[string]string{}
	for _, descriptor := range inventory.Types {
		namespaces[descriptor.Name] = descriptor.Namespace
	}
	byPackage, byKind := map[string][]MatchedMember{}, map[string][]MatchedMember{"constructor": {}, "method": {}}
	for _, member := range members {
		byPackage[namespaces[member.Owner]] = append(byPackage[namespaces[member.Owner]], member)
		byKind[member.Kind] = append(byKind[member.Kind], member)
	}
	for namespace, values := range byPackage {
		report.ByPackage[namespace] = Summarize(values)
	}
	for kind, values := range byKind {
		report.ByKind[kind] = Summarize(values)
	}
	absent := map[string]bool{}
	for _, rule := range selection.Rules {
		for _, owner := range rule.Owners {
			if _, ok := inventory.Hierarchy[owner]; !ok && owner != "*" && !slices.Contains(inventory.Symbols, owner) {
				absent[owner] = true
			}
		}
	}
	report.UnresolvedOwners = sortedKeys(absent)
	return report
}

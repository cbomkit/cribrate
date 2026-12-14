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
	// Drift lists profile decisions that no longer fit the inspected release.
	Drift Drift `json:"drift"`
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
	ProfileReview    ProfileReview             `json:"profileReview"`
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

// CoversPackage checks both the breadth of inspection and, for C headers, the
// presence of the requested file. Recursive inventories list their files too.
func (inventory Inventory) CoversPackage(scope Namespace) bool {
	if inventory.Language == "cpp" {
		return slices.Contains(inventory.Namespaces, Namespace{Name: scope.Name, Recursive: scope.Recursive})
	}
	return CoversNamespace(scope, inventory.Namespaces, inventory.NamespaceSeparator)
}

// InProfile checks member-level scope for modules spanning multiple headers.
// Other ecosystems select by owner in classifyType.
func (member Member) InProfile(profile Profile) bool {
	for _, header := range member.Headers {
		matches := func(scope Namespace) bool { return MatchesNamespace(header, scope, "/") }
		if slices.ContainsFunc(profile.Packages, matches) && !slices.ContainsFunc(profile.ExcludedPackages, matches) {
			return true
		}
	}
	return len(member.Headers) == 0
}

func classifyType(descriptor Type, profile Profile, inventory Inventory, callable bool) (ScopeDecision, []string) {
	// Apply package scope and reviewed exclusions before inferring crypto families.
	decision := ScopeDecision{Name: descriptor.Name, Status: "outside", Reason: "Outside the configured package paths"}
	inside := inventory.Language == "cpp" && descriptor.Module && callable
	for _, scope := range profile.Packages {
		inside = inside || MatchesNamespace(descriptor.Namespace, scope, inventory.NamespaceSeparator)
	}
	if !inside {
		return decision, nil
	}
	decision.Status = "excluded"
	explicit, isExplicit := profile.ExplicitTypes[descriptor.Name]

	// Explicit static entry points can live on abstract classes, such as .NET's Aes.Create.
	if (descriptor.Abstract || descriptor.Interface || descriptor.Enum) && !(isExplicit && len(explicit.Methods) > 0) {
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
		decision.Reason = reason.Reason
		return decision, nil
	}

	// Explicit classifications supplement contracts for static APIs and builders.
	decision.Status = "included"
	if isExplicit {
		decision.Reason = explicit.Reason
		return decision, []string{explicit.Family}
	}

	// Packages and modules are reviewed explicitly; those without functions own nothing to score.
	if profile.TypeSelection == "explicit" {
		decision.Status, decision.Reason = "excluded", "Not an explicitly selected implementation"
		return decision, nil
	}
	if descriptor.Module {
		if !callable {
			decision.Status, decision.Reason = "excluded", "Module without public functions"
		} else {
			decision.Status, decision.Reason = "unclassified", "Module functions need classification in the profile"
		}
		return decision, nil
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
	if !member.Static || !slices.Contains(profile.factoryNames(), member.Name) {
		return false
	}
	if member.ReturnType == "" || member.ReturnType == "void" || slices.Contains(inventory.UniversalTypes, member.ReturnType) {
		return false
	}
	return IsType(implementation, member.ReturnType, inventory.Hierarchy, false) || IsType(member.ReturnType, implementation, inventory.Hierarchy, false)
}

// ForProfile adds only the qualified functions listed for this release. Keep
// the saved inventory independent of which profile requested the inspection.
func (inventory Inventory) ForProfile(profile Profile) Inventory {
	if len(inventory.DirectMembers) == 0 {
		return inventory
	}
	type key struct{ owner, method string }
	listed := map[key]bool{}
	for name, explicit := range profile.ExplicitTypes {
		for _, owner := range explicit.owners(name) {
			for _, method := range explicit.Methods {
				listed[key{owner, method.Name}] = true
			}
		}
	}
	inventory.Members = slices.Clip(inventory.Members)
	for _, member := range inventory.DirectMembers {
		if listed[key{member.Owner, member.Name}] {
			inventory.Members = append(inventory.Members, member)
		}
	}
	inventory.DirectMembers = nil
	return inventory
}

func (e ExplicitType) owners(name string) []string {
	return append([]string{name}, e.CreationTypes...)
}

func entryPoints(name string, byOwner map[string][]MatchedMember, profile Profile, inventory Inventory) []MatchedMember {
	// Builders contribute creation evidence to their implementation's single vote.
	explicit := profile.ExplicitTypes[name]
	entries := []MatchedMember{}
	for _, owner := range explicit.owners(name) {
		for _, member := range byOwner[owner] {
			listed := slices.Contains(explicit.MethodNames(), member.Name) && (member.Static || explicit.MethodsOnly)
			creation := member.Kind == "constructor" || isFactory(member.Member, name, profile, inventory)
			if listed || creation && !explicit.MethodsOnly {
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
		if member.InProfile(profile) {
			byOwner[member.Owner] = append(byOwner[member.Owner], member)
		}
	}
	result := Algorithms{Profile: profile, Types: []Algorithm{}, Selection: []ScopeDecision{}, ByFamily: map[string]AlgorithmSummary{}, ByPackage: map[string]AlgorithmSummary{}}
	for _, descriptor := range inventory.Types {
		decision, families := classifyType(descriptor, profile, inventory, len(byOwner[descriptor.Name]) > 0)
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
				} else if inventory.hasUnresolvedAlias(descriptor.Name, profile.ExplicitTypes[descriptor.Name]) {
					decision.Status, decision.Reason = "unresolved", "External alias has no statically known signature"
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
	result.Drift = DetectDrift(inventory, profile, result.Selection)
	result.Provisional = result.Unclassified > 0 || len(result.Drift.UnresolvedAliases) > 0
	sort.Slice(result.Types, func(i, j int) bool { return result.Types[i].Name < result.Types[j].Name })
	sort.Slice(result.Selection, func(i, j int) bool { return result.Selection[i].Name < result.Selection[j].Name })
	return result
}

func BuildReport(inventory Inventory, selection Selection, profile Profile, metadata map[string]any) Report {
	// Share signature evidence between the headline metric and detailed diagnostics.
	inventory = inventory.ForProfile(profile)
	members := Compare(inventory, selection)
	algorithms := MeasureAlgorithms(inventory, members, profile)
	semantics := SemanticsFor(inventory.Language)
	if metadata != nil {
		metadata["matchingSemantics"] = semantics
	}
	report := Report{
		SchemaVersion: 1, Metadata: metadata, CoveragePercent: algorithms.Summary.RecognitionPercent,
		Algorithms: algorithms, Gaps: Gaps{Missing: []Gap{}, Partial: []Gap{}, Review: []Gap{}, Unclassified: []ScopeDecision{}},
		Summary: Summarize(members), ByKind: map[string]map[string]any{}, ByPackage: map[string]map[string]any{},
		UnresolvedOwners: []string{}, Roots: selection.Roots, Rules: selection.Rules, Members: members, RuleSelection: selection,
		Scope:       map[string]any{"namespaces": inventory.Namespaces, "members": scopeDescription(inventory.Language), "exclusions": []any{}},
		Limitations: limitations(inventory.Language),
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
		packages := member.Headers
		if len(packages) == 0 {
			packages = []string{namespaces[member.Owner]}
		}
		for _, name := range packages {
			byPackage[name] = append(byPackage[name], member)
		}
		byKind[member.Kind] = append(byKind[member.Kind], member)
	}
	for namespace, values := range byPackage {
		report.ByPackage[namespace] = Summarize(values)
	}
	for kind, values := range byKind {
		report.ByKind[kind] = Summarize(values)
	}

	// Owners compare in the detector's name space, including aliases and result owners.
	m := newMatcher(inventory)
	symbols := map[string]bool{}
	for _, symbol := range inventory.Symbols {
		symbols[m.ownerKey(symbol)] = true
	}
	for name := range inventory.Hierarchy {
		symbols[m.ownerKey(name)] = true
	}
	absent := map[string]bool{}
	for _, rule := range selection.Rules {
		for _, owner := range rule.Owners {
			if !m.resolved(owner, symbols) {
				absent[owner] = true
			}
		}
	}
	report.UnresolvedOwners = sortedKeys(absent)
	return report
}

func scopeDescription(language string) string {
	switch language {
	case "cpp":
		return "Exported libcrypto and libssl functions declared in public OpenSSL headers and function-like aliases of those exports"
	case "python":
		return "Public classes and module functions from source and stub files, including inherited methods. Properties, private names, and dunder methods other than constructors omitted"
	case "go":
		return "Exported package functions, variables, and methods of exported types, including promoted methods. Struct literals are constructors with field parameters"
	case "csharp":
		return "Public types, constructors, and methods of public types, including inherited methods and property setters. Explicit interface implementations omitted"
	}
	return "Public constructors and methods, including inherited methods. Object methods and synthetic members omitted"
}

func limitations(language string) []string {
	common := []string{
		"Signature compatibility is a declaration-level estimate. Scanner and CBOM behavior remain untested.",
		"Contextual candidates require the recorded receiver or argument flow to occur in application code.",
		"Method bodies, algorithm strings, constant values, and correct parameter extraction are outside this measurement.",
		"The signature denominator includes supporting public APIs within the selected namespaces. Exclusions carry reasons.",
		"Rules are selected by their rule-set @LibraryVersions tags, as the engine does for sonar.cryptoScanner.libraries. Other platforms' rule sets apply to every release.",
	}
	switch language {
	case "cpp":
		return append(common,
			"Only global functions are matched, by name and arity. Typed or named arguments require review.",
			"Headers describe the release across build configurations. Platform and feature conditions are recorded, not evaluated.",
			"Callable macros match by their own names and arities, without expanding calls in application code.")
	case "python":
		return append(common,
			"Python types come from annotations in source and stub files without importing the package. Unannotated parameters accept any value.",
			"Keywords accepted only through open-ended **kwargs require review because the supported names are unknown.",
			"The detector resolves argument types only when values are traceable, so incompatible annotations are review rather than misses.",
			"Rules that name a function as their owner apply to methods of the function's annotated return type.")
	case "go":
		return append(common,
			"Go owners compare by full import path when the rule names one, and types by package name and type, as the detector does.",
			"Go has no overloading; argument type mismatches are review because the detector accepts unresolved arguments.",
			"Struct literal constructors match when they set any named field of the rule.")
	case "csharp":
		return append(common,
			"C# rules name types without namespaces, as written in source. Distinct types with the same simple name are merged.",
			"Rules for specific receivers match only static calls or constructors on that type name, as the detector compares receiver text.",
			"Named and optional parameters are bound by declared parameter name; implicit conversions are not modeled.")
	}
	return append(common, "API parameter types are erased. Caller expressions may have more specific types or unresolved values.")
}

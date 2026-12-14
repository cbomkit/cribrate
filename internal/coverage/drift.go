package coverage

// Drift lists the profile decisions a release invalidates and the public types it
// adds without a decision. An empty drift means the profile fully describes the release.
type Drift struct {
	// Unclassified are in-scope public types without a decision.
	Unclassified []string `json:"unclassified"`
	// AbsentExplicitTypes are selected types the release does not contain.
	AbsentExplicitTypes []string `json:"absentExplicitTypes"`
	// AbsentExcludedTypes are excluded types the release does not contain.
	AbsentExcludedTypes []string `json:"absentExcludedTypes"`
	// EmptyPackages are profile package scopes that contain no public type.
	EmptyPackages []string `json:"emptyPackages"`
	// UnusedFactoryMethods are factory names no public static member uses.
	UnusedFactoryMethods []string `json:"unusedFactoryMethods"`
	// UnmatchedContracts are family and supporting contracts absent from the hierarchy.
	UnmatchedContracts []string `json:"unmatchedContracts"`
	// MissingMethods maps selected types to listed methods the release does not declare.
	MissingMethods map[string][]string `json:"missingMethods"`
	// UnresolvedAliases identifies listed names whose external targets lack signatures.
	UnresolvedAliases map[string]string `json:"unresolvedAliases,omitempty"`
	// Count is the number of decisions to review, used for terminal summaries.
	Count int `json:"count"`
}

func (inventory Inventory) unresolvedAlias(owners []string, method string) string {
	for _, owner := range owners {
		name := owner + inventory.NamespaceSeparator + method
		if inventory.UnresolvedAliases[name] != "" {
			return name
		}
	}
	return ""
}

func (inventory Inventory) hasUnresolvedAlias(name string, explicit ExplicitType) bool {
	if len(inventory.UnresolvedAliases) == 0 {
		return false
	}
	owners := explicit.owners(name)
	for _, method := range explicit.Methods {
		if inventory.unresolvedAlias(owners, method.Name) != "" {
			return true
		}
	}
	return false
}

// DetectDrift compares a version-resolved profile with an inventory.
func DetectDrift(inventory Inventory, profile Profile, selection []ScopeDecision) Drift {
	drift := Drift{Unclassified: []string{}, AbsentExplicitTypes: []string{}, AbsentExcludedTypes: []string{}, EmptyPackages: []string{},
		UnusedFactoryMethods: []string{}, UnmatchedContracts: []string{}, MissingMethods: map[string][]string{}}
	present, namespaces := map[string]bool{}, []string{}
	for _, descriptor := range inventory.Types {
		present[descriptor.Name] = true
		namespaces = append(namespaces, descriptor.Namespace)
	}
	if inventory.Language == "cpp" {
		headers := map[string]bool{}
		for _, member := range inventory.Members {
			for _, header := range member.Headers {
				headers[header] = true
			}
		}
		namespaces = sortedKeys(headers)
	}
	for _, decision := range selection {
		if decision.Status == "unclassified" {
			drift.Unclassified = append(drift.Unclassified, decision.Name)
		}
	}
	for _, name := range sortedKeys(profile.ExplicitTypes) {
		if !present[name] {
			drift.AbsentExplicitTypes = append(drift.AbsentExplicitTypes, name)
		}
	}
	for _, name := range sortedKeys(profile.ExcludedTypes) {
		if !present[name] {
			drift.AbsentExcludedTypes = append(drift.AbsentExcludedTypes, name)
		}
	}
	for _, scope := range append(append([]Namespace{}, profile.Packages...), profile.ExcludedPackages...) {
		used := false
		for _, namespace := range namespaces {
			used = used || MatchesNamespace(namespace, scope, inventory.NamespaceSeparator)
		}
		if !used {
			drift.EmptyPackages = append(drift.EmptyPackages, scope.Name)
		}
	}

	// Members are grouped by owner for method checks and by name for factory checks.
	declared := map[string]map[string]bool{}
	statics := map[string]bool{}
	for _, member := range inventory.Members {
		if !member.InProfile(profile) {
			continue
		}
		if declared[member.Owner] == nil {
			declared[member.Owner] = map[string]bool{}
		}
		declared[member.Owner][member.Name] = true
		if member.Static {
			statics[member.Name] = true
		}
	}
	for _, name := range profile.factoryNames() {
		if !statics[name] {
			drift.UnusedFactoryMethods = append(drift.UnusedFactoryMethods, name)
		}
	}
	for _, name := range sortedKeys(profile.ExplicitTypes) {
		if !present[name] {
			continue
		}
		explicit := profile.ExplicitTypes[name]
		owners := explicit.owners(name)
		for _, method := range explicit.MethodNames() {
			found := false
			for _, owner := range owners {
				found = found || declared[owner][method]
			}
			if found {
				continue
			}
			if alias := inventory.unresolvedAlias(owners, method); alias != "" {
				if drift.UnresolvedAliases == nil {
					drift.UnresolvedAliases = map[string]string{}
				}
				drift.UnresolvedAliases[alias] = inventory.UnresolvedAliases[alias]
			} else {
				drift.MissingMethods[name] = append(drift.MissingMethods[name], method)
			}
		}
	}
	contracts := map[string]bool{}
	for _, family := range sortedKeys(profile.Families) {
		for _, contract := range profile.Families[family] {
			contracts[contract] = true
		}
	}
	for _, contract := range profile.SupportingContracts {
		contracts[contract] = true
	}
	if profile.TypeSelection != "explicit" {
		for _, contract := range sortedKeys(contracts) {
			if _, ok := inventory.Hierarchy[contract]; !ok && !present[contract] {
				drift.UnmatchedContracts = append(drift.UnmatchedContracts, contract)
			}
		}
	}
	drift.Count = len(drift.Unclassified) + len(drift.AbsentExplicitTypes) + len(drift.AbsentExcludedTypes) + len(drift.EmptyPackages) +
		len(drift.UnusedFactoryMethods) + len(drift.UnmatchedContracts) + len(drift.UnresolvedAliases)
	for _, methods := range drift.MissingMethods {
		drift.Count += len(methods)
	}
	return drift
}

package coverage

import (
	"fmt"
	"slices"
	"sort"
)

// ProfileReview states whether a profile was checked against the measured release.
type ProfileReview struct {
	Version          string   `json:"version"`
	Reviewed         bool     `json:"reviewed"`
	ReviewedVersions []string `json:"reviewedVersions"`
	// Nearest is the closest reviewed release, preferring earlier ones on ties.
	Nearest string `json:"nearest,omitempty"`
}

// ValidateProfile checks bounds and reviewed versions that the schema cannot compare.
func ValidateProfile(profile Profile) error {
	for _, reviewed := range profile.ReviewedVersions {
		if _, err := parseVersion(reviewed); err != nil {
			return fmt.Errorf("reviewedVersions: %w", err)
		}
	}
	scopes := map[string][]Namespace{"packages": profile.Packages, "inventoryPackages": profile.InventoryPackages, "excludedPackages": profile.ExcludedPackages}
	for field, namespaces := range scopes {
		for _, scope := range namespaces {
			if err := scope.validate(field + " " + scope.Name); err != nil {
				return err
			}
		}
	}
	for name, explicit := range profile.ExplicitTypes {
		if err := explicit.validate("explicitTypes " + name); err != nil {
			return err
		}
		for _, method := range explicit.Methods {
			if err := method.validate("explicitTypes " + name + " method " + method.Name); err != nil {
				return err
			}
		}
	}
	for name, exclusion := range profile.ExcludedTypes {
		if err := exclusion.validate("excludedTypes " + name); err != nil {
			return err
		}
	}
	for _, factory := range profile.FactoryMethods {
		if err := factory.validate("factoryMethods " + factory.Name); err != nil {
			return err
		}
	}
	return nil
}

func within(bounds Bounds, version string) bool {
	// Validation has already rejected malformed bounds; an unparsable request keeps the decision.
	included, err := bounds.Includes(version)
	return err != nil || included
}

func namespacesFor(scopes []Namespace, version string) []Namespace {
	if scopes == nil {
		return nil
	}
	result := []Namespace{}
	for _, scope := range scopes {
		if within(scope.Bounds, version) {
			result = append(result, scope)
		}
	}
	return result
}

// ForVersion returns the profile's decisions that apply to one release. The result
// keeps the original shape, so reports show exactly which decisions were used.
func (p Profile) ForVersion(version string) Profile {
	resolved := p
	resolved.Packages = namespacesFor(p.Packages, version)
	resolved.InventoryPackages = namespacesFor(p.InventoryPackages, version)
	resolved.ExcludedPackages = namespacesFor(p.ExcludedPackages, version)
	resolved.ExplicitTypes = map[string]ExplicitType{}
	for name, explicit := range p.ExplicitTypes {
		if within(explicit.Bounds, version) {
			methods := []Method{}
			for _, method := range explicit.Methods {
				if within(method.Bounds, version) {
					methods = append(methods, method)
				}
			}
			if explicit.Methods == nil {
				methods = nil
			}
			explicit.Methods = methods
			resolved.ExplicitTypes[name] = explicit
		}
	}
	resolved.ExcludedTypes = map[string]Exclusion{}
	for name, exclusion := range p.ExcludedTypes {
		if within(exclusion.Bounds, version) {
			resolved.ExcludedTypes[name] = exclusion
		}
	}
	resolved.FactoryMethods = []FactoryMethod{}
	for _, factory := range p.FactoryMethods {
		if within(factory.Bounds, version) {
			resolved.FactoryMethods = append(resolved.FactoryMethods, factory)
		}
	}
	return resolved
}

// Review compares the measured release with the profile's reviewed releases.
func (p Profile) Review(version string) ProfileReview {
	review := ProfileReview{Version: version, ReviewedVersions: append([]string{}, p.ReviewedVersions...)}
	sort.SliceStable(review.ReviewedVersions, func(i, j int) bool {
		order, _ := CompareVersions(review.ReviewedVersions[i], review.ReviewedVersions[j])
		return order < 0
	})
	var before, after string
	for _, reviewed := range review.ReviewedVersions {
		order, err := CompareVersions(reviewed, version)
		if err != nil {
			continue
		}
		switch {
		case order == 0:
			review.Reviewed, review.Nearest = true, reviewed
			return review
		case order < 0:
			before = reviewed
		case after == "":
			after = reviewed
		}
	}
	review.Nearest = before
	if review.Nearest == "" {
		review.Nearest = after
	}
	return review
}

func (p Profile) factoryNames() []string {
	names := []string{}
	for _, factory := range p.FactoryMethods {
		if !slices.Contains(names, factory.Name) {
			names = append(names, factory.Name)
		}
	}
	return names
}

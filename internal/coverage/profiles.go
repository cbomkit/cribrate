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
	order := orderFor(profile.Language, profile.Library)
	for _, reviewed := range profile.ReviewedVersions {
		if _, err := order.parse(reviewed); err != nil {
			return fmt.Errorf("reviewedVersions: %w", err)
		}
	}
	scopes := map[string][]Namespace{"packages": profile.Packages, "inventoryPackages": profile.InventoryPackages, "excludedPackages": profile.ExcludedPackages}
	for field, namespaces := range scopes {
		for _, scope := range namespaces {
			if err := order.validate(scope.Bounds, field+" "+scope.Name); err != nil {
				return err
			}
		}
	}
	for name, explicit := range profile.ExplicitTypes {
		if err := order.validate(explicit.Bounds, "explicitTypes "+name); err != nil {
			return err
		}
		for _, method := range explicit.Methods {
			if err := order.validate(method.Bounds, "explicitTypes "+name+" method "+method.Name); err != nil {
				return err
			}
		}
	}
	for name, exclusion := range profile.ExcludedTypes {
		if err := order.validate(exclusion.Bounds, "excludedTypes "+name); err != nil {
			return err
		}
	}
	for _, factory := range profile.FactoryMethods {
		if err := order.validate(factory.Bounds, "factoryMethods "+factory.Name); err != nil {
			return err
		}
	}
	return nil
}

func (o versionOrder) within(bounds Bounds, version string) bool {
	// Validation has already rejected malformed bounds; an unparsable request keeps the decision.
	included, err := o.includes(bounds, version)
	return err != nil || included
}

func (o versionOrder) namespacesFor(scopes []Namespace, version string) []Namespace {
	if scopes == nil {
		return nil
	}
	result := []Namespace{}
	for _, scope := range scopes {
		if o.within(scope.Bounds, version) {
			result = append(result, scope)
		}
	}
	return result
}

// ForVersion returns the profile's decisions that apply to one release. The result
// keeps the original shape, so reports show exactly which decisions were used.
func (p Profile) ForVersion(version string) Profile {
	order := orderFor(p.Language, p.Library)
	resolved := p
	resolved.Packages = order.namespacesFor(p.Packages, version)
	resolved.InventoryPackages = order.namespacesFor(p.InventoryPackages, version)
	resolved.ExcludedPackages = order.namespacesFor(p.ExcludedPackages, version)
	resolved.ExplicitTypes = map[string]ExplicitType{}
	for name, explicit := range p.ExplicitTypes {
		if order.within(explicit.Bounds, version) {
			methods := []Method{}
			for _, method := range explicit.Methods {
				if order.within(method.Bounds, version) {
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
		if order.within(exclusion.Bounds, version) {
			resolved.ExcludedTypes[name] = exclusion
		}
	}
	resolved.FactoryMethods = []FactoryMethod{}
	for _, factory := range p.FactoryMethods {
		if order.within(factory.Bounds, version) {
			resolved.FactoryMethods = append(resolved.FactoryMethods, factory)
		}
	}
	return resolved
}

// SortedReviewedVersions returns the release order used by review and check.
func (p Profile) SortedReviewedVersions() []string {
	versions := append([]string{}, p.ReviewedVersions...)
	order := orderFor(p.Language, p.Library)
	sort.SliceStable(versions, func(i, j int) bool {
		cmp, _ := order.compare(versions[i], versions[j])
		return cmp < 0
	})
	return versions
}

// Review compares the measured release with the profile's reviewed releases.
func (p Profile) Review(version string) ProfileReview {
	review := ProfileReview{Version: version, ReviewedVersions: p.SortedReviewedVersions()}
	order := orderFor(p.Language, p.Library)
	var before, after string
	for _, reviewed := range review.ReviewedVersions {
		cmp, err := order.compare(reviewed, version)
		if err != nil {
			continue
		}
		switch {
		case cmp == 0:
			review.Reviewed, review.Nearest = true, reviewed
			return review
		case cmp < 0:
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

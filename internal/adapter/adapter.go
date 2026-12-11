// Package adapter defines the boundary implemented by each supported ecosystem.
package adapter

import (
	"context"
	"io"

	"github.com/cbomkit/cbomkit-coverage-cli/internal/coverage"
)

// Request supplies identity, inventory scope, and acquisition options.
// Profiles and detector rules stay in the core; adapters never compute coverage.
type Request struct {
	Library        coverage.Library
	Language       string
	Version        string
	Namespaces     []coverage.Namespace
	ArtifactPath   string
	CacheDirectory string
	InventoryPath  string
	Log            io.Writer
}

// Adapter resolves an exact artifact and inventories its public API. Implementations
// return complete results or an error, never a silently truncated inventory.
// The returned document must conform to schemas/api-inventory.schema.json.
type Adapter interface {
	Inventory(context.Context, Request) (coverage.Inventory, error)
}

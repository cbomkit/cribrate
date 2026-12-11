// Package schemas provides offline, bundled JSON contracts.
package schemas

import "embed"

//go:embed *.schema.json
var Files embed.FS

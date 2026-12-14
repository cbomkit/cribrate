package app

import (
	"runtime/debug"
	"strings"
)

// Go 1.23 doesn't embed the tag when building from a checkout. Release
// builders can supply it with -ldflags "-X .../app.sourceVersion=vX.Y.Z".
var sourceVersion = "devel"

// Version identifies the same build in --version, reports and baselines.
var Version = buildVersion()

func buildVersion() string {
	version := sourceVersion
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
	return strings.TrimPrefix(version, "v")
}

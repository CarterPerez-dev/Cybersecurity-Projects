/*
©AngelaMos | 2026
version.go

The name of khaos, and the version that it prints

A release has its version from the linker, and any other build has the one that
Go recorded for the module. Where there is none, it says dev, with the commit if
Go recorded that. The linker ignores a name that it does not find, so whoever
renames ldflagsVersion has to change .goreleaser.yaml as well.

Key exports:
  Version - The first of these that there is
  Name, Tagline, Author - For the banner and for messages

Connects to:
  .goreleaser.yaml - sets ldflagsVersion in a release
  banner.go, root.go, main.go (khaos) - print the name or the version
  emit.go - puts the version into the record
*/

package version

import "runtime/debug"

const (
	Name    = "khaos"
	Tagline = "security chaos engineering"
	Author  = "carterperez.dev"
)

const (
	fallback    = "dev"
	develMarker = "(devel)"
	keyRevision = "vcs.revision"
	keyModified = "vcs.modified"
	shortSHALen = 12
	devPrefix   = "dev+"
	dirtySuffix = "+dirty"
	trueValue   = "true"
)

var ldflagsVersion string

func Version() string {
	if ldflagsVersion != "" {
		return ldflagsVersion
	}

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return fallback
	}

	if v := info.Main.Version; v != "" && v != develMarker {
		return v
	}

	return fromVCS(info)
}

func fromVCS(info *debug.BuildInfo) string {
	var (
		revision string
		dirty    bool
	)

	for _, setting := range info.Settings {
		switch setting.Key {
		case keyRevision:
			revision = setting.Value
		case keyModified:
			dirty = setting.Value == trueValue
		}
	}

	if revision == "" {
		return fallback
	}

	if len(revision) > shortSHALen {
		revision = revision[:shortSHALen]
	}

	out := devPrefix + revision
	if dirty {
		out += dirtySuffix
	}

	return out
}

/*
©AngelaMos | 2026
version.go

Name and version of this build

A release build replaces Version at link time. The linker says nothing if the
package or the variable was renamed, and the release would then report the
development version.

Connects to:
  .goreleaser.yaml - names Version in its -ldflags
  version.go (cmd) - prints both
*/

package version

const Name = "nadezhda"

var Version = "0.1.0-dev"

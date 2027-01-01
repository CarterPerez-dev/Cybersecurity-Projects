/*
©AngelaMos | 2026
generator.go

Short names for the types that all generators share

The types are defined in contract.go of the token package. They cannot be
defined here, because that package needs them and this one imports it.

Key exports:
  Generator, Artifact, TriggerResponse - Aliases for the three types
  ArtifactKind, KindURL, KindFile, KindText, KindConnectionString - The kinds

Connects to:
  contract.go - defines the types
  registry.go - maps every token type to a Generator
*/

package generators

import (
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

type ArtifactKind = token.ArtifactKind

const (
	KindURL              = token.KindURL
	KindFile             = token.KindFile
	KindText             = token.KindText
	KindConnectionString = token.KindConnectionString
)

type Artifact = token.Artifact

type TriggerResponse = token.TriggerResponse

type Generator = token.Generator

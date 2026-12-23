/*
©AngelaMos | 2026
composetree.go

Compose YAML the way Docker Compose reads it

Services share settings through anchors and merge keys, and take values
from variables with inline defaults. ParseComposeTree resolves all of
that into a plain node tree, so reading a setting is a key lookup. Every
node keeps the line of the text it came from. Nodes are shared, not
copied, so nested aliases cannot exhaust memory.

Compose merges the documents of a file, each one overriding those before
it. ParseComposeTree does not, so it refuses a file with several: reading
only the first would hide whatever the others change. MergeAdvice tells
the user how to get a file in which Compose has already done its merging.

Key exports:
  ParseComposeTree - parses compose YAML into a resolved node tree
  IsTrue - reads a boolean in every spelling Compose accepts
  MergeAdvice - what to do about a file that cannot be read on its own

Connects to:
  interpolate.go - variable references in values
  compose.go - reads published ports from the tree
  analyzer/compose.go - runs its checks against the tree
*/

package parser

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	MergeAdvice = "scan the merged file that " +
		"docker compose config --no-interpolate prints"

	mergeTag = "!!merge"
)

var (
	errSeveralDocuments = errors.New(
		"more than one YAML document; " + MergeAdvice,
	)
	trueSpellings = []string{"true", "y", "yes", "on"}
)

func ParseComposeTree(data []byte) (*yaml.Node, error) {
	documents := yaml.NewDecoder(bytes.NewReader(data))

	var root, extra yaml.Node
	err := documents.Decode(&root)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := documents.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, cmp.Or(err, errSeveralDocuments)
	}
	return treeResolver{}.resolve(&root), nil
}

func IsTrue(node *yaml.Node) bool {
	return node != nil &&
		slices.Contains(trueSpellings, strings.ToLower(node.Value))
}

type treeResolver map[*yaml.Node]*yaml.Node

func (r treeResolver) resolve(node *yaml.Node) *yaml.Node {
	node = followAlias(node)
	if resolved, ok := r[node]; ok {
		return resolved
	}

	resolved := *node
	resolved.Content = nil
	r[node] = &resolved

	switch node.Kind {
	case yaml.ScalarNode:
		resolved.Value = interpolate(node.Value)
	case yaml.MappingNode:
		resolved.Content = r.mergeKeys(node)
	default:
		for _, child := range node.Content {
			resolved.Content = append(resolved.Content, r.resolve(child))
		}
	}
	return &resolved
}

func (r treeResolver) mergeKeys(node *yaml.Node) []*yaml.Node {
	var content, sources []*yaml.Node
	defined := make(map[string]bool)

	for i := 0; i+1 < len(node.Content); i += 2 {
		key := followAlias(node.Content[i])
		value := r.resolve(node.Content[i+1])
		switch {
		case key.ShortTag() != mergeTag:
			defined[key.Value] = true
			content = append(content, key, value)
		case value.Kind == yaml.SequenceNode:
			sources = append(sources, value.Content...)
		default:
			sources = append(sources, value)
		}
	}

	for _, source := range sources {
		for i := 0; i+1 < len(source.Content); i += 2 {
			key := source.Content[i]
			if !defined[key.Value] {
				defined[key.Value] = true
				content = append(content, key, source.Content[i+1])
			}
		}
	}
	return content
}

func followAlias(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}

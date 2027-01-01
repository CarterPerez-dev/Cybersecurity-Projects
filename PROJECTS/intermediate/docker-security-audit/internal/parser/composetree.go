/*
©AngelaMos | 2026
composetree.go

Compose YAML the way Docker Compose reads it

Services share settings through anchors and merge keys, and take values
from variables with inline defaults. ParseComposeTree resolves all of
that into a plain node tree, so reading a setting is a key lookup. Every
node keeps the line of the text it came from. Nodes are shared, not
copied, and merged keys go straight into the mapping that asks for them.
A copy for every level of nested merge keys would fill the memory.

Whoever walks the tree still meets a shared node once for every alias, and
40 KB are enough to declare a million containers. countValues therefore
counts a value again for each alias that leads to it, and a file with more
than maxValues of them is refused. Compose has the same limit for files
without aliases. Findings quote the text they are about and the name of
the service, so a long text counts as several values, and a long key
multiplies what is below it.

A node counts as too many until its values are added up. That refuses
every anchor that contains itself, as Compose does, and nothing that runs
after the count has to expect one.

It returns two of these trees. Used has what Compose works with, and
Written has everything in the file. They differ in the values with the tag
!reset: an override file removes a setting of another file with it, and
Compose ignores the value itself.

Compose does not look into a value with the tag !override, so a !reset in
there has no effect. If an anchor is used inside of such a value and
outside of it, Compose removes the !reset values of that anchor for both.
removeReset therefore changes the parsed file before Used is resolved.

Compose merges the documents of a file, each one overriding those before
it. ParseComposeTree does not, so it refuses a file with several: reading
only the first would hide whatever the others change. MergeAdvice tells
the user how to get a file in which Compose has already done its merging.
Without --no-path-resolution that file has absolute paths, and a project
in a home directory would seem to mount sensitive ones.

Key exports:
  ParseComposeTree - parses compose YAML into resolved node trees
  ComposeTree - what Compose uses, and what the file has in it
  IsTrue - reads a boolean in every spelling Compose accepts
  MergeAdvice - what to do about a file that cannot be read on its own

Connects to:
  interpolate.go - variable references in values
  compose.go - reads published ports from the tree
  analyzer/compose.go - runs its checks against the trees
*/

package parser

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	MergeAdvice = "scan the merged file that docker compose config " +
		"--no-interpolate --no-path-resolution prints"

	mergeTag    = "!!merge"
	nullTag     = "!!null"
	overrideTag = "!override"
	resetTag    = "!reset"

	itemSize = 1
	pairSize = 2

	maxValues     = 100_000
	bytesPerValue = 64
)

var (
	errSeveralDocuments = errors.New(
		"more than one YAML document; " + MergeAdvice,
	)
	errTooManyValues = fmt.Errorf(
		"more than %d values, counting what is behind every alias "+
			"and long texts once more for every %d characters",
		maxValues,
		bytesPerValue,
	)
	trueSpellings = []string{"true", "y", "yes", "on"}
)

type ComposeTree struct {
	Used    *yaml.Node
	Written *yaml.Node
}

func ParseComposeTree(data []byte) (ComposeTree, error) {
	documents := yaml.NewDecoder(bytes.NewReader(data))

	var root, extra yaml.Node
	err := documents.Decode(&root)
	if err != nil && !errors.Is(err, io.EOF) {
		return ComposeTree{}, err
	}
	if err := documents.Decode(&extra); !errors.Is(err, io.EOF) {
		return ComposeTree{}, cmp.Or(err, errSeveralDocuments)
	}
	if countValues(&root, make(map[*yaml.Node]int)) > maxValues {
		return ComposeTree{}, errTooManyValues
	}

	written := treeResolver{}.resolve(&root)
	removeReset(&root, make(map[*yaml.Node]bool))
	used := treeResolver{}.resolve(&root)
	return ComposeTree{Used: used, Written: written}, nil
}

func IsTrue(node *yaml.Node) bool {
	return node != nil &&
		slices.Contains(trueSpellings, strings.ToLower(node.Value))
}

func countValues(node *yaml.Node, counts map[*yaml.Node]int) int {
	node = followAlias(node)
	if count, isCounted := counts[node]; isCounted {
		return count
	}
	counts[node] = maxValues + 1

	count := weigh(node.Value)
	if node.Kind == yaml.MappingNode {
		for entry := range slices.Chunk(node.Content, pairSize) {
			key := followAlias(entry[0])
			count += weigh(key.Value) * countValues(entry[1], counts)
		}
	} else {
		for _, item := range node.Content {
			count += countValues(item, counts)
		}
	}

	counts[node] = min(count, maxValues+1)
	return counts[node]
}

func weigh(text string) int {
	return 1 + len(text)/bytesPerValue
}

func removeReset(node *yaml.Node, isDone map[*yaml.Node]bool) {
	node = followAlias(node)
	if isDone[node] || node.Tag == overrideTag {
		return
	}
	isDone[node] = true

	size := itemSize
	if node.Kind == yaml.MappingNode {
		size = pairSize
	}
	var kept []*yaml.Node
	for entry := range slices.Chunk(node.Content, size) {
		value := entry[len(entry)-1]
		if followAlias(value).Tag != resetTag {
			removeReset(value, isDone)
			kept = append(kept, entry...)
		}
	}
	node.Content = kept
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
		resolved.Value = ""
		if node.ShortTag() != nullTag {
			resolved.Value = interpolate(node.Value)
		}
	case yaml.MappingNode:
		r.addKeys(&resolved, node, make(map[string]bool))
	default:
		for _, child := range node.Content {
			resolved.Content = append(resolved.Content, r.resolve(child))
		}
	}
	return &resolved
}

func (r treeResolver) addKeys(
	resolved, source *yaml.Node,
	isDefined map[string]bool,
) {
	var merged []*yaml.Node
	start := len(resolved.Content)
	for i := 0; i+1 < len(source.Content); i += pairSize {
		key := followAlias(source.Content[i])
		value := followAlias(source.Content[i+1])
		switch {
		case key.ShortTag() == mergeTag && value.Kind == yaml.SequenceNode:
			merged = append(merged, value.Content...)
		case key.ShortTag() == mergeTag:
			merged = append(merged, value)
		case !isDefined[key.Value]:
			resolved.Content = append(
				resolved.Content,
				key,
				r.resolve(value),
			)
		}
	}
	for i := start; i < len(resolved.Content); i += pairSize {
		isDefined[resolved.Content[i].Value] = true
	}

	for _, next := range merged {
		r.addKeys(resolved, followAlias(next), isDefined)
	}
}

func followAlias(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}

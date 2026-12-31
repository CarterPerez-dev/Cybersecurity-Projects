/*
©AngelaMos | 2026
headline.go

Decides whether two headlines tell the same story

As a rule, the names in both have to agree, and the words they share have to
bring enough points: 4 for a name, 1 for most other words. For a headline that
lists several names or reads like a roundup the rule is stricter, because it
could tie unrelated stories together. The answer depends on nothing but the two
headlines, so more news never splits a cluster. 01-CONCEPTS.md has the whole
rule with its reasons and examples.

Connects to:
  vocabulary.go - classify says what kind of word it is
  cluster.go - Compute reads every headline once and compares them in pairs
*/

package cluster

import (
	"regexp"
	"slices"
	"strings"
)

const (
	pointsPerName      = 4
	minBackgroundNames = 2
	roundupCommas      = 2
	maxWords           = 100
	insideAName        = " .-"
)

var (
	wordPattern = regexp.MustCompile(`(?:\pL\.){2,}|(?:\pL-)?[\pL\pN]+(?:[&'’][\pL\pN]+)*`)
	enumeration = regexp.MustCompile(`(?i)^[\d. ]*(?:[,/&+]|,? *\b(?:and|or)\b) *$`)
)

type wordSet struct {
	kinds      map[string]kind
	neighbours map[[2]string]struct{}
}

type headline struct {
	wordSet
	text       string
	names      []string
	heading    []string
	listed     wordSet
	isNameless bool
	isRoundup  bool
}

type properName struct {
	words      []string
	start, end int
}

func newWordSet() wordSet {
	return wordSet{kinds: make(map[string]kind), neighbours: make(map[[2]string]struct{})}
}

func readHeadline(title string) headline {
	heading, list, _ := strings.Cut(title, ":")
	h := headline{wordSet: newWordSet(), listed: newWordSet(), isRoundup: strings.Count(list, ",") >= roundupCommas}
	places := wordPattern.FindAllStringIndex(title, maxWords)
	words := make([]string, len(places))
	var whole []properName
	for i, at := range places {
		word, kind := classify(title[at[0]:at[1]])
		words[i] = word
		h.kinds[word] = max(h.kinds[word], kind)
		if i > 0 && words[i-1] != word && isInsideAName(title[places[i-1][1]:at[0]]) {
			h.neighbours[[2]string{words[i-1], word}] = struct{}{}
		}
		if kind <= famousName && at[1] <= len(heading) {
			h.heading = append(h.heading, word)
		}
		if kind > backgroundName {
			continue
		}
		h.names = append(h.names, word)
		if n := len(whole); n > 0 && isInsideAName(title[whole[n-1].end:at[0]]) {
			whole[n-1].words, whole[n-1].end = append(whole[n-1].words, word), at[1]
		} else {
			whole = append(whole, properName{[]string{word}, at[0], at[1]})
		}
	}
	for _, word := range listedWords(title, whole) {
		h.listed.kinds[word] = h.kinds[word]
	}
	h.text = strings.Join(words, " ")
	h.isNameless = h.countNames(famousName) == 0
	return h
}

func isInsideAName(between string) bool {
	return strings.Trim(between, insideAName) == ""
}

func listedWords(title string, names []properName) []string {
	var listed []string
	for i := 1; i < len(names); i++ {
		before, after := names[i-1], names[i]
		if enumeration.MatchString(title[before.end:after.start]) && !slices.Equal(before.words, after.words) {
			listed = slices.Concat(listed, before.words, after.words)
		}
	}
	return listed
}

func (h headline) sameStory(other headline, threshold int) bool {
	areNameless := h.isNameless && other.isNameless
	switch {
	case h.text == other.text:
		return h.text != ""
	case h.isRoundupFor(other) || other.isRoundupFor(h):
		return false
	case !areNameless && !slices.ContainsFunc(h.names, other.has):
		return false
	}
	shared := h.sharedWith(other.wordSet)
	isContained := len(shared.kinds) == min(len(h.kinds), len(other.kinds))
	return (areNameless && isContained || h.agreesOnNames(other, shared)) && shared.points() >= threshold
}

func (h headline) isRoundupFor(other headline) bool {
	return h.isRoundup && !slices.ContainsFunc(h.heading, other.has)
}

func (h headline) agreesOnNames(other headline, shared wordSet) bool {
	if shared.countNames(famousName) == 0 && shared.countNames(backgroundName) < minBackgroundNames {
		return false
	}
	upTo := name
	if shared.countNames(name) == 0 {
		upTo = backgroundName
	}
	inBoth := shared.countNames(upTo)
	here, there := h.otherNames(upTo, shared), other.otherNames(upTo, shared)
	if h.sharesOnlyItsList(upTo, shared) || other.sharesOnlyItsList(upTo, shared) {
		return inBoth > max(here, there)
	}
	return inBoth > min(here, there) && inBoth >= max(here, there)
}

func (h headline) sharesOnlyItsList(upTo kind, shared wordSet) bool {
	return shared.countNames(max(upTo, famousName), h.listed) == 0
}

func (h headline) otherNames(upTo kind, shared wordSet) int {
	others := h.countNames(upTo, shared)
	if h.sharesOnlyItsList(upTo, shared) {
		return others
	}
	return min(others, h.countNames(upTo, shared, h.listed)+1)
}

func (s wordSet) has(word string) bool {
	_, found := s.kinds[word]
	return found
}

func (s wordSet) sharedWith(other wordSet) wordSet {
	shared := newWordSet()
	for word, kind := range s.kinds {
		if other.has(word) {
			shared.kinds[word] = max(kind, other.kinds[word])
		}
	}
	for pair := range s.neighbours {
		if _, found := other.neighbours[pair]; found {
			shared.neighbours[pair] = struct{}{}
		}
	}
	return shared
}

func (s wordSet) countNames(upTo kind, except ...wordSet) int {
	isName := func(word string) bool {
		isExcepted := slices.ContainsFunc(except, func(set wordSet) bool { return set.has(word) })
		return s.kinds[word] <= upTo && !isExcepted
	}
	count := 0
	for word := range s.kinds {
		if isName(word) {
			count++
		}
	}
	for pair := range s.neighbours {
		if isName(pair[0]) && isName(pair[1]) {
			count--
		}
	}
	return count
}

func (s wordSet) points() int {
	names := s.countNames(name)
	points := pointsPerName * names
	for word, kind := range s.kinds {
		isKnownName := kind == famousName || kind == backgroundName
		if isKnownName && names == 0 || kind == commonWord && !s.isPartOfName(word) {
			points++
		}
	}
	return points
}

func (s wordSet) isPartOfName(word string) bool {
	for pair := range s.neighbours {
		if pair[0] == word && s.kinds[pair[1]] == name || pair[1] == word && s.kinds[pair[0]] == name {
			return true
		}
	}
	return false
}

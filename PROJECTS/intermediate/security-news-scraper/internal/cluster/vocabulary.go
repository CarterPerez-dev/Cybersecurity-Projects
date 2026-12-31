/*
©AngelaMos | 2026
vocabulary.go

Sorts the words of a headline into names, everyday words, and filler

classify brings a word into a common form and looks it up in four lists. Numbers
and single letters are filler. Any other word that no list has counts as a name,
unless it is in lower case without a digit, so an ordinary word that is missing
from common_words.txt can join unrelated headlines. An entry with a capital
letter is found only if the headline writes the word with one, which tells
Exchange from a crypto exchange.

Connects to:
  headline.go - readHeadline asks classify about every word
  common_words.txt, filler_words.txt - everyday words, and filler
  famous_names.txt, background_names.txt - names that are always in the news
*/

package cluster

import (
	_ "embed"
	"strings"
	"unicode"
	"unicode/utf8"
)

type kind int

const (
	name kind = iota
	famousName
	backgroundName
	commonWord
	filler
)

const (
	minLetters  = 2
	minStem     = 3
	doubled     = "bdglmnprt"
	listComment = "#"
	sameWord    = "="
)

var (
	//go:embed famous_names.txt
	famousNames string
	//go:embed background_names.txt
	backgroundNames string
	//go:embed common_words.txt
	commonWords string
	//go:embed filler_words.txt
	fillerWords string

	vocabulary = readLists(map[kind]string{
		famousName:     famousNames,
		backgroundName: backgroundNames,
		commonWord:     commonWords,
		filler:         fillerWords,
	})

	joiners = strings.NewReplacer("-", "", "'", "", "’", "", ".", "")
)

type wordLists struct {
	firstForms  map[string]string
	capitalized map[string]kind
	lowerCase   map[string]kind
}

func classify(written string) (string, kind) {
	word := commonForm(written)
	if first, found := vocabulary.firstForms[word]; found {
		word = first
	}
	isLowerCase := written == strings.ToLower(written)
	if kind, listed := vocabulary.capitalized[word]; listed && !isLowerCase {
		return word, kind
	}
	unit := strings.TrimLeftFunc(word, unicode.IsDigit)
	if utf8.RuneCountInString(unit) < minLetters || vocabulary.lowerCase[unit] == filler {
		return word, filler
	}
	if kind, listed := vocabulary.lowerCase[word]; listed {
		return word, kind
	}
	if isLowerCase && !strings.ContainsFunc(word, unicode.IsDigit) {
		return word, commonWord
	}
	return word, name
}

func commonForm(written string) string {
	word := strings.ToLower(written)
	for _, possessive := range []string{"'s", "’s"} {
		word = strings.TrimSuffix(word, possessive)
	}
	return stem(joiners.Replace(word))
}

func stem(word string) string {
	for _, ending := range []string{"s", "ing", "ed", "e"} {
		shorter, found := strings.CutSuffix(word, ending)
		if found && len(shorter) >= minStem && !strings.HasSuffix(word, "ss") {
			word = shorter
		}
	}
	if n := len(word); n > minStem && word[n-1] == word[n-2] && strings.Contains(doubled, word[n-1:]) {
		word = word[:n-1]
	}
	if root, found := strings.CutSuffix(word, "y"); found {
		return root + "i"
	}
	return word
}

func readLists(lists map[kind]string) wordLists {
	read := wordLists{make(map[string]string), make(map[string]kind), make(map[string]kind)}
	for kind, list := range lists {
		for line := range strings.Lines(list) {
			if strings.HasPrefix(line, listComment) {
				continue
			}
			for _, entry := range strings.Fields(line) {
				read.add(kind, strings.Split(entry, sameWord))
			}
		}
	}
	return read
}

func (w wordLists) add(kind kind, forms []string) {
	first := commonForm(forms[0])
	for _, written := range forms {
		w.firstForms[commonForm(written)] = first
		if written == strings.ToLower(written) {
			w.lowerCase[first] = kind
		} else {
			w.capitalized[first] = kind
		}
	}
}

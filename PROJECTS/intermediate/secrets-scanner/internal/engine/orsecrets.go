/*
©AngelaMos | 2026
orsecrets.go
*/

package engine

import (
	"regexp"
	"slices"
	"strings"
)

const (
	shortestPassword = 8
	longestFront     = 256

	aroundText   = " .,:;'\""
	brackets     = ")]}"
	mostBrackets = 3
	endOfWord    = "(?:[;,&](?:amp;)?[\\w.\\-]+=|</|<br|&lt;|\\\\[nrt]|" +
		"[\\s'\"`]|$)"
)

var (
	nothingBehind = regexp.MustCompile("^" + endOfWord)
	restOfWord    = regexp.MustCompile(
		"^([)\\]};,|<>&][^\\s'\"`]{0,64}?)" + endOfWord,
	)
	wordBehind  = regexp.MustCompile(`^\S{0,64}`)
	joinedTexts = regexp.MustCompile(
		`^(?:'(?:\\'|"[^\s,;:.+)\]}>"])|"'[^\s,;:.+)\]}>'])`,
	)
	behindText      = regexp.MustCompile(`^[\s,;:)\]}>]`)
	signBefore      = regexp.MustCompile(`[\s=:]([=:>]|\*+)$`)
	opensText       = regexp.MustCompile("[\"'`>]$")
	behindUser      = regexp.MustCompile(`^[\w.\-@\\]+[:/](.+)$`)
	beforeParameter = regexp.MustCompile(`^(.+?)(?:[;,&][^;,&=]+=|&&)`)
	beforeMark      = regexp.MustCompile(`^(.+?)[;&#|<>]`)
)

func orSecrets(front, secret, behind string) []string {
	if joinedTexts.MatchString(behind) {
		return []string{secret + wordBehind.FindString(behind)}
	}

	texts := append([]string{secret}, longer(front, secret, behind)...)
	if sign := signBefore.FindStringSubmatch(front); sign != nil {
		for _, text := range texts {
			texts = append(texts, sign[1]+text)
		}
	}

	parts := []*regexp.Regexp{behindUser, beforeParameter}
	if !opensText.MatchString(front) {
		parts = append(parts, beforeMark)
	}
	for _, part := range parts {
		for _, text := range texts {
			if found := part.FindStringSubmatch(text); found != nil {
				texts = append(texts, found[1])
			}
		}
	}
	for _, text := range texts {
		texts = append(texts, strings.Trim(text, aroundText))
	}

	slices.Sort(texts)
	return slices.DeleteFunc(slices.Compact(texts), func(text string) bool {
		return text == secret || len(text) < shortestPassword
	})
}

func longer(front, secret, behind string) []string {
	var texts []string
	word := wordBehind.FindString(behind)
	quote := strings.IndexAny(word, quotes)
	if quote >= 0 && !isOpen(front, word[quote:quote+1]) {
		texts = append(texts, secret+word)
	}

	rest := restOfWord.FindStringSubmatch(behind)
	if rest == nil || nothingBehind.MatchString(behind) {
		return texts
	}
	closing := len(rest[1]) - len(strings.TrimLeft(rest[1], brackets))
	for end := range min(closing, mostBrackets, len(rest[1])-1) {
		texts = append(texts, secret+rest[1][:end+1])
	}
	return append(texts, secret+rest[1])
}

func isOpen(front, quote string) bool {
	last := strings.LastIndex(front, quote)
	return last >= 0 && !behindText.MatchString(front[last+1:])
}

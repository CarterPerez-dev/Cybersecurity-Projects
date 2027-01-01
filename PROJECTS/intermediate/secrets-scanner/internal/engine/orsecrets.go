/*
©AngelaMos | 2026
orsecrets.go

What else a password can be, if the file leaves open where it starts or ends

The } in {user: bob, password: s3cretw0rd} closes the list, or it is the last
character of the password. In "bob:s3cretw0rd" a user stands in front of it, or
the colon belongs to it. A finding has a single Secret, so orSecrets returns the
other readings for its OrSecrets: longer ones with the rest of the word or a sign
in front, and shorter ones without a user, a second parameter, the next command,
or punctuation. A report hides all of them, and a breach lookup asks for each
until one is listed.

Connects to:
  detector.go - calls orSecrets for the findings of rules that look for passwords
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

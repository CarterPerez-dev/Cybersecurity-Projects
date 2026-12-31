/*
©AngelaMos | 2026
vocabulary_test.go

Tests for what kind of word classify sees, and for the word lists

The last test reads the lists themselves, so it fails if one list overrules an
entry of another.

Tests:
  Names, famous names, places, everyday words, and filler are told apart
  The forms of a word count as one word, and similar words do not
  Every entry has the kind of its list

Connects to:
  vocabulary.go - the code under test
*/

package cluster

import (
	"strings"
	"testing"
)

var kindNames = map[kind]string{
	name:           "a name",
	famousName:     "a famous name",
	backgroundName: "a background name",
	commonWord:     "a common word",
	filler:         "filler",
}

func TestWordsAreClassified(t *testing.T) {
	for want, words := range map[kind][]string{
		name:           {"Voya", "NemesIIS", "AT&T", "T-Mobile", "D-Link", "1Password", "3CX", "n8n", "Sotheby's", "React", "Chrome"},
		famousName:     {"Microsoft", "MICROSOFT", "Microsoft's", "OpenAI’s", "WhatsApp", "iOS", "npm", "NPM", "GPT", "Docker"},
		backgroundName: {"China", "Chinese", "UK", "U.S.", "Korea's", "Exchange", "Teams"},
		commonWord: {"breach", "Breaches", "zero", "Wi", "alumni", "Casino", "Cancels", "MCP", "nginx", "공격",
			"exchange", "teams", "CISA", "FCC", "Q4", "C2", "ThreatsDay", "Bulletin", "Digest"},
		filler: {"After", "attackers", "2026", "390K", "14M", "570GB", "3rd", "U", "us", "Here's", "won’t", "Reportedly", "CVE", "CVEs"},
	} {
		for _, written := range words {
			if word, got := classify(written); got != want {
				t.Errorf("%q is read as %q, %s; want %s", written, word, kindNames[got], kindNames[want])
			}
		}
	}
}

func TestFormsOfAWordAreTheSameWord(t *testing.T) {
	for _, forms := range []string{
		"patch patches patched patching",
		"expose Exposes exposed EXPOSING",
		"agency agencies",
		"notify notifies notified",
		"loss losses",
		"bypass bypasses bypassed",
		"submit submits submitted submitting",
		"install installs installed installing",
		"T-Mobile TMobile T-Mobile's",
		"flaw flaws bug bugs vulnerability vulnerabilities hole vuln",
		"China Chinese China's",
		"US U.S. USA American Americans",
		"UK U.K. UK's UK’s British Britain's",
		"F5 F5's F5’s",
	} {
		first, _ := classify(strings.Fields(forms)[0])
		for _, form := range strings.Fields(forms) {
			if word, _ := classify(form); word != first {
				t.Errorf("%q is read as %q, want %q like the first of %q", form, word, first, forms)
			}
		}
	}
	for _, words := range []string{"police policy", "data date", "breach break", "us use", "add ads", "1100 110", "Korea China"} {
		a, b, _ := strings.Cut(words, " ")
		first, _ := classify(a)
		if second, _ := classify(b); first == second {
			t.Errorf("%q and %q are both read as %q", a, b, first)
		}
	}
}

func TestEveryListedWordHasTheKindOfItsList(t *testing.T) {
	for want, list := range map[kind]string{
		famousName:     famousNames,
		backgroundName: backgroundNames,
		commonWord:     commonWords,
		filler:         fillerWords,
	} {
		listed := 0
		for line := range strings.Lines(list) {
			if strings.HasPrefix(line, listComment) {
				continue
			}
			for _, written := range strings.Fields(strings.ReplaceAll(line, sameWord, " ")) {
				listed++
				if _, got := classify(written); got != want {
					t.Errorf("%q is in the list of %s, but it is read as %s", written, kindNames[want], kindNames[got])
				}
			}
		}
		if listed == 0 {
			t.Errorf("the list of %s is empty", kindNames[want])
		}
	}
	if _, found := vocabulary.lowerCase[listComment]; found {
		t.Error("the comments of the lists are read as words")
	}
}

/*
©AngelaMos | 2026
entropy.go

Shannon entropy calculation and high-entropy token extraction

ShannonEntropy measures how unpredictable the characters of a string are, in
bits per character. It adds up the character counts in sorted order: a sum of
floating point numbers depends on their order, and a map has a new one each
time, so the same secret would get a different last digit in every report.

ExtractHighEntropyTokens cuts a line into runs of characters from one charset
and returns only those meeting a minimum length and entropy threshold.

Key exports:
  ShannonEntropy - computes the entropy of a whole string, symbols included
  ExtractHighEntropyTokens - returns all tokens above a length and entropy threshold
  EntropyToken - value + entropy score pair returned by ExtractHighEntropyTokens

Connects to:
  engine/detector.go - calls both functions during chunk scanning
*/

package rules

import (
	"maps"
	"math"
	"slices"
	"unicode/utf8"
)

const (
	Base64Charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_"
	HexCharset    = "0123456789abcdefABCDEF"
)

var (
	base64Set = buildCharsetSet(Base64Charset)
	hexSet    = buildCharsetSet(HexCharset)
)

type EntropyToken struct {
	Value   string
	Entropy float64
}

func ShannonEntropy(data string) float64 {
	freq := make(map[rune]int)
	for _, c := range data {
		freq[c]++
	}

	length := float64(utf8.RuneCountInString(data))
	entropy := 0.0
	for _, count := range slices.Sorted(maps.Values(freq)) {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func ExtractHighEntropyTokens(
	line string,
	charset string,
	threshold float64,
	minLen int,
) []EntropyToken {
	cs := charsetSet(charset)
	var tokens []EntropyToken
	var current []rune

	for _, c := range line {
		if cs[c] {
			current = append(current, c)
		} else {
			if len(current) >= minLen {
				token := string(current)
				ent := ShannonEntropy(token)
				if ent >= threshold {
					tokens = append(tokens, EntropyToken{
						Value:   token,
						Entropy: math.Round(ent*1000) / 1000,
					})
				}
			}
			current = current[:0]
		}
	}

	if len(current) >= minLen {
		token := string(current)
		ent := ShannonEntropy(token)
		if ent >= threshold {
			tokens = append(tokens, EntropyToken{
				Value:   token,
				Entropy: math.Round(ent*1000) / 1000,
			})
		}
	}

	return tokens
}

func charsetSet(charset string) map[rune]bool {
	switch charset {
	case Base64Charset:
		return base64Set
	case HexCharset:
		return hexSet
	default:
		return buildCharsetSet(charset)
	}
}

func buildCharsetSet(charset string) map[rune]bool {
	s := make(map[rune]bool, len(charset))
	for _, c := range charset {
		s[c] = true
	}
	return s
}

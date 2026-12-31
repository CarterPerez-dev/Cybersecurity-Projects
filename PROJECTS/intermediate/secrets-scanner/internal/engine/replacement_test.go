/*
©AngelaMos | 2026
replacement_test.go

Tests for finding s/old/new/ commands in a line

Tests:
  Commands of sed, perl, and vi are found, alone or several in one line, also with
    an address in front or another mark than a slash
  The new text is completed with what \1 stands for or the name in the address
  A URL, JSON, a list such as yes/no/maybe, and minified code have no command
  The name in a placeholder goes in front of the text that takes its place
  cutsInto is true for a range that starts or ends inside of a command, and false
    for one around it

Connects to:
  replacement.go - calls replacementsIn and cutsInto
*/

package engine

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReplacementsIn(t *testing.T) {
	t.Parallel()

	type command struct{ text, old, written string }
	for line, want := range map[string][]command{
		`sed -i 's/a=.*/a=b/g' x`: {{`s/a=.*/a=b/`, `a=.*`, `a=b`}},
		`s|/old/dir|/new/dir|`: {
			{`s|/old/dir|/new/dir|`, `/old/dir`, `/new/dir`},
		},
		`s/^DIR=.*/DIR=\/srv\/app/`: {
			{`s/^DIR=.*/DIR=\/srv\/app/`, `^DIR=.*`, `DIR=\/srv\/app`},
		},
		`sed 's/a/b/;s/c/d/'`: {
			{`s/a/b/`, `a`, `b`}, {`s/c/d/`, `c`, `d`},
		},
		`sed 's|a|b|;s/c/d/;s|e|f|'`: {
			{`s|a|b|`, `a`, `b`}, {`s/c/d/`, `c`, `d`}, {`s|e|f|`, `e`, `f`},
		},
		`sed '/^a=/s/=.*/=b/'`: {{`/^a=/s/=.*/=b/`, `=.*`, `a=b`}},
		`sed '/^a:/s/: .*/: b/'`: {
			{`/^a:/s/: .*/: b/`, `: .*`, `a: b`},
		},
		`sed '2s/=.*/=b/'`:   {{`2s/=.*/=b/`, `=.*`, `=b`}},
		`:%s/a=.*/a=b/g`:     {{`:%s/a=.*/a=b/`, `a=.*`, `a=b`}},
		`sed 's:a=.*:a=b:g'`: {{`s:a=.*:a=b:`, `a=.*`, `a=b`}},
		`gsed 's,a=.*,a=b,'`: {{`s,a=.*,a=b,`, `a=.*`, `a=b`}},
		`sed 's?a=.*?a=b?'`:  {{`s?a=.*?a=b?`, `a=.*`, `a=b`}},
		`sed 's^a=.*^a=b^'`:  {{`s^a=.*^a=b^`, `a=.*`, `a=b`}},
		`perl -pe 's!a!b!;s+c+d+'`: {
			{`s!a!b!`, `a`, `b`}, {`s+c+d+`, `c`, `d`},
		},
		`  -e 's:a=.*:a=b:' \`: {{`s:a=.*:a=b:`, `a=.*`, `a=b`}},
		`sed 's/\${pass}/b=c/'`: {
			{`s/\${pass}/b=c/`, `\${pass}`, `b=c`},
		},
		`sed 's/{{HOST}}/b/'`:   {{`s/{{HOST}}/b/`, `{{HOST}}`, `b`}},
		`sed 's/a password/b/'`: {{`s/a password/b/`, `a password`, `b`}},
		`sed '2,5s/a//'`:        {{`2,5s/a//`, `a`, ``}},
		`sed 's/^\(a *= *\).*/\1b/'`: {
			{`s/^\(a *= *\).*/\1b/`, `^\(a *= *\).*`, `a = b`},
		},
		`perl -pe 's/^(a:\s+)./${1}b/'`: {
			{`s/^(a:\s+)./${1}b/`, `^(a:\s+).`, `a: b`},
		},
		`sed 's|a s/b/c/ d|e|'`: {
			{`s|a s/b/c/ d|e|`, `a s/b/c/ d`, `e`},
		},
		`{"s:a":"b:c","s,d":"e,f,g"}`: nil,
		`I used s:a:b:c and s,d,e,f`:  nil,
		`https://acme.io/s/a/b/c`:     nil,
		`printf("%s/%s/%s/", a, b)`:   nil,
		`e=typeof s||f("a",b)||g||h`:  nil,
		`answer with yes/no/maybe/ok`: nil,
	} {
		var got []command
		for _, r := range replacementsIn(line) {
			got = append(got, command{line[r.start:r.end], r.old, r.written})
		}
		assert.Equal(t, want, got, line)
	}
}

func TestAReplacedPlaceholderNamesWhatTakesItsPlace(t *testing.T) {
	t.Parallel()

	for placeholder, name := range map[string]string{
		"{{DB_PASSWORD}}":       "DB_PASSWORD",
		"@@password@@":          "password",
		"__DB_PASSWORD__":       "__DB_PASSWORD",
		"%DB_PASSWORD_PROD%":    "DB_PASSWORD_PROD",
		"password_here":         "password",
		"your_password_here":    "your_password",
		"password-goes-here":    "password",
		"API_KEY_PLACEHOLDER":   "API_KEY",
		"PASSWORD_VALUE":        "PASSWORD",
		"your-password":         "your-password",
		"<your password>":       "password",
		"[YOUR DB_PASSWORD]":    "DB_PASSWORD",
		"AWS_SECRET_ACCESS_KEY": "AWS_SECRET_ACCESS_KEY",
	} {
		got := replacementsIn("sed 's|" + placeholder + "|x1|' a.conf")
		if assert.Len(t, got, 1, placeholder) {
			assert.Equal(t, name+"=x1", got[0].written, placeholder)
		}
	}
	for _, text := range []string{
		"username_here", "the password", "password for bob", "{{HOST}}",
	} {
		got := replacementsIn("sed 's|" + text + "|x1|' a.conf")
		if assert.Len(t, got, 1, text) {
			assert.Equal(t, "x1", got[0].written, text)
		}
	}
}

func TestCutsInto(t *testing.T) {
	t.Parallel()

	const line = `sed 's/ab/cd/' x; sed 's/ef/gh/' y`
	replacements := replacementsIn(line)
	assert.Len(t, replacements, 2)
	first, second := replacements[0], replacements[1]

	for name, tc := range map[string]struct {
		start, end int
		want       bool
	}{
		"in front of the first":        {0, first.start, false},
		"between the two":              {first.end, second.start, false},
		"behind the second":            {second.end, len(line), false},
		"all of the first":             {first.start, first.end, false},
		"around the first":             {0, second.start, false},
		"around both":                  {0, len(line), false},
		"inside of the first":          {first.start + 2, first.start + 4, true},
		"from the first to the end":    {first.start + 2, len(line), true},
		"from the start to the second": {0, second.start + 3, true},
		"from the first to the second": {first.end - 1, second.end, true},
	} {
		assert.Equal(t, tc.want,
			cutsInto(replacements, tc.start, tc.end), name)
	}
	assert.False(t, cutsInto(nil, 0, 5))
}

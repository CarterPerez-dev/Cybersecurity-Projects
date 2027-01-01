/*
©AngelaMos | 2026
orsecrets_test.go

Tests for orSecrets, by way of the detector and the built-in rules

Tests:
  With a bracket, a quote, or a sign next to it, a password can be longer
  With a user, a second parameter, or the next command in it, it can be shorter
  Texts in quotes that touch are one word to a shell
  A line that leaves nothing open gives no other text
  Forty brackets behind a password make four texts and not forty
  The rest of a word is left out if it has 100 characters

Connects to:
  orsecrets.go - Detector.Detect calls orSecrets for each password
  builtin_rules_test.go - has builtinDetector
*/

package engine

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

func TestAPasswordIsAlsoWhatTheFileLeavesOpen(t *testing.T) {
	t.Parallel()

	for line, want := range map[string][]string{
		`{user: bob, password: Winter2024!}`: {"Winter2024!}"},
		`{db: {password: Kx9mP2vL5}}`: {
			"Kx9mP2vL5}", "Kx9mP2vL5}}",
		},
		`$(tool --password Winter2024)`:        {"Winter2024)"},
		`tool --password Winter2024;`:          {"Winter2024;"},
		`tool --password Kx9mP2vL5<nQ8 --user`: {"Kx9mP2vL5<nQ8"},
		`mysql -uroot -pKx9mP2vL5|nQ8 app`:     {"Kx9mP2vL5|nQ8"},
		`password: "bob:Winter2024"`:           {"Winter2024"},
		`USER_PASS=CORP\bob:Winter2024`:        {"Winter2024"},
		`password: "'Winter2024'"`:             {"Winter2024"},
		`Password: Winter2024.`:                {"Winter2024"},
		`ENV DB_PASSWORD :Winter2024`:          {":Winter2024"},
		`curl -d password=Winter2024&lang=en`:  {"Winter2024"},
		`"Password=Winter2024;Color=blue"`:     {"Winter2024"},
		`password: "Winter2024;Color=blue"`:    {"Winter2024"},
		`export PASSWORD="Winter2024&&make"`:   {"Winter2024"},
		`"password=Winter2024&" + rest`:        {"Winter2024"},
		`export PASSWORD=Winter2024;./run.sh`:  {"Winter2024"},
		`env DB_PASSWORD=Winter2024>log`:       {"Winter2024"},
		`amqp://mq/x?password=Winter2024#main`: {"Winter2024"},
		`Username/Password: bob/Kx9mP2vL5}`: {
			"Kx9mP2vL5", "Kx9mP2vL5}", "bob/Kx9mP2vL5}",
		},
		`user:password: bob:Kx9mP2vL5}`: {
			"Kx9mP2vL5", "Kx9mP2vL5}", "bob:Kx9mP2vL5}",
		},
		`DB_PASSWORD=Winter2024'!`:                 {`Winter2024'!`},
		`{user: "bob"} DB_PASSWORD=Winter2024"!`:   {`Winter2024"!`},
		"tool -m 'x' --password=Kx9mP2vL5`)n -v":   {"Kx9mP2vL5`)n"},
		`echo 'x', password=Kx9mP2vL5')n`:          {`Kx9mP2vL5')n`},
		`DB_PASSWORD=*Winter2024`:                  {`*Winter2024`},
		`DB_PASSWORD=**Winter2024`:                 {`**Winter2024`},
		`DB_PASSWORD=Kx9mP2vL5]'n`:                 {`Kx9mP2vL5]`, `Kx9mP2vL5]'n`},
		`DB_PASSWORD=Kx9mP2vL5\")n`:                {`Kx9mP2vL5\")n`},
		`DB_PASSWORD=*Kx9mP2vL5'!`:                 {`*Kx9mP2vL5`, `*Kx9mP2vL5'!`, `Kx9mP2vL5'!`},
		`tool --password 'Winter2024'"'"'!;x' -v`:  {`Winter2024'"'"'!;x'`},
		`tool --password 'Winter2024'\''!;x' -v`:   {`Winter2024'\''!;x'`},
		`tool --password "Winter2024"'"'"x" -v`:    {`Winter2024"'"'"x"`},
		`tool --password 'Winter2024'"$SUFFIX" -v`: {`Winter2024'"$SUFFIX"`},

		`password = "Winter2024#Rain"`:                 nil,
		`<password>Winter2024#Rain</password>`:         nil,
		`password = "Winter2024"`:                      nil,
		`password = "Winter2024",`:                     nil,
		`{"password": "Winter2024"}`:                   nil,
		`DB_PASSWORD=Winter2024`:                       nil,
		`tool --password Winter2024 --user bob`:        nil,
		`Server=db;Password=Winter2024;App=x`:          nil,
		`--set password=Winter2024,user=bob`:           nil,
		`<password>Winter2024</password>`:              nil,
		`<b>Password:</b> Winter2024<br>`:              nil,
		`https://bob:Winter2024@acme.io/app.git`:       nil,
		`password: "bob:hunter2"`:                      nil,
		`access_token: bob:xK9mP2vL5nQ8jR3t}`:          nil,
		`f("password", "Winter2024")`:                  nil,
		`password: Winter2024 # the one for "bob:x"`:   nil,
		`- "DB_PASSWORD=Winter2024"`:                   nil,
		`Environment='DB_PASSWORD=Winter2024'`:         nil,
		"Set `DB_PASSWORD=Winter2024` first.":          nil,
		`x("bob", "a", "tool --password=Winter2024")`:  nil,
		`psql -c "ALTER USER b PASSWORD 'Winter2024'"`: nil,
		`run('tool --password "Winter2024"', 1)`:       nil,
		`run("tool --password 'Winter2024'", 1)`:       nil,
	} {
		var got []string
		for _, f := range builtinDetector().Detect(types.Chunk{Content: line}) {
			got = append(got, f.OrSecrets...)
		}
		assert.Equal(t, want, got, line)
	}
}

func TestManyBracketsBehindAPasswordAreOnlyAFewTexts(t *testing.T) {
	t.Parallel()

	const password = "Kx9mP2vL5"
	findings := builtinDetector().Detect(types.Chunk{
		Content: "{password: " + password + strings.Repeat("}", 40),
	})
	require.Len(t, findings, 1)
	assert.Equal(t, password, findings[0].Secret)
	assert.Equal(t, []string{
		password + "}", password + "}}", password + "}}}",
		password + strings.Repeat("}", 40),
	}, findings[0].OrSecrets)
}

func TestTheRestOfALongWordIsLeftOut(t *testing.T) {
	t.Parallel()

	line := "tool --password Winter2024<" + strings.Repeat("x", 100)
	findings := builtinDetector().Detect(types.Chunk{Content: line})
	require.Len(t, findings, 1)
	assert.Equal(t, "Winter2024", findings[0].Secret)
	assert.Empty(t, findings[0].OrSecrets)
}

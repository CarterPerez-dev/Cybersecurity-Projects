/*
©AngelaMos | 2026
composetree_test.go

Tests: compose YAML resolution against what Docker Compose loads

Expected values were checked against compose-go, the loader Docker
Compose uses, with no variables set. Four forms are docksec's own choice:
Compose then puts nothing in place of ${NAME}, drops the text of
${NAME:+text}, and refuses ${NAME:?why} and a brace that is never closed.

Tests:
  TestInterpolate - every reference form, alone, mixed, and nested
  TestLiteralParts - text around references without a default
  TestParseComposeTree_MergeKeys - merged services read as if written out
  TestParseComposeTree_ResetValues - written, but not used
  TestParseComposeTree_ResetWithinOverride - used, unless the anchor is also
read elsewhere
  TestParseComposeTree_NullValues - as empty as a value that is missing
  TestParseComposeTree_KeepsLines - nodes point at the original text
  TestParseComposeTree_InvalidYAML - syntax errors are returned
  TestParseComposeTree_SeveralDocuments - none of them is left out silently
  TestParseComposeTree_MostValues - one more is refused, wherever it is
  TestParseComposeTree_EndlessAliases - and so is a file without an end
  TestParsePorts - short and long syntax, ranges, and IPv6

Connects to:
  composetree.go, interpolate.go, compose.go - under test
*/

package parser

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestInterpolate(t *testing.T) {
	for value, want := range map[string]string{
		"":                             "",
		"plain text":                   "plain text",
		"$NAME":                        "${NAME}",
		"${NAME}":                      "${NAME}",
		"$A$B":                         "${A}${B}",
		"$A:$B":                        "${A}:${B}",
		"${NAME:-text}":                "text",
		"${NAME-text}":                 "text",
		"${NAME:-}":                    "",
		"${NAME-}":                     "",
		"${NAME:+text}":                "text",
		"${NAME+text}":                 "text",
		"${NAME:?must be set}":         "${NAME}",
		"${NAME?must be set}":          "${NAME}",
		"${NAME:?use a-b:-c}":          "${NAME}",
		"${NAME:-a-b:-c}":              "a-b:-c",
		"${A:-${B}}":                   "${B}",
		"${A:-${B:-text}}":             "text",
		"${A:-one-${B:-two}-three}":    "one-two-three",
		"${A:-${B:-${C:-text}}}":       "text",
		`${A:-{"key": "value"}} after`: `{"key": "value"} after`,
		"before ${A:-text} after":      "before text after",
		"$$":                           "$",
		"$$NAME":                       "$NAME",
		"$$$NAME":                      "$${NAME}",
		"${A:-$$text}":                 "$text",
		"cost: 5$":                     "cost: 5$",
		"$5":                           "$5",
		"${A:-unclosed":                "unclosed",
	} {
		assert.Equal(t, want, interpolate(value), "value %q", value)
	}
}

func TestLiteralParts(t *testing.T) {
	for value, want := range map[string][]string{
		"":                         {""},
		"text":                     {"text"},
		"${A}":                     {"", ""},
		"postgres://u:${P}@db/app": {"postgres://u:", "@db/app"},
		"${A}-${B}":                {"", "-", ""},
		"$text {braces}":           {"$text {braces}"},
	} {
		assert.Equal(t, want, LiteralParts(value), "value %q", value)
	}
}

func parseTree(t *testing.T, content string) ComposeTree {
	t.Helper()

	tree, err := ParseComposeTree([]byte(content))
	require.NoError(t, err)
	return tree
}

func assertServices(t *testing.T, root *yaml.Node, plain string) {
	t.Helper()

	var got struct {
		Services map[string]map[string]any
	}
	require.NoError(t, root.Decode(&got))

	var want map[string]map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(plain), &want))

	assert.Equal(t, want, got.Services)
}

func TestParseComposeTree_MergeKeys(t *testing.T) {
	const merged = `
x-base: &base
  image: nginx
  restart: always
x-limits: &limits
  mem_limit: 128m
  restart: "no"
x-both: &both [*base, *limits]
x-name: &name six
services:
  one: {<<: *base, image: caddy}
  two: {image: caddy, <<: [*limits, *base]}
  three: {<<: *both}
  four: *base
  five: {<<: {<<: *limits, image: inline}, image: caddy}
  *name : {image: caddy}
  seven: {<<: [{<<: *limits}, *base]}
`
	const plain = `
one: {image: caddy, restart: always}
two: {image: caddy, mem_limit: 128m, restart: "no"}
three: {image: nginx, restart: always, mem_limit: 128m}
four: {image: nginx, restart: always}
five: {image: caddy, mem_limit: 128m, restart: "no"}
six: {image: caddy}
seven: {image: nginx, mem_limit: 128m, restart: "no"}
`
	tree := parseTree(t, merged)
	assertServices(t, tree.Used, plain)
	assertServices(t, tree.Written, plain)
}

func TestParseComposeTree_ResetValues(t *testing.T) {
	const tagged = `
x-base: &base
  user: root
  image: !reset nginx
x-none: &none !reset null
services:
  one: {restart: !reset , user: !reset root, image: caddy}
  two: {<<: *base, image: caddy, user: !reset null}
  three: {image: caddy, <<: !reset {user: root}, restart: *none}
  four: !reset {image: caddy}
  five: {image: caddy, labels: [!reset a=1, b=2]}
`
	tree := parseTree(t, tagged)
	assertServices(t, tree.Used, `
one: {image: caddy}
two: {image: caddy, user: root}
three: {image: caddy}
five: {image: caddy, labels: [b=2]}
`)
	assertServices(t, tree.Written, `
one: {restart: "", user: root, image: caddy}
two: {image: caddy, user: "null"}
three: {image: caddy, user: root, restart: "null"}
four: {image: caddy}
five: {image: caddy, labels: [a=1, b=2]}
`)
}

func TestParseComposeTree_ResetWithinOverride(t *testing.T) {
	tree := parseTree(t, `
x-labels: &labels {one: !reset a, two: b}
services:
  web: !override
    image: !reset nginx
    user: !reset null
    labels: *labels
    environment: &environment {MODE: !reset fast}
    <<: !reset {restart: always}
  api:
    image: caddy
    environment: *environment
  db:
    image: !override postgres
    cap_add: !override [!reset CHOWN, KILL]
    dns: [!override 1.1.1.1, !reset 8.8.8.8]
`)
	assertServices(t, tree.Used, `
web:
  image: nginx
  user: "null"
  labels: {two: b}
  environment: {}
  restart: always
api: {image: caddy, environment: {}}
db: {image: postgres, cap_add: [CHOWN, KILL], dns: [1.1.1.1]}
`)
}

func TestParseComposeTree_NullValues(t *testing.T) {
	tree := parseTree(t, `
services:
  web: {user: null, cpus: ~, labels: {a: "null", b: '~', c: }}
`)

	services := tree.Used.Content[0].Content[1]
	web := services.Content[1]
	user, cpus, labels := web.Content[1], web.Content[3], web.Content[5]
	assert.Empty(t, user.Value)
	assert.Empty(t, cpus.Value)
	assert.Equal(t, "null", labels.Content[1].Value)
	assert.Equal(t, "~", labels.Content[3].Value)
	assert.Empty(t, labels.Content[5].Value)
}

func TestParseComposeTree_KeepsLines(t *testing.T) {
	root := parseTree(t, `x-base: &base
  image: nginx
services:
  web:
    <<: *base
    restart: ${RESTART:-always}
`).Used

	services := root.Content[0].Content[3]
	web := services.Content[1]
	require.Len(t, web.Content, 4)

	restart, image := web.Content[1], web.Content[3]
	assert.Equal(t, "always", restart.Value)
	assert.Equal(t, 6, restart.Line)
	assert.Equal(t, "nginx", image.Value)
	assert.Equal(t, 2, image.Line)
}

func TestParseComposeTree_InvalidYAML(t *testing.T) {
	_, err := ParseComposeTree([]byte("services: {web: [\n"))
	assert.Error(t, err)
}

func TestParseComposeTree_SeveralDocuments(t *testing.T) {
	const web = "services:\n  web:\n    image: nginx\n"

	for name, content := range map[string]string{
		"second document": web + "---\nservices: {web: {privileged: on}}\n",
		"empty document":  web + "---\n",
		"broken document": web + "---\nservices: {web: [\n",
	} {
		_, err := ParseComposeTree([]byte(content))
		assert.Error(t, err, name)
	}

	for name, content := range map[string]string{
		"leading separator": "---\n" + web,
		"header comment":    "# web server\n---\n" + web,
		"end marker":        web + "...\n",
		"no document":       "",
	} {
		_, err := ParseComposeTree([]byte(content))
		assert.NoError(t, err, name)
	}
}

func numbered(line string, count int) string {
	var lines strings.Builder
	for i := range count {
		fmt.Fprintf(&lines, line, i)
	}
	return lines.String()
}

func listOf(item string, count int) string {
	return "[" + strings.Repeat(item+", ", count) + "]"
}

func TestParseComposeTree_MostValues(t *testing.T) {
	const worthOfLongText = 100
	longText := strings.Repeat("a", (worthOfLongText-1)*bytesPerValue)

	for name, tc := range map[string]struct {
		most int
		file func(count int) string
	}{
		"in a list": {
			maxValues - 3,
			func(count int) string { return "x: " + listOf("a", count) },
		},
		"behind an alias": {
			maxValues/2 - 2,
			func(count int) string {
				return "x: &x " + listOf("a", count) + "\ny: *x"
			},
		},
		"behind a merge key": {
			maxValues/2 - 3,
			func(count int) string {
				return "x: &x {" + numbered("k%d: a, ", count) + "}\n" +
					"y: {<<: *x}"
			},
		},
		"with a long text": {
			maxValues/worthOfLongText - 2,
			func(count int) string {
				return "x: &x " + longText + "\ny: " + listOf("*x", count)
			},
		},
		"below a long key": {
			maxValues/worthOfLongText - 2,
			func(count int) string {
				return "? " + longText + "\n: " + listOf("a", count)
			},
		},
		"below an alias for a long key": {
			maxValues/worthOfLongText - 3,
			func(count int) string {
				return "x: &x " + longText + "\n*x : " + listOf("a", count)
			},
		},
	} {
		_, err := ParseComposeTree([]byte(tc.file(tc.most)))
		assert.NoError(t, err, name)

		_, err = ParseComposeTree([]byte(tc.file(tc.most + 1)))
		assert.ErrorIs(t, err, errTooManyValues, name)
	}
}

func TestParseComposeTree_EndlessAliases(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("x0: &x0 " + listOf("a", 9) + "\n")
	for i := range 30 {
		fmt.Fprintf(&bomb, "x%d: &x%[1]d ", i+1)
		bomb.WriteString(listOf(fmt.Sprintf("*x%d", i), 9) + "\n")
	}

	for name, content := range map[string]string{
		"nested aliases":       bomb.String(),
		"anchor in its list":   "x: &x [*x]",
		"anchor in its value":  "x: &x {y: *x}",
		"anchor merges itself": "x: &x {<<: *x}",
		"anchor further down":  "x: &x {y: &y [{z: *x}]}",
	} {
		_, err := ParseComposeTree([]byte(content))
		assert.ErrorIs(t, err, errTooManyValues, name)
	}
}

func TestParsePorts(t *testing.T) {
	for entry, want := range map[string]PortMapping{
		`"8080"`:            {ContainerPort: "8080"},
		`"80:8080"`:         {HostPort: "80", ContainerPort: "8080"},
		`"80-81:8080-8081"`: {HostPort: "80-81", ContainerPort: "8080-8081"},
		`"53:53/udp"`: {
			HostPort: "53", ContainerPort: "53", Protocol: "udp",
		},
		`"127.0.0.1:80:8080"`: {
			HostIP: "127.0.0.1", HostPort: "80", ContainerPort: "8080",
		},
		`"127.0.0.1::8080"`: {HostIP: "127.0.0.1", ContainerPort: "8080"},
		`"[::1]:80:8080"`: {
			HostIP: "::1", HostPort: "80", ContainerPort: "8080",
		},
		`"${PORT}:8080"`: {
			HostPort: "${PORT}", ContainerPort: "8080",
			IsAddressUnknown: true,
		},
		`"${PORT}"`:    {ContainerPort: "${PORT}", IsAddressUnknown: true},
		`"80:${PORT}"`: {HostPort: "80", ContainerPort: "${PORT}"},
		`"${IP}:80:8080"`: {
			HostIP: "${IP}", HostPort: "80", ContainerPort: "8080",
		},
		"{target: 8080, published: '${PORT}'}": {
			HostPort: "${PORT}", ContainerPort: "8080",
		},
		"{target: 8080, published: 80}": {
			HostPort: "80", ContainerPort: "8080",
		},
		"{target: 53, published: 53, host_ip: '::1', protocol: udp}": {
			HostIP: "::1", HostPort: "53", ContainerPort: "53",
			Protocol: "udp",
		},
	} {
		list := parseTree(t, "\n\n\n- "+entry+"\n").Used.Content[0]

		want.Line = 4
		if want.Protocol == "" {
			want.Protocol = "tcp"
		}
		assert.Equal(t, []PortMapping{want}, ParsePorts(list), entry)
	}

	assert.Empty(t, ParsePorts(nil))
	assert.Empty(t, ParsePorts(parseTree(t, "80: 80\n").Used.Content[0]))
}

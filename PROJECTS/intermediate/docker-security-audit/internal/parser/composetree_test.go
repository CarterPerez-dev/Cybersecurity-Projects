/*
©AngelaMos | 2026
composetree_test.go

Tests: compose YAML resolution against what Docker Compose loads

Expected values were checked against compose-go, the loader Docker
Compose uses, with no variables set.

Tests:
  TestInterpolate - every reference form, alone, mixed, and nested
  TestLiteralParts - text around references without a default
  TestParseComposeTree_MergeKeys - merged services read as if written out
  TestParseComposeTree_KeepsLines - nodes point at the original text
  TestParseComposeTree_InvalidYAML - syntax errors are returned
  TestParseComposeTree_SeveralDocuments - none of them is left out silently
  TestParsePorts - short and long syntax, ranges, and IPv6

Connects to:
  composetree.go, interpolate.go, compose.go - under test
*/

package parser

import (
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

func parseTree(t *testing.T, content string) *yaml.Node {
	t.Helper()

	root, err := ParseComposeTree([]byte(content))
	require.NoError(t, err)
	return root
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
`
	const written = `
one: {image: caddy, restart: always}
two: {image: caddy, mem_limit: 128m, restart: "no"}
three: {image: nginx, restart: always, mem_limit: 128m}
four: {image: nginx, restart: always}
five: {image: caddy, mem_limit: 128m, restart: "no"}
six: {image: caddy}
`
	var got struct {
		Services map[string]map[string]string
	}
	require.NoError(t, parseTree(t, merged).Decode(&got))

	var want map[string]map[string]string
	require.NoError(t, yaml.Unmarshal([]byte(written), &want))

	assert.Equal(t, want, got.Services)
}

func TestParseComposeTree_KeepsLines(t *testing.T) {
	root := parseTree(t, `x-base: &base
  image: nginx
services:
  web:
    <<: *base
    restart: ${RESTART:-always}
`)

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
		"{target: 8080, published: 80}": {
			HostPort: "80", ContainerPort: "8080",
		},
		"{target: 53, published: 53, host_ip: '::1', protocol: udp}": {
			HostIP: "::1", HostPort: "53", ContainerPort: "53",
			Protocol: "udp",
		},
	} {
		list := parseTree(t, "\n\n\n- "+entry+"\n").Content[0]

		want.Line = 4
		if want.Protocol == "" {
			want.Protocol = "tcp"
		}
		assert.Equal(t, []PortMapping{want}, ParsePorts(list), entry)
	}

	assert.Empty(t, ParsePorts(nil))
	assert.Empty(t, ParsePorts(parseTree(t, "80: 80\n").Content[0]))
}

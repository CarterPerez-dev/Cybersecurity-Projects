/*
©AngelaMos | 2026
registry.go

Rule registry with keyword-based pre-filtering and global allowlists

Stores detection rules by ID and provides MatchKeywords to narrow candidate
rules before running regex patterns against each line. Carries what the config
file selects: which rules run, and an allowlist that applies to every rule.
The entropy scan has no pattern to register, but it reports as EntropyRule, so
that ID can be enabled and disabled like any other. Also holds
GlobalPathAllowlist and GlobalValueAllowlist: compile-time allowlists
that skip known-safe paths (lock files, vendor dirs, binary extensions) and
known placeholder values (template vars, null strings, repeated characters).

Key exports:
  Registry - rule store with Register, Get, All, MatchKeywords, Len, Disable,
    EnableOnly, and SetAllowlist methods
  EntropyRule - what findings of the entropy scan are reported as
  GlobalPathAllowlist - compiled regexps for auto-excluded directories and file types
  GlobalValueAllowlist - compiled regexps for placeholder and template patterns

Connects to:
  rules/builtin.go - calls Register() to load all built-in rules
  engine/detector.go - calls MatchKeywords(), IsDisabled(), and Allowlist()
  engine/filter.go - reads GlobalPathAllowlist and GlobalValueAllowlist
  source/directory.go - reads GlobalPathAllowlist to skip paths unread
  cli/scan.go - builds the Registry that the scan and git commands run with
  cli/config.go - constructs a Registry to list available rules
*/

package rules

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

var EntropyRule = &types.Rule{
	ID:          "high-entropy-string",
	Description: "High Entropy String",
	Severity:    types.SeverityMedium,
	SecretType:  types.SecretTypeGenericHighEntropy,
}

type Registry struct {
	rules     map[string]*types.Rule
	disabled  map[string]bool
	allowlist types.Allowlist
}

func NewRegistry() *Registry {
	return &Registry{
		rules:    make(map[string]*types.Rule),
		disabled: make(map[string]bool),
	}
}

func (r *Registry) Register(rule *types.Rule) {
	if _, exists := r.rules[rule.ID]; exists {
		panic(fmt.Sprintf(
			"duplicate rule ID: %s", rule.ID,
		))
	}
	r.rules[rule.ID] = rule
}

func (r *Registry) Get(
	id string,
) (*types.Rule, bool) {
	rule, ok := r.rules[id]
	if !ok || r.disabled[id] {
		return nil, false
	}
	return rule, true
}

func (r *Registry) All() []*types.Rule {
	result := make([]*types.Rule, 0, len(r.rules))
	for _, rule := range r.rules {
		if !r.disabled[rule.ID] {
			result = append(result, rule)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})
	return result
}

func (r *Registry) Has(id string) bool {
	_, registered := r.rules[id]
	return registered || id == EntropyRule.ID
}

func (r *Registry) Disable(ids ...string) {
	for _, id := range ids {
		r.disabled[id] = true
	}
}

func (r *Registry) EnableOnly(ids ...string) {
	for id := range r.rules {
		r.disabled[id] = !slices.Contains(ids, id)
	}
	r.disabled[EntropyRule.ID] = !slices.Contains(ids, EntropyRule.ID)
}

func (r *Registry) IsDisabled(id string) bool {
	return r.disabled[id]
}

func (r *Registry) SetAllowlist(allowlist types.Allowlist) {
	r.allowlist = allowlist
}

func (r *Registry) Allowlist() types.Allowlist {
	return r.allowlist
}

func (r *Registry) MatchKeywords(
	content string,
) []*types.Rule {
	lower := strings.ToLower(content)
	var matched []*types.Rule

	for _, rule := range r.rules {
		if r.disabled[rule.ID] {
			continue
		}
		for _, kw := range rule.Keywords {
			if strings.Contains(lower, strings.ToLower(kw)) {
				matched = append(matched, rule)
				break
			}
		}
	}
	return matched
}

func (r *Registry) Len() int {
	count := 0
	for id := range r.rules {
		if !r.disabled[id] {
			count++
		}
	}
	return count
}

func (r *Registry) Replace(rule *types.Rule) {
	r.rules[rule.ID] = rule
}

var GlobalPathAllowlist = []*regexp.Regexp{
	regexp.MustCompile(
		`go\.(?:mod|sum|work(?:\.sum)?)$`,
	),
	regexp.MustCompile(
		`(?:^|/)(?:package-lock\.json|pnpm-lock\.yaml|` +
			`yarn\.lock|npm-shrinkwrap\.json|deno\.lock|` +
			`bun\.lockb?|Cargo\.lock|composer\.lock|` +
			`Gemfile\.lock|poetry\.lock|Pipfile\.lock|` +
			`uv\.lock|pdm\.lock|pixi\.lock|conda-lock\.yml|` +
			`pylock(?:\.[^/]+)?\.toml|mix\.lock|rebar\.lock|` +
			`pubspec\.lock|Podfile\.lock|Package\.resolved|` +
			`flake\.lock|shard\.lock|stack\.yaml\.lock|` +
			`packages\.lock\.json|gradle\.lockfile|` +
			`\.terraform\.lock\.hcl|MODULE\.bazel\.lock)$`,
	),
	regexp.MustCompile(`(?:^|/)node_modules/`),
	regexp.MustCompile(`(?:^|/)vendor/`),
	regexp.MustCompile(`(?:^|/)\.git/`),
	regexp.MustCompile(`(?:^|/)\.svn/`),
	regexp.MustCompile(`(?:^|/)\.hg/`),
	regexp.MustCompile(
		`(?:^|/)(?:__pycache__|\.venv|venv|\.tox|` +
			`\.mypy_cache|\.pytest_cache|\.ruff_cache|` +
			`\.eggs|.*\.egg-info)/`,
	),
	regexp.MustCompile(
		`(?:^|/)(?:\.next|\.nuxt|\.svelte-kit|` +
			`\.terraform|\.gradle|\.mvn|\.bundle|` +
			`Pods|coverage|\.nyc_output)/`,
	),
	regexp.MustCompile(
		`(?:^|/)(?:target|build|dist|out)/`,
	),
	regexp.MustCompile(
		`\.min\.(?:js|css)(?:\.map)?$`,
	),
	regexp.MustCompile(
		`\.(?:png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot|otf|` +
			`mp[34]|avi|mkv|mov|zip|tar|gz|rar|7z|pdf|exe|` +
			`dll|so|dylib)$`,
	),
	regexp.MustCompile(`dist-info/`),
}

var GlobalValueAllowlist = []*regexp.Regexp{
	regexp.MustCompile(
		`(?i)^(?:example|test|dummy|fake|placeholder|` +
			`sample|your[-_]?(?:api[-_]?key|token|` +
			`secret|password))`,
	),
	regexp.MustCompile(`^x{4,}$`),
	regexp.MustCompile(`^\*{4,}$`),
	regexp.MustCompile(`^\$\{.+\}$`),
	regexp.MustCompile(`^\{\{.+\}\}$`),
	regexp.MustCompile(`^0{8,}$`),
	regexp.MustCompile(
		`^(?:1{8,}|2{8,}|3{8,}|4{8,}|5{8,}|6{8,}|7{8,}|8{8,}|9{8,})$`,
	),
	regexp.MustCompile(
		`(?i)^(?:none|null|nil|undefined|true|false|` +
			`TODO|FIXME|CHANGEME|INSERT|REPLACE|` +
			`REDACTED|N/A|TBD|REMOVED|MASKED|` +
			`changeit|s3cr3t|p@ssw0rd|admin123)$`,
	),
	regexp.MustCompile(
		`(?i)^(?:dGVzdA==|cGFzc3dvcmQ=|YWRtaW4=)$`,
	),
	regexp.MustCompile(
		`(?i)^(?:PUT_YOUR_|ENTER_YOUR_|ADD_YOUR_)`,
	),
}

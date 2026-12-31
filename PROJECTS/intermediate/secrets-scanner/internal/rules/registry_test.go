/*
©AngelaMos | 2026
registry_test.go

Tests for rules/registry.go

Tests:
  Register and Get round-trip
  Get on missing ID returns false
  Duplicate registration panics
  All() returns rules sorted alphabetically by ID
  Disable removes rule from Get and All, and reduces Len
  EnableOnly leaves only the named rules, and treats the entropy scan as one
  Has knows registered rules and the entropy scan, disabled or not
  MatchKeywords returns only enabled rules with matching keywords, case-insensitively
  MatchKeywords skips disabled rules even when the keyword matches
  MatchKeywords returns rules in the order of their IDs, last resorts at the end
  Replace overwrites an existing rule by ID
  GlobalPathAllowlist allowlists go.sum, node_modules, vendor, .git, dist, media,
    but no archives, documents, databases, programs, or minified files, and not
    the settings that Terraform, Bundler, Gradle, and Maven keep next to what they
    download
  GlobalValueAllowlist allowlists placeholder patterns and validation rules, and
    blocks real secret values
*/

package rules

import (
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

func testRule(id string, keywords []string) *types.Rule {
	return &types.Rule{
		ID:       id,
		Keywords: keywords,
		Pattern:  regexp.MustCompile(`test`),
		Severity: types.SeverityHigh,
	}
}

func TestRegistryRegisterAndGet(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	rule := testRule("test-rule", []string{"test"})
	reg.Register(rule)

	got, ok := reg.Get("test-rule")
	require.True(t, ok)
	assert.Equal(t, "test-rule", got.ID)
}

func TestRegistryGetMissing(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	_, ok := reg.Get("nonexistent")
	assert.False(t, ok)
}

func TestRegistryDuplicatePanics(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	rule := testRule("dup", []string{"test"})
	reg.Register(rule)

	assert.Panics(t, func() {
		reg.Register(testRule("dup", []string{"test"}))
	})
}

func TestRegistryAll(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(testRule("b-rule", []string{"b"}))
	reg.Register(testRule("a-rule", []string{"a"}))
	reg.Register(testRule("c-rule", []string{"c"}))

	all := reg.All()
	require.Len(t, all, 3)
	assert.Equal(t, "a-rule", all[0].ID)
	assert.Equal(t, "b-rule", all[1].ID)
	assert.Equal(t, "c-rule", all[2].ID)
}

func TestRegistryDisable(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(testRule("keep", []string{"a"}))
	reg.Register(testRule("drop", []string{"b"}))

	reg.Disable("drop")

	_, ok := reg.Get("drop")
	assert.False(t, ok)

	all := reg.All()
	require.Len(t, all, 1)
	assert.Equal(t, "keep", all[0].ID)
}

func TestRegistryEnableOnly(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(testRule("keep", []string{"a"}))
	reg.Register(testRule("drop", []string{"a"}))

	reg.EnableOnly("keep")
	assert.False(t, reg.IsDisabled("keep"))
	assert.True(t, reg.IsDisabled("drop"))
	assert.True(t, reg.IsDisabled(EntropyRule.ID))
	assert.Equal(t, 1, reg.Len())
	assert.Len(t, reg.MatchKeywords("a"), 1)

	reg.EnableOnly("drop", EntropyRule.ID)
	assert.True(t, reg.IsDisabled("keep"))
	assert.False(t, reg.IsDisabled("drop"))
	assert.False(t, reg.IsDisabled(EntropyRule.ID))
}

func TestRegistryHas(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(testRule("known", []string{"a"}))
	reg.Disable("known", "unknown")

	assert.True(t, reg.Has("known"))
	assert.True(t, reg.Has(EntropyRule.ID))
	assert.False(t, reg.Has("unknown"))
}

func TestRegistryMatchKeywords(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(
		testRule("aws", []string{"AKIA", "aws"}),
	)
	reg.Register(
		testRule("github", []string{"ghp_"}),
	)
	reg.Register(
		testRule("stripe", []string{"sk_live_"}),
	)

	tests := map[string]struct {
		content  string
		wantIDs  []string
		wantNone bool
	}{
		"matches aws by AKIA prefix": { //nolint:gosec
			content: "found AKIAIOSFODNN7EXAMPLE in config",
			wantIDs: []string{"aws"},
		},
		"matches github token": {
			content: "token = ghp_abc123def456",
			wantIDs: []string{"github"},
		},
		"matches multiple rules": {
			content: "aws key AKIA and ghp_ token here",
			wantIDs: []string{"aws", "github"},
		},
		"case insensitive matching": {
			content: "AWS_ACCESS_KEY with akia prefix",
			wantIDs: []string{"aws"},
		},
		"no matches on unrelated content": {
			content:  "just some normal code here",
			wantNone: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			matched := reg.MatchKeywords(tc.content)
			if tc.wantNone {
				assert.Empty(t, matched)
				return
			}
			ids := make([]string, len(matched))
			for i, r := range matched {
				ids[i] = r.ID
			}
			for _, wantID := range tc.wantIDs {
				assert.Contains(t, ids, wantID)
			}
		})
	}
}

func TestRegistryMatchKeywordsHasOneOrder(t *testing.T) {
	t.Parallel()

	wanted := []string{"a", "c", "e", "g", "b", "d", "f"}
	lastResorts := wanted[4:]
	for _, first := range wanted {
		reg := NewRegistry()
		for _, id := range append([]string{first}, wanted...) {
			if reg.Has(id) {
				continue
			}
			rule := testRule(id, []string{"secret"})
			rule.LastResort = slices.Contains(lastResorts, id)
			reg.Register(rule)
		}
		var order []string
		for _, rule := range reg.MatchKeywords("my secret value") {
			order = append(order, rule.ID)
		}
		assert.Equal(t, wanted, order)
	}
}

func TestRegistryMatchKeywordsSkipsDisabled(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(
		testRule("enabled", []string{"secret"}),
	)
	reg.Register(
		testRule("disabled", []string{"secret"}),
	)
	reg.Disable("disabled")

	matched := reg.MatchKeywords("my secret value")
	require.Len(t, matched, 1)
	assert.Equal(t, "enabled", matched[0].ID)
}

func TestRegistryLen(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(testRule("a", []string{"a"}))
	reg.Register(testRule("b", []string{"b"}))
	assert.Equal(t, 2, reg.Len())

	reg.Disable("a")
	assert.Equal(t, 1, reg.Len())
}

func TestRegistryReplace(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(testRule("r", []string{"old"}))

	newRule := testRule("r", []string{"new"})
	newRule.Description = "replaced"
	reg.Replace(newRule)

	got, ok := reg.Get("r")
	require.True(t, ok)
	assert.Equal(t, "replaced", got.Description)
}

func TestGlobalPathAllowlist(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"go.sum",
		"go.mod",
		"package-lock.json",
		"pnpm-lock.yaml",
		"node_modules/pkg/index.js",
		"vendor/lib/code.go",
		".git/objects/pack/abc",
		"dist/bundle.js",
		"assets/logo.png",
		"assets/PHOTO.JPEG",
		"assets/photo.heic",
		"assets/intro.webm",
		"assets/ring.m4a",
		"Cargo.lock",
		"composer.lock",
		"Gemfile.lock",
		"poetry.lock",
		"Pipfile.lock",
		"uv.lock",
		"backend/uv.lock",
		"pdm.lock",
		"pixi.lock",
		"pylock.toml",
		"pylock.dev.toml",
		"conda-lock.yml",
		"bun.lock",
		"bun.lockb",
		"rebar.lock",
		"shard.lock",
		"stack.yaml.lock",
		"packages.lock.json",
		"gradle.lockfile",
		"Package.resolved",
		"infra/.terraform.lock.hcl",
		"MODULE.bazel.lock",
		".svn/entries",
		".hg/store/data",
		"__pycache__/module.cpython-313.pyc",
		".mypy_cache/3.13/module.meta.json",
		".next/server/pages/index.html",
		".terraform/providers/registry.terraform.io",
		"infra/.terraform/modules/vpc/main.tf",
		".bundle/ruby/3.3.0/gems/rack-3.1.8/lib/rack.rb",
		".gradle/8.5/fileHashes/fileHashes.bin",
		".gradle/caches/modules-2/files-2.1/junit.jar",
		".gradle/android/FakeDependency.jar",
		".gradle/file-system.probe",
		"coverage/lcov-report/index.html",
		"target/debug/build/crate/output",
		"assets/font.otf",
	}

	blocked := []string{
		"src/main.go",
		"config.yaml",
		".env",
		"internal/auth/handler.go",
		"src/lock.go",
		"secrets.lock",
		"pyproject.toml",
		"backup.zip",
		"backup.tar.gz",
		"docs/manual.pdf",
		"data/app.sqlite",
		"tools/setup.exe",
		"src/login.test.js.snap",
		"infra/.terraform/terraform.tfstate",
		".bundle/config",
		".gradle/gradle.properties",
		"home/.gradle/init.d/repositories.gradle",
		".mvn/maven.config",
		".mvn/wrapper/maven-wrapper.properties",
		"static/app.min.js",
		"static/app.min.css",
		"static/app.min.js.map",
	}

	for _, path := range allowed {
		matched := false
		for _, re := range GlobalPathAllowlist {
			if re.MatchString(path) {
				matched = true
				break
			}
		}
		assert.True(t, matched,
			"expected %s to be allowlisted", path)
	}

	for _, path := range blocked {
		matched := false
		for _, re := range GlobalPathAllowlist {
			if re.MatchString(path) {
				matched = true
				break
			}
		}
		assert.False(t, matched,
			"expected %s to NOT be allowlisted", path)
	}
}

func TestGlobalValueAllowlist(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"EXAMPLE_KEY",
		"test_token",
		"your-api-key",
		"placeholder",
		"xxxxxxxxxxxx",
		"****",
		"${SECRET_KEY}",
		"{{api_token}}",
		"CHANGEME",
		"none",
		"undefined",
		"00000000000000000000",
		"1111111111111111",
		"REDACTED",
		"N/A",
		"TBD",
		"REMOVED",
		"MASKED",
		"changeit",
		"PUT_YOUR_KEY_HERE",
		"ENTER_YOUR_TOKEN_HERE",
		"dGVzdA==",
		"cGFzc3dvcmQ=",
		"required|string|min:8|confirmed",
		"min:8|confirmed",
		"nullable|min:8|max:255",
		"required_with:email|same:password_confirmation",
		"min_length[8]|required",
		`\033[0;32mPASS\033[0m`,
		`[\x1b[32mok\x1b[0m]`,
		"\x1b[32mPASS\x1b[0m",
		"--sha256-only", "--region=eu-west-1",
	}

	blocked := []string{
		"--xK9mP2vL5nQ8", "-winter2024",
		`Zk3vQ9\x1b[2Jm2Rt7Yb8`,
		"required!2024",
		"Str1ng|min:x|Zk3vQ9",
		"AKIAIOSFODNN7EXAMPLE",
		"sk_live_4eC39HqLyjWDarjtT1",
		"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZab",
		"xK9mP2vL5nQ8",
		"{xK9mP2vL5nQ8}",
		"<xK9mP2vL5nQ8>",
	}

	for _, val := range allowed {
		matched := false
		for _, re := range GlobalValueAllowlist {
			if re.MatchString(val) {
				matched = true
				break
			}
		}
		assert.True(t, matched,
			"expected %q to be allowlisted", val)
	}

	for _, val := range blocked {
		matched := false
		for _, re := range GlobalValueAllowlist {
			if re.MatchString(val) {
				matched = true
				break
			}
		}
		assert.False(t, matched,
			"expected %q to NOT be allowlisted", val)
	}
}

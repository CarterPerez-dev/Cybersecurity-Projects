/*
©AngelaMos | 2026
github_test.go

Tests for the GitHub recipe

fromBase62 reads a checksum back as a number. The test tries that on a published
token first, so that it cannot share a mistake with github.go.

Tests:
  The section has a comment, the token, the deploy key, owner and repository
  The token is ghp_ and 36 letters and digits, and ends in its checksum
  The deploy key is base64, and the owner and the repository are fixed

Connects to:
  github.go - the code under test
  aws_test.go - has linesByKey()
*/

package recipes_test

import (
	"hash/crc32"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/envfile/recipes"
)

func TestGitHubRecipe_Name(t *testing.T) {
	require.Equal(t, "github", recipes.GitHub{}.Name())
}

func TestGitHubRecipe_GeneratesExpectedKeys(t *testing.T) {
	lines := recipes.GitHub{}.Generate()
	byKey := linesByKey(t, lines)

	for _, key := range []string{
		"GITHUB_TOKEN",
		"GITHUB_DEPLOY_KEY",
		"GITHUB_OWNER",
		"GITHUB_REPO",
	} {
		_, ok := byKey[key]
		require.True(t, ok, "GitHub recipe must emit %s", key)
	}
}

func TestGitHubRecipe_TokenMatchesGhpFormat(t *testing.T) {
	lines := recipes.GitHub{}.Generate()
	byKey := linesByKey(t, lines)
	require.Regexp(
		t,
		`^ghp_[A-Za-z0-9]{36}$`,
		byKey["GITHUB_TOKEN"].Value,
	)
}

func fromBase62(t *testing.T, digits string) int64 {
	t.Helper()
	const order = "0123456789" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
		"abcdefghijklmnopqrstuvwxyz"
	var n int64
	for _, d := range digits {
		value := strings.IndexRune(order, d)
		require.GreaterOrEqual(t, value, 0)
		n = n*int64(len(order)) + int64(value)
	}
	return n
}

func crc32Of(body string) int64 {
	return int64(crc32.ChecksumIEEE([]byte(body)))
}

func TestGitHubRecipe_TokenEndsInItsOwnChecksum(t *testing.T) {
	const (
		publishedBody     = "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ"
		publishedChecksum = "0mLq17"

		bodyStart = len("ghp_")
		bodyEnd   = bodyStart + len(publishedBody)
		samples   = 50
	)
	require.Equal(
		t,
		crc32Of(publishedBody),
		fromBase62(t, publishedChecksum),
		"the check has to agree with a token GitHub issued",
	)

	for range samples {
		byKey := linesByKey(t, recipes.GitHub{}.Generate())
		token := byKey["GITHUB_TOKEN"].Value
		require.Equal(
			t,
			crc32Of(token[bodyStart:bodyEnd]),
			fromBase62(t, token[bodyEnd:]),
			"anyone can check this offline: %s",
			token,
		)
	}
}

func TestGitHubRecipe_DeployKeyIsBase64Like(t *testing.T) {
	lines := recipes.GitHub{}.Generate()
	byKey := linesByKey(t, lines)
	require.Regexp(
		t,
		`^[A-Za-z0-9+/]+={0,2}$`,
		byKey["GITHUB_DEPLOY_KEY"].Value,
	)
}

func TestGitHubRecipe_OwnerAndRepoAreStable(t *testing.T) {
	lines := recipes.GitHub{}.Generate()
	byKey := linesByKey(t, lines)
	require.Equal(t, "acme-corp", byKey["GITHUB_OWNER"].Value)
	require.Equal(t, "internal-platform", byKey["GITHUB_REPO"].Value)
}

func TestGitHubRecipe_HasLeadingComment(t *testing.T) {
	lines := recipes.GitHub{}.Generate()
	require.NotEmpty(t, lines)
	require.NotEmpty(t, lines[0].Comment)
	require.Empty(t, lines[0].Key)
}

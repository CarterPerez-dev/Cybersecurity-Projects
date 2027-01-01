// ©AngelaMos | 2026
// github.go

package recipes

import (
	"hash/crc32"
	"slices"
)

const (
	githubTokenPrefix    = "ghp_"
	githubTokenBodyLen   = 30
	githubChecksumLen    = 6
	githubDeployKeyBytes = 32

	githubOwnerName = "acme-corp"
	githubRepoName  = "internal-platform"
)

type GitHub struct{}

func (GitHub) Name() string { return keyGitHub }

func (GitHub) Generate() []EnvLine {
	body := RandomAlnumMixed(githubTokenBodyLen)
	return []EnvLine{
		{Comment: "GitHub deploy + automation tokens"},
		{
			Key:   "GITHUB_TOKEN",
			Value: githubTokenPrefix + body + githubChecksum(body),
		},
		{
			Key:   "GITHUB_DEPLOY_KEY",
			Value: RandomBase64(githubDeployKeyBytes),
		},
		{
			Key:   "GITHUB_OWNER",
			Value: githubOwnerName,
		},
		{
			Key:   "GITHUB_REPO",
			Value: githubRepoName,
		},
	}
}

func githubChecksum(body string) string {
	const base = uint32(len(alphaMixedAlnum))
	rest := crc32.ChecksumIEEE([]byte(body))
	digits := make([]byte, githubChecksumLen)
	for i := range slices.Backward(digits) {
		digits[i] = alphaMixedAlnum[rest%base]
		rest /= base
	}
	return string(digits)
}

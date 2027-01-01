/*
©AngelaMos | 2026
keygen_test.go

Tests for hive keygen and the files that it writes

Each test runs the real command in an empty directory.

Tests:
  A second run replaces all three keys, and serve generates none of its own
  The keys go where the configuration says, or where --output says

Connects to:
  keygen.go - the code under test
  root.go - newRootCmd() builds the command line
  hostkey.go - LoadOrGenerateHostKeys() loads the keys as serve does
*/

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/sshd"
)

func keygen(t *testing.T, options ...string) {
	t.Helper()

	root := newRootCmd()
	root.SetArgs(append([]string{"keygen"}, options...))
	require.NoError(t, root.Execute())
}

func TestKeygenReplacesTheKeysOfTheSensor(t *testing.T) {
	t.Chdir(t.TempDir())
	path := filepath.Join("keys", "hostkey_ed25519")
	t.Setenv("HIVE_SSH_HOSTKEY_PATH", path)
	generate := func() [][]byte {
		keygen(t)

		var keys [][]byte
		signers, err := sshd.LoadOrGenerateHostKeys(path)
		require.NoError(t, err)
		for _, signer := range signers {
			keys = append(keys, signer.PublicKey().Marshal())
		}
		return keys
	}

	first, second := generate(), generate()
	require.Len(t, first, 3)
	for i := range first {
		assert.NotEqual(t, first[i], second[i])
	}

	files, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, files, 3, "serve must not generate keys of its own")
}

func TestKeygenPrefersTheOptionToTheConfiguration(t *testing.T) {
	for dir, options := range map[string][]string{
		"configured": nil,
		"requested":  {"--output", "requested/hostkey_ed25519"},
	} {
		t.Run(dir, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.WriteFile("hive.yml", []byte(
				"ssh:\n  host_key_path: configured/hostkey_ed25519\n",
			), 0o600))
			keygen(t, append(options, "--config", "hive.yml")...)

			written, err := filepath.Glob("*/hostkey_*")
			require.NoError(t, err)
			assert.Equal(t, []string{
				dir + "/hostkey_ecdsa",
				dir + "/hostkey_ed25519",
				dir + "/hostkey_rsa",
			}, written)
		})
	}
}

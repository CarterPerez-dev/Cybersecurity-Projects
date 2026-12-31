/*
©AngelaMos | 2026
hostkey_test.go

Tests for creating, naming and keeping the SSH host keys

Tests:
  A client that knows only one algorithm can connect, also with the old ssh-rsa
  The keys stay the same, and only a missing one is created again
  The files can be read by their owner only
  A path without _ed25519 at its end gives each key a file of its own as well
  A key that cannot be read is an error that names its file

Connects to:
  hostkey.go - the code under test
  server_test.go - startSSHWith() runs the honeypot with the keys
  service.go (testkit) - Dial() opens the connection
*/

package sshd

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/CarterPerez-dev/hive/internal/testkit"
)

func fingerprints(keys []ssh.Signer) []string {
	var found []string
	for _, key := range keys {
		found = append(found, ssh.FingerprintSHA256(key.PublicKey()))
	}
	return found
}

func TestHostKeysSuitOldAndNewClients(t *testing.T) {
	keys, err := LoadOrGenerateHostKeys(
		filepath.Join(t.TempDir(), "hostkey_ed25519"),
	)
	require.NoError(t, err)
	s := startSSHWith(t, keys)

	for algorithm, keyType := range map[string]string{
		ssh.KeyAlgoED25519:   ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256:  ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoRSASHA512: ssh.KeyAlgoRSA,
		ssh.KeyAlgoRSASHA256: ssh.KeyAlgoRSA,
		ssh.KeyAlgoRSA:       ssh.KeyAlgoRSA,
	} {
		t.Run(algorithm, func(t *testing.T) {
			var offered ssh.PublicKey
			conn, _, _, err := ssh.NewClientConn(
				testkit.Dial(t, s.addr), s.addr, &ssh.ClientConfig{
					Auth:              []ssh.AuthMethod{ssh.Password("x")},
					HostKeyAlgorithms: []string{algorithm},
					HostKeyCallback: func(
						_ string, _ net.Addr, key ssh.PublicKey,
					) error {
						offered = key
						return nil
					},
				},
			)
			require.NoError(t, err)
			require.NoError(t, conn.Close())
			assert.Equal(t, keyType, offered.Type())
		})
	}
}

func TestHostKeysStayTheSame(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, "hostkey_ed25519")
	first, err := LoadOrGenerateHostKeys(path)
	require.NoError(t, err)

	names := []string{"hostkey_ecdsa", "hostkey_ed25519", "hostkey_rsa"}
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, len(names))
	for i, file := range files {
		assert.Equal(t, names[i], file.Name())
		info, err := file.Info()
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode())
	}

	second, err := LoadOrGenerateHostKeys(path)
	require.NoError(t, err)
	assert.Equal(t, fingerprints(first), fingerprints(second))

	require.NoError(t, os.Remove(filepath.Join(dir, "hostkey_ecdsa")))
	third, err := LoadOrGenerateHostKeys(path)
	require.NoError(t, err)
	kept := 0
	for i, fingerprint := range fingerprints(third) {
		if fingerprint == fingerprints(first)[i] {
			kept++
		}
	}
	assert.Equal(t, 2, kept, "only the missing key is new")
}

func TestHostKeyFilesOfOtherNamesDoNotCollide(t *testing.T) {
	assert.Equal(t,
		"/keys/sensor-a_rsa", hostKeyFile("/keys/sensor-a", "rsa"),
	)
	assert.Equal(t,
		"/keys/sensor-a", hostKeyFile("/keys/sensor-a", "ed25519"),
	)
}

func TestBrokenHostKeyIsNamed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hostkey_ed25519")
	require.NoError(t, os.WriteFile(path, []byte("garbage"), 0o600))

	_, err := LoadOrGenerateHostKeys(path)
	require.ErrorContains(t, err, path)
}

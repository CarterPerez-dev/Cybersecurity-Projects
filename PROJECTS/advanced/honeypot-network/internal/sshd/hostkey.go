/*
©AngelaMos | 2026
hostkey.go

SSH host key generation and persistence

Keeps an RSA, an ECDSA, and an Ed25519 key, as OpenSSH does. Old bots
know only the first two kinds, and without them they hang up before
they try a password. The keys are stored on disk, so that returning
attackers see the same server identity after a restart.

The configured path is that of the Ed25519 key. The files of the other
two are next to it and named after it, so that two sensors can keep
their keys in one directory.
*/

package sshd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	rsaKeyBits   = 3072
	keyEd25519   = "ed25519"
	keySeparator = "_"
)

type hostKeyKind struct {
	name     string
	generate func() (crypto.Signer, error)
}

var hostKeyKinds = []hostKeyKind{
	{"rsa", func() (crypto.Signer, error) {
		return rsa.GenerateKey(rand.Reader, rsaKeyBits)
	}},
	{"ecdsa", func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}},
	{keyEd25519, func() (crypto.Signer, error) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}},
}

func LoadOrGenerateHostKeys(path string) ([]ssh.Signer, error) {
	keys := make([]ssh.Signer, 0, len(hostKeyKinds))
	for _, kind := range hostKeyKinds {
		file := hostKeyFile(path, kind.name)
		key, err := loadHostKey(file)
		if errors.Is(err, fs.ErrNotExist) {
			key, err = kind.create(file)
		}
		if err != nil {
			return nil, fmt.Errorf("host key %s: %w", file, err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func GenerateHostKeys(path string) ([]string, error) {
	files := make([]string, 0, len(hostKeyKinds))
	for _, kind := range hostKeyKinds {
		file := hostKeyFile(path, kind.name)
		if _, err := kind.create(file); err != nil {
			return nil, fmt.Errorf("host key %s: %w", file, err)
		}
		files = append(files, file)
	}
	return files, nil
}

func hostKeyFile(path, kind string) string {
	if kind == keyEd25519 {
		return path
	}
	base := strings.TrimSuffix(path, keySeparator+keyEd25519)
	return base + keySeparator + kind
}

func loadHostKey(file string) (ssh.Signer, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

func (k hostKeyKind) create(file string) (ssh.Signer, error) {
	key, err := k.generate()
	if err != nil {
		return nil, err
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	block := pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: der},
	)
	if err := os.WriteFile(file, block, 0o600); err != nil {
		return nil, err
	}

	return ssh.NewSignerFromSigner(key)
}

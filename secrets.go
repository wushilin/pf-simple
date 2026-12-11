package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Listener secrets (a relay target's word and client token) are kept in the
// config file encrypted, as "enc:v1:" and the base64 of a nonce and the
// AES-256-GCM sealed value. The key is a file of its own next to the config
// file, readable by its owner only, made on first use.
//
// pf-simple must give the secrets back to connect, so the key is on the same
// machine: this keeps them out of a config file that is copied, backed up
// or shown without its key, not from whoever can read both.

const secretPrefix = "enc:v1:"

// secretAAD binds a sealed value to its use, so it cannot be moved to
// another field that some later version encrypts with the same key.
const secretAAD = "pf-simple listener secret"

type secretBox struct {
	path string // "" without a config file: nothing can be sealed

	mu  sync.Mutex
	key []byte
}

// secrets is the process's box; loadConfig points it at the config file's
// key. Without a config file there is nothing to save secrets into.
var secrets = &secretBox{}

// secretKeyPath is where the key of a config file's secrets lives.
func secretKeyPath(configPath string) string {
	if configPath == "" {
		return ""
	}
	return strings.TrimSuffix(configPath, filepath.Ext(configPath)) + ".key"
}

func isSealed(s string) bool { return strings.HasPrefix(s, secretPrefix) }

// loadKey reads the key, and makes it when create is set and there is none.
func (b *secretBox) loadKey(create bool) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key != nil {
		return b.key, nil
	}
	if b.path == "" {
		return nil, errors.New("encrypted secrets need a config file (-c), next to which their key is kept")
	}
	raw, err := os.ReadFile(b.path)
	switch {
	case err == nil:
		key, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if derr != nil || len(key) != 32 {
			return nil, fmt.Errorf("the secret key %s is damaged: it must hold 32 bytes in base64", b.path)
		}
		b.key = key
		return key, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("read the secret key: %w", err)
	case !create:
		return nil, fmt.Errorf("the secret key %s is missing, so the encrypted secrets in the config file cannot be read; restore it, or write the secrets again in plain text (they are encrypted again on the next save)", b.path)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// O_EXCL: never replace a key that appeared meanwhile, which would make
	// what it sealed unreadable.
	f, err := os.OpenFile(b.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create the secret key: %w", err)
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(b.path)
		return nil, fmt.Errorf("create the secret key: %w", err)
	}
	b.key = key
	return key, nil
}

func gcmOf(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal encrypts a secret; an empty one stays empty, and one already sealed
// is kept as it is.
func (b *secretBox) seal(plain string) (string, error) {
	if plain == "" || isSealed(plain) {
		return plain, nil
	}
	key, err := b.loadKey(true)
	if err != nil {
		return "", err
	}
	aead, err := gcmOf(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := aead.Seal(nonce, nonce, []byte(plain), []byte(secretAAD))
	return secretPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// open returns a secret as it was given: a sealed one decrypted, any other
// as it is (written by hand in plain text).
func (b *secretBox) open(s string) (string, error) {
	if !isSealed(s) {
		return s, nil
	}
	raw, err := base64.StdEncoding.DecodeString(s[len(secretPrefix):])
	if err != nil {
		return "", errors.New("an encrypted secret is damaged (not base64)")
	}
	key, err := b.loadKey(false)
	if err != nil {
		return "", err
	}
	aead, err := gcmOf(key)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize() {
		return "", errors.New("an encrypted secret is damaged (too short)")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(secretAAD))
	if err != nil {
		return "", fmt.Errorf("an encrypted secret does not open with the key in %s: it was sealed with another key", b.path)
	}
	return string(plain), nil
}

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
)

// Experimental local storage envelope, not a wire format. A separate uniformly
// random 32-byte storage key is required. Never use a password as this key.
const storageHeader = "EVA-GALAXY PRIVATE STORAGE v1\n"
const StorageKeySize = 32

// GenerateStorageKey creates a separate, exclusive raw storage key file.
func GenerateStorageKey(path string) error {
	var key [StorageKeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	defer clear(key[:])
	f, err := reserveIdentityFile(path, 0600)
	if err != nil {
		return err
	}
	if err := errors.Join(writeIdentityFile(f, key[:]), f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

func readStorageKey(path string) ([]byte, error) {
	f, err := openIdentityFile(path, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, StorageKeySize+1))
	if err != nil || len(b) != StorageKeySize {
		clear(b)
		return nil, errors.New("evagalaxy: expected a generated 32-byte storage key")
	}
	return b, nil
}

func storageAEAD(path string) (cipher.AEAD, error) {
	key, err := readStorageKey(path)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SaveProtectedNew writes an authenticated encrypted private identity and the
// unchanged public identity. Store the unlock key separately in a protected
// location. This does not isolate keys in a running process.
func (i *Identity) SaveProtectedNew(privPath, pubPath, storageKeyPath string) error {
	a, err := storageAEAD(storageKeyPath)
	if err != nil {
		return err
	}
	priv, pub, err := i.identityPEM()
	if err != nil {
		return err
	}
	defer clear(priv)
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := append([]byte(storageHeader), nonce...)
	out = a.Seal(out, nonce, priv, []byte(storageHeader))
	return saveIdentityPair(privPath, pubPath, out, pub)
}

// LoadProtectedIdentity accepts only the versioned encrypted envelope. It
// never falls back to plaintext. The key and decrypted identity still exist
// in process memory; clearing temporary slices is best effort only.
func LoadProtectedIdentity(path, storageKeyPath string) (*Identity, error) {
	f, err := openIdentityFile(path, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 8192
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit || !bytes.HasPrefix(b, []byte(storageHeader)) {
		return nil, errors.New("evagalaxy: invalid protected identity format")
	}
	a, err := storageAEAD(storageKeyPath)
	if err != nil {
		return nil, err
	}
	b = b[len(storageHeader):]
	if len(b) < a.NonceSize()+a.Overhead() {
		return nil, errors.New("evagalaxy: invalid protected identity length")
	}
	plain, err := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(storageHeader))
	if err != nil {
		return nil, errors.New("evagalaxy: protected identity authentication failed")
	}
	defer clear(plain)
	blk, pq, err := parseIdentityPEM(bytes.NewReader(plain), "PRIVATE KEY", pemPQSeed)
	if err != nil {
		return nil, err
	}
	return identityFromBlocks(blk, pq)
}

func CheckProtectedIdentityPair(privatePath, publicPath, storageKeyPath string) (IdentityInfo, error) {
	id, err := LoadProtectedIdentity(privatePath, storageKeyPath)
	if err != nil {
		return IdentityInfo{}, err
	}
	return checkLoadedIdentity(id, publicPath)
}

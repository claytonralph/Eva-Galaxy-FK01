// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// SaveNew provisions a new PEM pair without replacing either existing path.
// Use a trusted directory. A crash can leave a partial pair; this is not a
// transactional two-file store, key rotation protocol or secure erasure.
func (i *Identity) SaveNew(privPath, pubPath string) error {
	priv, pub, err := i.identityPEM()
	if err != nil {
		return err
	}
	defer clear(priv)
	return saveIdentityPair(privPath, pubPath, priv, pub)
}

func saveIdentityPair(privPath, pubPath string, priv, pub []byte) error {
	// Reserve both paths before writing key material. Existing files are
	// never opened for writing, including when both paths are identical.
	privateFile, err := reserveIdentityFile(privPath, 0600)
	if err != nil {
		return err
	}
	publicFile, err := reserveIdentityFile(pubPath, 0644)
	if err != nil {
		return errors.Join(err, privateFile.Close(), os.Remove(privPath))
	}
	writeErr := func() error {
		if err := writeIdentityFile(privateFile, priv); err != nil {
			return err
		}
		return writeIdentityFile(publicFile, pub)
	}()
	if err := errors.Join(writeErr, privateFile.Close(), publicFile.Close()); err != nil {
		return errors.Join(err, os.Remove(privPath), os.Remove(pubPath))
	}
	return nil
}

func reserveIdentityFile(path string, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, fmt.Errorf("provision %s: %w", path, err)
	}
	return f, nil
}

func writeIdentityFile(f *os.File, data []byte) error {
	n, err := f.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return f.Sync()
}

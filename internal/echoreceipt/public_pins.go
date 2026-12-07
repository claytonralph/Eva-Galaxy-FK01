//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package echoreceipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
)

// ReadPublicPin reads exactly the public composite PEM pair produced by keygen.
// It never loads a private identity or establishes trust in the supplied file.
func ReadPublicPin(role, path string) (Pin, error) {
	if role != "client" && role != "server" {
		return Pin{}, fmt.Errorf("invalid public pin role")
	}
	f, err := os.Open(path)
	if err != nil {
		return Pin{}, err
	}
	defer f.Close()
	const limit = 8192
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return Pin{}, err
	}
	if len(b) > limit {
		return Pin{}, fmt.Errorf("public pin exceeds size limit")
	}
	ed, rest := pem.Decode(b)
	pq, tail := pem.Decode(rest)
	if ed == nil || pq == nil || ed.Type != "PUBLIC KEY" || pq.Type != "EVA-GALAXY ML-DSA-65 PUBLIC KEY" || len(tail) != 0 || len(ed.Headers) != 0 || len(pq.Headers) != 0 {
		return Pin{}, fmt.Errorf("expected exactly two public identity blocks")
	}
	canonical := append(pem.EncodeToMemory(ed), pem.EncodeToMemory(pq)...)
	if !bytes.Equal(b, canonical) {
		return Pin{}, fmt.Errorf("noncanonical public identity PEM")
	}
	key, err := x509.ParsePKIXPublicKey(ed.Bytes)
	if err != nil {
		return Pin{}, err
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Pin{}, fmt.Errorf("expected Ed25519 public key")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pq.Bytes); err != nil {
		return Pin{}, fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
	}
	return Pin{Role: role, Ed: pub, PQ: pq.Bytes}, nil
}

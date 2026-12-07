// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import "crypto/ed25519"

// Ed25519Identity implements the classical Ed25519 identity signature for
// the core Signer interface. Ed25519 alone is not post-quantum secure.
// The evagalaxy transport implements ML-DSA-65 through Go 1.27 and supports
// composite ML-DSA-65 and Ed25519 signatures for its applicable profiles.
type Ed25519Identity struct{ priv ed25519.PrivateKey }

// NewEd25519Identity generates a long-term identity key pair.
func NewEd25519Identity() (*Ed25519Identity, Ed25519Verifier, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	return &Ed25519Identity{priv: priv}, Ed25519Verifier(pub), nil
}

// Ed25519IdentityFromKey wraps an existing private key (for example one
// loaded from a key file).
func Ed25519IdentityFromKey(priv ed25519.PrivateKey) *Ed25519Identity {
	return &Ed25519Identity{priv: priv}
}

func (i *Ed25519Identity) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(i.priv, msg), nil }

// Ed25519Verifier verifies a peer's identity signatures.
type Ed25519Verifier ed25519.PublicKey

func (v Ed25519Verifier) Verify(msg, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(v), msg, sig)
}

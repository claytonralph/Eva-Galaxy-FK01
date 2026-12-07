// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import "crypto/ed25519"

// Ed25519Identity is a STAND-IN for the intended ML-DSA-65 (FIPS 204)
// identity signature. Go 1.24's standard library has no ML-DSA, and this
// prototype uses only the standard library. Production FK-1 requires
// ML-DSA-65, or a hybrid Ed25519+ML-DSA-65 signature to match Chimera's
// hybrid policy. Swap it in behind the Signer/Verifier interfaces; the
// protocol logic does not change, only the signature size (~3.3 KB per turn
// message instead of 64 bytes).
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

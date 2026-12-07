// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import "github.com/claytonralph/Eva-Galaxy-FK01/fk1"

// pqScheme is the optional post-quantum signature used for FK-1 turns,
// combined with Ed25519 as an AND-composite (both must verify). It is set by
// mldsa_go127.go when the binary is built with Go 1.27+ (crypto/mldsa);
// otherwise it is nil and PQ identities are unavailable.
type pqScheme struct {
	name     string                                        // ALPN suffix, e.g. "mldsa65"
	generate func() (seed []byte, err error)               // new private seed
	signer   func(seed []byte) (fk1.Signer, []byte, error) // signer + public key
	verifier func(pub []byte) (fk1.Verifier, error)
}

var pqImpl *pqScheme

// pqContext is the ML-DSA context string (FIPS 204 domain separation) and
// the composite label for FK-1 turn signatures.
const pqContext = "Eva-Galaxy/0.2 FK1 turn"

// PQAvailable reports whether this binary can use post-quantum (ML-DSA-65 +
// Ed25519 composite) turn signatures. It is true only when built with Go 1.27+.
func PQAvailable() bool { return pqImpl != nil }

// PQScheme names the post-quantum signature compiled in ("" if none).
func PQScheme() string {
	if pqImpl == nil {
		return ""
	}
	return pqImpl.name
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

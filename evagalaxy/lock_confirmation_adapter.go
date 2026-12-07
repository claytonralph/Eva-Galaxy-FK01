// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"crypto/ed25519"
	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// SignConfirmation connects the FK-1 typed request to the bounded child.
// TURN and opening identity operations are not moved by this adapter.
func (c *LockSignerClient) SignConfirmation(r fk1.LockConfirmation) ([]byte, error) {
	return c.SignLock(context.Background(), LockRequest(r))
}

// ConfirmationVerifier copies the peer pins before constructing the callback.
// The caller must authenticate those pins and use the same identity for TURN.
func ConfirmationVerifier(ed ed25519.PublicKey, pq []byte) func(fk1.LockConfirmation, []byte) bool {
	ed = append(ed25519.PublicKey(nil), ed...)
	pq = append([]byte(nil), pq...)
	return func(r fk1.LockConfirmation, sig []byte) bool { return VerifyLockSignature(ed, pq, LockRequest(r), sig) }
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

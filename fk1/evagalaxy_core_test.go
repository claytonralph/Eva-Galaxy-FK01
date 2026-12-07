// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// Eva-Galaxy v0.1 additions to the FK-1 test suite.

// TestHybridBindsBothSharedSecrets pins the contribution of each hybrid half to
// the key schedule. Before v0.1 no test could see the X25519 half disappear
// (mutant M9 survived in Notes 14-17); this test kills M9 and M22.
func TestHybridBindsBothSharedSecrets(t *testing.T) {
	for _, suite := range []KDFSuite{KDFSHA3_256, KDFSHA256} {
		mk := func() *Session {
			s, err := NewSession(Config{Role: Client, SessionID: []byte("sid-hybrid"), Secret: bytes.Repeat([]byte{7}, 32), KDF: suite})
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		ssK := bytes.Repeat([]byte{1}, 32)
		ssX := bytes.Repeat([]byte{2}, 32)
		ssX2 := bytes.Repeat([]byte{3}, 32)
		ssK2 := bytes.Repeat([]byte{4}, 32)
		pub := []byte("public")
		base := mk().deriveEpoch(0, ssK, ssX, pub, pub, pub, pub)
		chX := mk().deriveEpoch(0, ssK, ssX2, pub, pub, pub, pub)
		chK := mk().deriveEpoch(0, ssK2, ssX, pub, pub, pub, pub)
		if bytes.Equal(base.send, chX.send) || bytes.Equal(base.lock, chX.lock) {
			t.Fatalf("suite %d: changing the X25519 secret did not change the epoch keys", suite)
		}
		if bytes.Equal(base.send, chK.send) || bytes.Equal(base.lock, chK.lock) {
			t.Fatalf("suite %d: changing the ML-KEM secret did not change the epoch keys", suite)
		}
		again := mk().deriveEpoch(0, ssK, ssX, pub, pub, pub, pub)
		if !bytes.Equal(base.send, again.send) {
			t.Fatalf("suite %d: derivation not deterministic", suite)
		}
	}
}

// TestLC6Enforced: TurnInterval + LockTimeout must be below MaxUnconfirmedAge.
func TestLC6Enforced(t *testing.T) {
	cfg := Config{Role: Client, SessionID: []byte("sid"), Secret: bytes.Repeat([]byte{9}, 32),
		TurnInterval: 10 * time.Second, LockTimeout: 5 * time.Second, MaxUnconfirmedAge: 15 * time.Second}
	if _, err := NewSession(cfg); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("LC-6 violation accepted: err=%v", err)
	}
	cfg.LockTimeout = 4 * time.Second
	if _, err := NewSession(cfg); err != nil {
		t.Fatalf("valid LC-6 configuration rejected: %v", err)
	}
}

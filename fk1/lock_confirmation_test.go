// SPDX-License-Identifier: Apache-2.0
package fk1

import (
	"bytes"
	"errors"
	"testing"
)

func TestLockSOrdinaryTurns(t *testing.T) {
	for _, dual := range []bool{true} {
		a, av, err := NewEd25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		b, bv, err := NewEd25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		body := func(r LockConfirmation) []byte {
			return pack([]byte("FK1 slock"), []byte{byte(r.Role)}, r.Session[:], u64(r.Epoch), r.Transcript[:])
		}
		build := func(role Role, id Signer, peer Verifier) *Session {
			s, err := NewSession(Config{Role: role, SessionID: bytes.Repeat([]byte{7}, 32), Secret: bytes.Repeat([]byte{9}, 32), DualKEM: dual, Identity: id, PeerIdentity: peer, LockSign: func(r LockConfirmation) ([]byte, error) { return id.Sign(body(r)) }, LockVerify: func(r LockConfirmation, sig []byte) bool { return peer.Verify(body(r), sig) }})
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		c, s := build(Client, a, bv), build(Server, b, av)
		for e := uint64(0); e < 20; e++ {
			if c.WireVersion() != 3 || s.WireVersion() != 3 {
				t.Fatal("wrong version")
			}
			for _, p := range [][2]*Session{{c, s}, {s, c}} {
				rec, err := p[0].Seal([]byte("ordinary sample"))
				if err != nil {
					t.Fatal(err)
				}
				d, _, err := p[1].OpenDelivery(rec)
				if err != nil || d == nil || string(d.Data) != "ordinary sample" || p[1].IsConfirmed(d.Epoch) {
					t.Fatal("unexpected initial delivery", err)
				}
			}
			if e%2 == 0 {
				turn(t, c, s)
			} else {
				turn(t, s, c)
			}
			if c.AuthenticatedEpochs() != e+1 || s.AuthenticatedEpochs() != e+1 || !c.IsConfirmed(e) || !s.IsConfirmed(e) {
				t.Fatal("confirmation did not advance")
			}
		}
	}
}
func TestLockSRequiresExplicitConfiguration(t *testing.T) {
	cfg := Config{Role: Client, Secret: make([]byte, 32), SessionID: make([]byte, 32)}
	s, err := NewSession(cfg)
	if err != nil || s.WireVersion() != Version || s.AuthenticatedEpochs() != 0 {
		t.Fatal("legacy mode", err)
	}
	cfg.LockSign = func(LockConfirmation) ([]byte, error) { return nil, ErrLocalLockSigner }
	if _, err := NewSession(cfg); !errors.Is(err, ErrBadConfig) {
		t.Fatal("partial callbacks", err)
	}
	id, peer, err := NewEd25519Identity()
	if err != nil { t.Fatal(err) }
	cfg.Identity, cfg.PeerIdentity = id, peer
	cfg.LockVerify = func(LockConfirmation, []byte) bool { return true }
	if _, err := NewSession(cfg); !errors.Is(err, ErrBadConfig) {
		t.Fatal("E-C2: signed single-KEM configuration accepted", err)
	}
	cfg.DualKEM = true
	if _, err := NewSession(cfg); err != nil { t.Fatal("dual-KEM configuration rejected", err) }
}

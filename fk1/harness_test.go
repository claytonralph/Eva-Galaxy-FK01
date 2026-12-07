// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding"
	"hash"
	"testing"
)

// steal simulates a full compromise of an endpoint's session memory at this
// instant: every chain key, root key, transcript and pending ephemeral
// secret. Long-term identity signing keys are assumed to live outside the
// session (e.g. in an HSM), so the attacker gets its own, wrong, signer.
func (s *Session) steal(attackerKey Signer) *Session {
	c := *s
	c.sid = append([]byte(nil), s.sid...)
	c.rk = append([]byte(nil), s.rk...)
	c.sendCK = append([]byte(nil), s.sendCK...)
	c.recvCK = append([]byte(nil), s.recvCK...)
	c.hSend, c.hRecv = cloneHash(s.hSend), cloneHash(s.hRecv)
	if s.signer != nil {
		c.signer = attackerKey
	}
	if s.turn != nil {
		t := *s.turn
		t.turnPub = append([]byte(nil), s.turn.turnPub...)
		t.kLock = append([]byte(nil), s.turn.kLock...)
		t.nextRecvCK = append([]byte(nil), s.turn.nextRecvCK...)
		c.turn = &t
	}
	return &c
}

func cloneHash(h hash.Hash) hash.Hash {
	st, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic(err)
	}
	var c hash.Hash
	switch h.(type) {
	case *sha3.SHA3:
		c = sha3.New256()
	default:
		c = sha256.New()
	}
	if err := c.(encoding.BinaryUnmarshaler).UnmarshalBinary(st); err != nil {
		panic(err)
	}
	return c
}

type pair struct {
	c, s         *Session
	attackerSign Signer
}

func newPair(t testing.TB, signed bool) *pair { return newPairOpt(t, signed, nil) }

func newPairOpt(t testing.TB, signed bool, opt func(*Config)) *pair {
	t.Helper()
	secret := make([]byte, 32)
	sid := make([]byte, 16)
	rand.Read(secret)
	rand.Read(sid)
	cc := Config{Role: Client, SessionID: sid, Secret: secret}
	sc := Config{Role: Server, SessionID: sid, Secret: secret}
	p := &pair{}
	if signed {
		ci, cv, _ := NewEd25519Identity()
		si, sv, _ := NewEd25519Identity()
		ai, _, _ := NewEd25519Identity()
		cc.Identity, cc.PeerIdentity = ci, sv
		sc.Identity, sc.PeerIdentity = si, cv
		p.attackerSign = ai
	}
	if opt != nil {
		opt(&cc)
		opt(&sc)
	}
	var err error
	if p.c, err = NewSession(cc); err != nil {
		t.Fatal(err)
	}
	if p.s, err = NewSession(sc); err != nil {
		t.Fatal(err)
	}
	return p
}

// deliver feeds records to dst and returns (data received, replies).
func deliver(t testing.TB, dst *Session, recs ...[]byte) (data [][]byte, replies [][]byte) {
	t.Helper()
	for _, r := range recs {
		d, out, err := dst.Open(r)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if d != nil {
			data = append(data, d)
		}
		replies = append(replies, out...)
	}
	return
}

// turn runs a complete honest turn initiated by a, with b responding.
func turn(t testing.TB, a, b *Session) {
	t.Helper()
	r, err := a.StartTurn()
	if err != nil {
		t.Fatal(err)
	}
	_, resp := deliver(t, b, r)
	_, lockA := deliver(t, a, resp...)
	_, lockB := deliver(t, b, lockA...)
	_, rest := deliver(t, a, lockB...)
	if len(rest) != 0 || !a.Confirmed() || !b.Confirmed() {
		t.Fatal("turn did not complete cleanly")
	}
}

func seal(t testing.TB, s *Session, msg string) []byte {
	t.Helper()
	r, err := s.Seal([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func modes() []struct {
	name   string
	signed bool
} {
	return []struct {
		name   string
		signed bool
	}{{"unsigned", false}, {"signed", true}}
}

func snapshot(keys ...[]byte) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = append([]byte(nil), k...)
	}
	return out
}

// attackerDerive reproduces the epoch derivation from a stolen copy of the
// SERVER state taken just before the turn, using every public value of the
// turn and guessing all-zero KEM shared secrets. It returns the keys the
// attacker believes the server will use.
func attackerDerive(t testing.TB, att *Session, turnRec, respRec []byte) epochKeys {
	t.Helper()
	tb, _, ok := openWith(att.recvCK, turnRec)
	if !ok {
		t.Fatal("attacker could not read TURN with stolen keys")
	}
	rb, _, ok := openWith(att.sendCK, respRec)
	if !ok {
		t.Fatal("attacker could not read TURN-RESP with stolen keys")
	}
	tf, err := unpack(tb, 3)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := unpack(rb, 3)
	if err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, 32)
	return att.deriveEpoch(att.sendEpoch, zero, zero, tf[0], tf[1], rf[0], rf[1])
}

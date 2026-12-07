// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"fmt"
	mrand "math/rand"
	"testing"
)

// ---- Functional correctness -------------------------------------------

func TestRoundTripManyEpochs(t *testing.T) {
	for _, m := range modes() {
		t.Run(m.name, func(t *testing.T) {
			p := newPair(t, m.signed)
			rng := mrand.New(mrand.NewSource(13))
			for epoch := 0; epoch < 40; epoch++ {
				for i := 0; i < rng.Intn(6); i++ {
					msg := fmt.Sprintf("c->s e%d m%d", epoch, i)
					got, _ := deliver(t, p.s, seal(t, p.c, msg))
					if string(got[0]) != msg {
						t.Fatalf("got %q want %q", got[0], msg)
					}
					msg = fmt.Sprintf("s->c e%d m%d", epoch, i)
					got, _ = deliver(t, p.c, seal(t, p.s, msg))
					if string(got[0]) != msg {
						t.Fatalf("got %q want %q", got[0], msg)
					}
				}
				if rng.Intn(2) == 0 {
					turn(t, p.c, p.s)
				} else {
					turn(t, p.s, p.c)
				}
			}
			if se, re := p.c.Epochs(); se != 40 || re != 40 {
				t.Fatalf("client epochs %d/%d, want 40", se, re)
			}
		})
	}
}

// Initiator keeps sending old-epoch data while its TURN is in flight; the
// responder must not send data until it has the initiator's lock.
func TestInFlightDataAcrossCutover(t *testing.T) {
	p := newPair(t, true)
	tr, _ := p.c.StartTurn()
	d1 := seal(t, p.c, "late epoch-0 data 1")
	d2 := seal(t, p.c, "late epoch-0 data 2")
	_, resp := deliver(t, p.s, tr)
	if _, err := p.s.Seal([]byte("too early")); !errors.Is(err, ErrAwaitingLock) {
		t.Fatalf("responder sealed under unconfirmed keys: %v", err)
	}
	_, lockC := deliver(t, p.c, resp...)
	if _, err := p.c.Seal([]byte("too early")); !errors.Is(err, ErrAwaitingLock) {
		t.Fatalf("initiator sealed under unconfirmed keys: %v", err)
	}
	got, _ := deliver(t, p.s, d1, d2)
	if len(got) != 2 {
		t.Fatal("in-flight data lost")
	}
	_, lockS := deliver(t, p.s, lockC...)
	deliver(t, p.c, lockS...)
	got, _ = deliver(t, p.s, seal(t, p.c, "epoch-1 data"))
	if string(got[0]) != "epoch-1 data" {
		t.Fatal("epoch-1 delivery failed")
	}
}

func TestSimultaneousTurns(t *testing.T) {
	for i := 0; i < 20; i++ {
		p := newPair(t, true)
		tc, _ := p.c.StartTurn()
		ts, _ := p.s.StartTurn()
		_, outS := deliver(t, p.s, tc)
		_, outC := deliver(t, p.c, ts)
		// exactly one side responds; pump until quiet
		qc, qs := outS, outC // qc: to client, qs: to server
		for len(qc)+len(qs) > 0 {
			var nqc, nqs [][]byte
			if len(qc) > 0 {
				_, r := deliver(t, p.c, qc...)
				nqs = append(nqs, r...)
			}
			if len(qs) > 0 {
				_, r := deliver(t, p.s, qs...)
				nqc = append(nqc, r...)
			}
			qc, qs = nqc, nqs
		}
		if !p.c.Confirmed() || !p.s.Confirmed() {
			t.Fatal("simultaneous turn did not converge")
		}
		ce, _ := p.c.Epochs()
		se, _ := p.s.Epochs()
		if ce != 1 || se != 1 {
			t.Fatalf("epochs %d/%d", ce, se)
		}
		got, _ := deliver(t, p.s, seal(t, p.c, "ok"))
		if string(got[0]) != "ok" {
			t.Fatal("data after simultaneous turn failed")
		}
	}
}

// ---- Security property tests (executable attack scenarios) -------------

// G1 forward secrecy: a full copy of the receiver's state cannot open any
// record it has already processed, in this or any previous epoch.
func TestForwardSecrecy(t *testing.T) {
	p := newPair(t, false)
	var old [][]byte
	for i := 0; i < 5; i++ {
		r := seal(t, p.c, fmt.Sprintf("epoch0 %d", i))
		old = append(old, r)
		deliver(t, p.s, r)
	}
	turn(t, p.c, p.s)
	for i := 0; i < 5; i++ {
		r := seal(t, p.c, fmt.Sprintf("epoch1 %d", i))
		old = append(old, r)
		deliver(t, p.s, r)
	}
	evil := p.s.steal(nil)
	keys := snapshot(evil.recvCK, evil.sendCK, evil.rk) // copies: a failed Open wipes evil's own keys
	for i, rec := range old {
		for _, k := range keys {
			if _, _, ok := openWith(k, rec); ok {
				t.Fatalf("stolen state opened already-processed record %d", i)
			}
		}
		if _, _, err := evil.Open(rec); err == nil {
			t.Fatalf("stolen session accepted old record %d", i)
		}
	}
}

// G2 post-compromise security against a passive attacker: the attacker holds
// a full copy of BOTH endpoints' state, reads everything up to and including
// the turn, but the first turn that starts after the compromise locks it out.
func TestPostCompromiseSecurityPassive(t *testing.T) {
	for _, m := range modes() {
		t.Run(m.name, func(t *testing.T) {
			p := newPair(t, m.signed)
			deliver(t, p.s, seal(t, p.c, "before"))

			evilC, evilS := p.c.steal(p.attackerSign), p.s.steal(p.attackerSign)

			// Sanity: the compromise is real; the attacker reads epoch-0 traffic.
			r := seal(t, p.c, "secret in compromised epoch")
			deliver(t, p.s, r)
			if got, _, err := evilS.Open(r); err != nil || string(got) != "secret in compromised epoch" {
				t.Fatalf("attacker should read compromised epoch: %v", err)
			}

			att := p.s.steal(p.attackerSign)
			// Honest turn; the attacker only observes (its copies process the
			// same records but cannot reproduce the honest key agreement).
			tr, _ := p.c.StartTurn()
			_, resp := deliver(t, p.s, tr)
			_, _, _ = evilS.Open(tr) // attacker reads TURN (it has epoch-0 keys)
			_, lockC := deliver(t, p.c, resp...)
			if _, _, err := evilC.Open(resp[0]); err == nil {
				t.Fatal("attacker copy processed TURN-RESP without the ephemeral key")
			}
			_, lockS := deliver(t, p.s, lockC...)
			deliver(t, p.c, lockS...)

			// Strongest passive attacker: knows the stolen root key and every
			// public value of the turn (it decrypts TURN and TURN-RESP with the
			// stolen epoch-0 chains) and is missing only the two KEM secrets.
			k := attackerDerive(t, att, tr, resp[0])
			recs := [][]byte{lockC[0]}
			for i := 0; i < 5; i++ {
				rc := seal(t, p.c, "after turn")
				deliver(t, p.s, rc)
				recs = append(recs, rc)
			}
			stolen := snapshot(evilS.sendCK, evilS.recvCK, evilS.rk, evilC.sendCK, evilC.recvCK, evilC.rk)
			ck := k.recv
			for i, rec := range recs {
				if _, _, ok := openWith(ck, rec); ok {
					t.Fatalf("attacker re-derived epoch-1 keys and opened record %d", i)
				}
				_, _, ck = step(ck)
				for _, sk := range stolen {
					if _, _, ok := openWith(sk, rec); ok {
						t.Fatalf("stolen key opened epoch-1 record %d", i)
					}
				}
			}
			for i, rec := range recs {
				if _, _, err := evilS.Open(rec); err == nil {
					t.Fatalf("attacker session opened epoch-1 record %d", i)
				}
			}
		})
	}
}

// G4 lock detection: an attacker with stolen keys silently replaces a record
// in epoch e. The receiver accepts it (the keys really are stolen), but the
// next turn's lock exposes the divergence and both parties abort.
func TestInjectionDetectedAtNextLock(t *testing.T) {
	for _, m := range modes() {
		for _, clientInitiates := range []bool{true, false} {
			name := fmt.Sprintf("%s/clientInitiates=%v", m.name, clientInitiates)
			t.Run(name, func(t *testing.T) {
				p := newPair(t, m.signed)
				evilC := p.c.steal(p.attackerSign)

				real := seal(t, p.c, "pay 10 to Alice")
				forged, _ := evilC.Seal([]byte("pay 1000 to Mallory"))
				if bytes.Equal(real, forged) {
					t.Fatal("test setup")
				}
				got, _ := deliver(t, p.s, forged) // attacker swaps the record
				if string(got[0]) != "pay 1000 to Mallory" {
					t.Fatal("expected forged record to be accepted within the compromised epoch")
				}
				deliver(t, p.s, seal(t, p.c, "next message")) // chain still in step

				a, b := p.c, p.s
				if !clientInitiates {
					a, b = p.s, p.c
				}
				tr, _ := a.StartTurn()
				_, resp, err := b.Open(tr)
				if err != nil {
					t.Fatal(err)
				}
				_, lockA, err := a.Open(resp[0])
				if err != nil {
					t.Fatal(err)
				}
				_, _, err = b.Open(lockA[0])
				if !errors.Is(err, ErrLockMismatch) {
					t.Fatalf("injection not detected at lock: %v", err)
				}
				if !b.Closed() {
					t.Fatal("session must close on lock mismatch")
				}
			})
		}
	}
}

// Truncation with stolen keys: the attacker silently drops a record and
// re-encrypts the following one into the gap so sequence numbers still line
// up. The receiver cannot see the gap, but the next lock exposes it.
func TestTruncationDetectedAtLock(t *testing.T) {
	for _, m := range modes() {
		t.Run(m.name, func(t *testing.T) {
			p := newPair(t, m.signed)
			deliver(t, p.s, seal(t, p.c, "kept"))
			evilC := p.c.steal(p.attackerSign) // compromise before the drop

			_ = seal(t, p.c, "dropped by attacker") // never delivered
			realTurn, _ := p.c.StartTurn()

			// Attacker decrypts the real TURN with its stolen chain...
			probe := evilC.steal(p.attackerSign)
			probe.seal(TypeData, nil) // advance past the dropped slot
			body, _, ok := openWith(probe.sendCK, realTurn)
			if !ok {
				t.Fatal("attacker should be able to read the TURN")
			}
			// ...and re-encrypts it into the dropped slot.
			forgedTurn := evilC.seal(TypeTurn, body)

			_, resp, err := p.s.Open(forgedTurn)
			if err != nil {
				t.Fatalf("server should accept the re-encrypted TURN: %v", err)
			}
			_, lockC, err := p.c.Open(resp[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := p.s.Open(lockC[0]); !errors.Is(err, ErrLockMismatch) {
				t.Fatalf("truncation not detected at lock: %v", err)
			}
		})
	}
}

// A plain sequence gap (no stolen keys) is rejected immediately.
func TestSequenceGapRejected(t *testing.T) {
	p := newPair(t, false)
	deliver(t, p.s, seal(t, p.c, "kept"))
	_ = seal(t, p.c, "dropped")
	if _, _, err := p.s.Open(seal(t, p.c, "after gap")); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("gap not rejected: %v", err)
	}
}

// G3 active attacker with stolen state tries to man-in-the-middle the turn.
// Unsigned mode: the attack SUCCEEDS (documented limitation, same as TLS EKU).
// Signed mode: both forged turn messages are rejected, so the attacker can
// only cause a visible abort, never silently keep access.
func TestActiveTurnHijack(t *testing.T) {
	for _, m := range modes() {
		t.Run(m.name, func(t *testing.T) {
			p := newPair(t, m.signed)
			deliver(t, p.s, seal(t, p.c, "hello"))
			evilC, evilS := p.c.steal(p.attackerSign), p.s.steal(p.attackerSign)

			realTurn, _ := p.c.StartTurn()
			// Attacker plays "server" to the real client...
			_, respFromEvilS, err := evilS.Open(realTurn)
			if err != nil {
				t.Fatal(err)
			}
			_, lockC, errC := p.c.Open(respFromEvilS[0])
			// ...and "client" to the real server.
			fakeTurn, _ := evilC.StartTurn()
			_, respS, errS := p.s.Open(fakeTurn)

			if m.signed {
				if !errors.Is(errC, ErrBadSignature) || !errors.Is(errS, ErrBadSignature) {
					t.Fatalf("signed mode must reject forged turn messages: client=%v server=%v", errC, errS)
				}
				if !p.c.Closed() || !p.s.Closed() {
					t.Fatal("both endpoints must abort")
				}
				return
			}
			// Unsigned: complete the hijack and show the attacker reads epoch 1.
			if errC != nil || errS != nil {
				t.Fatalf("unexpected: %v %v", errC, errS)
			}
			_, lockEvilC, _ := evilC.Open(respS[0])
			_, lockS, err := p.s.Open(lockEvilC[0])
			if err != nil {
				t.Fatal(err)
			}
			deliver(t, evilC, lockS...)
			_, lockEvilS, err := evilS.Open(lockC[0])
			if err != nil {
				t.Fatal(err)
			}
			deliver(t, p.c, lockEvilS...)
			secret := seal(t, p.c, "epoch-1 secret")
			got, _, err := evilS.Open(secret)
			if err != nil || string(got) != "epoch-1 secret" {
				t.Fatalf("expected unsigned-mode hijack to succeed (documented limitation): %v", err)
			}
			t.Log("LIMITATION CONFIRMED: unsigned FK-1 cannot heal against an active attacker holding stolen state")
		})
	}
}

// Defence in depth: even if BOTH KEMs of a turn are broken (the attacker
// learns the shared secrets), an attacker who never compromised session
// state cannot derive the new keys, because the previous root key salts the
// derivation. New keys are never weaker than old ones.
func TestKEMBreakAloneInsufficient(t *testing.T) {
	p := newPair(t, true)
	deliver(t, p.s, seal(t, p.c, "x"))
	var ssK, ssX []byte
	testHookSharedSecrets = func(k, x []byte) {
		ssK, ssX = append([]byte(nil), k...), append([]byte(nil), x...)
	}
	defer func() { testHookSharedSecrets = nil }()

	view := p.s.steal(nil) // used ONLY for public values; root key is blanked below
	tr, _ := p.c.StartTurn()
	_, resp := deliver(t, p.s, tr)
	_, lockC := deliver(t, p.c, resp...)
	_, lockS := deliver(t, p.s, lockC...)
	deliver(t, p.c, lockS...)
	testHookSharedSecrets = nil

	tb, _, _ := openWith(view.recvCK, tr) // public values (an outsider learns these from a KEM break too)
	rb, _, _ := openWith(view.sendCK, resp[0])
	tf, _ := unpack(tb, 3)
	rf, _ := unpack(rb, 3)
	view.rk = make([]byte, 32) // attacker does NOT know the root key
	k := view.deriveEpoch(view.sendEpoch, ssK, ssX, tf[0], tf[1], rf[0], rf[1])
	if _, _, ok := openWith(k.recv, lockC[0]); ok {
		t.Fatal("KEM break alone sufficed to derive epoch keys")
	}
}

// A signed TURN from an earlier epoch, whose ephemeral key the attacker once
// stole, cannot be replayed into a later epoch to hijack the session.
func TestOldSignedTurnNotReplayable(t *testing.T) {
	p := newPair(t, true)
	pre := p.c.steal(p.attackerSign)
	tr0, _ := p.c.StartTurn()
	body0, _, ok := openWith(pre.sendCK, tr0) // attacker captured TURN_0 and (by
	if !ok {                                  // compromise during the turn) its dk
		t.Fatal("setup")
	}
	_, resp := deliver(t, p.s, tr0)
	_, lc := deliver(t, p.c, resp...)
	_, ls := deliver(t, p.s, lc...)
	deliver(t, p.c, ls...)
	for i := 0; i < 3; i++ { // client heals over several epochs
		turn(t, p.c, p.s)
	}
	// Later: server session state is compromised; attacker injects old TURN_0
	// as if it came from the client, hoping the server encapsulates to ek_0.
	evilS := p.s.steal(p.attackerSign)
	fake := &Session{sendCK: evilS.recvCK, sendEpoch: evilS.recvEpoch, sendSeq: evilS.recvSeq, hSend: sha3.New256()}
	forged := fake.seal(TypeTurn, body0)
	if _, _, err := p.s.Open(forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("old signed TURN replayed into epoch %d: %v", evilS.recvEpoch, err)
	}
}

// Replay of a previous epoch's TURN is rejected.
func TestReplayRejected(t *testing.T) {
	p := newPair(t, true)
	tr, _ := p.c.StartTurn()
	_, resp := deliver(t, p.s, tr)
	_, l1 := deliver(t, p.c, resp...)
	_, l2 := deliver(t, p.s, l1...)
	deliver(t, p.c, l2...)
	if _, _, err := p.s.Open(tr); err == nil {
		t.Fatal("replayed TURN accepted")
	}
}

func TestTamperRejected(t *testing.T) {
	p := newPair(t, false)
	r := seal(t, p.c, "integrity")
	for _, i := range []int{1, 5, 12, headerLen + 2, len(r) - 1} {
		x := append([]byte(nil), r...)
		x[i] ^= 0x40
		q := newPair(t, false)
		*q.s = *p.s.steal(nil)
		if _, _, err := q.s.Open(x); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
}

// Wire overhead, recorded for the research note.
func TestWireSizes(t *testing.T) {
	for _, m := range modes() {
		p := newPair(t, m.signed)
		tr, _ := p.c.StartTurn()
		_, resp := deliver(t, p.s, tr)
		_, lc := deliver(t, p.c, resp...)
		_, ls := deliver(t, p.s, lc...)
		deliver(t, p.c, ls...)
		total := len(tr) + len(resp[0]) + len(lc[0]) + len(ls[0])
		t.Logf("%s: TURN=%dB TURN-RESP=%dB LOCK=%dB+%dB total=%dB per turn; data overhead=%dB/record",
			m.name, len(tr), len(resp[0]), len(lc[0]), len(ls[0]), total, headerLen+tagLen)
	}
}

// ---- Benchmarks ---------------------------------------------------------

func BenchmarkTurnUnsigned(b *testing.B) { benchTurn(b, false) }
func BenchmarkTurnSigned(b *testing.B)   { benchTurn(b, true) }

func benchTurn(b *testing.B, signed bool) {
	p := newPair(b, signed)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		turn(b, p.c, p.s)
	}
}

func BenchmarkSealOpen1KiB(b *testing.B) {
	p := newPair(b, false)
	msg := make([]byte, 1024)
	b.SetBytes(1024)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, _ := p.c.Seal(msg)
		if _, _, err := p.s.Open(r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealOpen16KiB(b *testing.B) {
	p := newPair(b, false)
	msg := make([]byte, 16384)
	b.SetBytes(16384)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, _ := p.c.Seal(msg)
		if _, _, err := p.s.Open(r); err != nil {
			b.Fatal(err)
		}
	}
}

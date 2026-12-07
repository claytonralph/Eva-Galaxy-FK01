// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"fmt"
	"testing"
	"time"
)

// v02 enables the Eva-Galaxy v0.2 profile: nested key schedule + dual KEM.
func v02(c *Config) {
	c.KDF, c.DualKEM, c.TranscriptHash = KDFNestedSHA256, true, TranscriptSHA256
}

// dualTurn runs a complete honest dual-KEM turn and checks the message counts.
func dualTurn(t testing.TB, a, b *Session) {
	t.Helper()
	tr, err := a.StartTurn()
	if err != nil {
		t.Fatal(err)
	}
	_, resp := deliver(t, b, tr) // TURN-RESP
	if len(resp) != 1 {
		t.Fatalf("responder replies %d, want 1", len(resp))
	}
	_, finLock := deliver(t, a, resp...) // TURN-FIN, LOCK_I
	if len(finLock) != 2 {
		t.Fatalf("initiator replies %d, want 2 (FIN, LOCK)", len(finLock))
	}
	_, lockR := deliver(t, b, finLock...)
	_, rest := deliver(t, a, lockR...)
	if len(rest) != 0 || !a.Confirmed() || !b.Confirmed() {
		t.Fatal("dual turn did not complete cleanly")
	}
}

// V02-1: nested + dual sessions run many turns in both directions with data.
func TestV02DualNestedTurns(t *testing.T) {
	for _, m := range modes() {
		t.Run(m.name, func(t *testing.T) {
			p := newPairOpt(t, m.signed, v02)
			for i := 0; i < 6; i++ {
				a, b := p.c, p.s
				if i%2 == 1 {
					a, b = p.s, p.c
				}
				msg := fmt.Sprintf("m%d", i)
				d, _ := deliver(t, b, seal(t, a, msg))
				if len(d) != 1 || string(d[0]) != msg {
					t.Fatal("data lost")
				}
				dualTurn(t, a, b)
				d, _ = deliver(t, a, seal(t, b, "after"+msg))
				if len(d) != 1 || string(d[0]) != "after"+msg {
					t.Fatal("post-turn data lost")
				}
			}
		})
	}
}

// V02-2: the responder may not send between TURN-RESP and TURN-FIN, while the
// initiator's in-flight epoch-e data before FIN is still accepted.
func TestV02ResponderBlocksUntilFin(t *testing.T) {
	p := newPairOpt(t, true, v02)
	tr, _ := p.c.StartTurn()
	_, resp := deliver(t, p.s, tr)
	if _, err := p.s.Seal([]byte("x")); !errors.Is(err, ErrAwaitingLock) {
		t.Fatalf("responder Seal during waitFin: %v", err)
	}
	// Initiator data sealed before it processes TURN-RESP (still epoch e).
	early := seal(t, p.c, "early")
	_, finLock := deliver(t, p.c, resp...)
	d, _ := deliver(t, p.s, early)
	if len(d) != 1 || string(d[0]) != "early" {
		t.Fatal("early data lost")
	}
	_, lockR := deliver(t, p.s, finLock...)
	deliver(t, p.c, lockR...)
	if !p.c.Confirmed() || !p.s.Confirmed() {
		t.Fatal("not confirmed")
	}
}

// V02-3: two-sided tamper detection still holds in dual mode.
func TestV02TwoSidedDetection(t *testing.T) {
	p := newPairOpt(t, true, v02)
	evil := p.c.steal(p.attackerSign)
	_ = seal(t, p.c, "real")
	f, _ := evil.Seal([]byte("forged"))
	deliver(t, p.s, f)
	tr, _ := p.c.StartTurn()
	_, resp, _ := p.s.Open(tr)
	_, finLock, err := p.c.Open(resp[0])
	if err != nil || len(finLock) != 2 {
		t.Fatalf("initiator: %v %d", err, len(finLock))
	}
	if _, _, err := p.s.Open(finLock[0]); err != nil {
		t.Fatalf("FIN: %v", err)
	}
	_, lockR, errB := p.s.Open(finLock[1])
	if !errors.Is(errB, ErrLockMismatch) || len(lockR) != 1 {
		t.Fatalf("responder: %v", errB)
	}
	if _, _, errA := p.c.Open(lockR[0]); !errors.Is(errA, ErrLockMismatch) {
		t.Fatalf("initiator: %v", errA)
	}
}

// V02-4 (what dual KEM buys): an attacker steals the INITIATOR's state while
// its turn is in flight (ML-KEM and X25519 ephemeral secrets included) and
// then only watches. With one KEM it can derive the next epoch; with dual KEM
// it lacks the initiator's encapsulation to the responder and cannot.
// The single-KEM success is a preserved negative finding, not a bug.
func TestV02StolenInFlightTurn(t *testing.T) {
	for _, dual := range []bool{false, true} {
		t.Run(fmt.Sprintf("dual=%v", dual), func(t *testing.T) {
			p := newPairOpt(t, false, func(c *Config) {
				c.KDF, c.DualKEM = KDFNestedSHA256, dual
			})
			tr, _ := p.c.StartTurn()
			att := p.c.steal(nil)  // includes turn.dk and turn.xk
			att2 := p.c.steal(nil) // second copy: derivation overwrites the root key
			_, resp := deliver(t, p.s, tr)
			_, out := deliver(t, p.c, resp...)
			lockI := out[len(out)-1]
			// Attacker decrypts TURN-RESP with the stolen receive chain.
			rb, _, ok := openWith(att.recvCK, resp[0])
			if !ok {
				t.Fatal("attacker cannot read TURN-RESP")
			}
			nf := 3
			if dual {
				nf = 4
			}
			rf, err := unpack(rb, nf)
			if err != nil {
				t.Fatal(err)
			}
			ct, xPubR := rf[0], rf[1]
			ssR, err := att.turn.dk.Decapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			pubX, _ := att.turn.xk.Curve().NewPublicKey(xPubR)
			ssX, _ := att.turn.xk.ECDH(pubX)
			ekI := att.turn.turnPub[:mlkem.EncapsulationKeySize768]
			xPubI := att.turn.turnPub[mlkem.EncapsulationKeySize768:]
			var k epochKeys
			if !dual {
				k = att.deriveEpochN(att.turn.epoch, [][]byte{ssR}, ssX, ekI, xPubI, ct, xPubR)
			} else {
				// Best effort: the attacker reads ctI from TURN-FIN but cannot
				// decapsulate it (dk_R never left the responder); it guesses.
				fb, _, ok := openWith(att.sendCK, out[0]) // stolen after TURN was sealed
				if !ok {
					t.Fatal("attacker cannot read TURN-FIN")
				}
				ff, _ := unpack(fb, 2)
				guess := make([]byte, 32)
				k = att.deriveEpochN(att.turn.epoch, [][]byte{ssR, guess}, ssX, ekI, xPubI, ct, xPubR, rf[2], ff[0])
				// It also tries the schedule without the second KEM secret, in
				// case an implementation silently drops it (mutant M27).
				k2 := att2.deriveEpochN(att.turn.epoch, [][]byte{ssR}, ssX, ekI, xPubI, ct, xPubR, rf[2], ff[0])
				if _, _, ok := openWith(k2.send, lockI); ok {
					t.Fatal("dual KEM: key does not depend on the initiator's encapsulation")
				}
			}
			_, _, broke := openWith(k.send, lockI) // initiator's first epoch-(e+1) record

			if dual && broke {
				t.Fatal("dual KEM: attacker derived the new epoch from one stolen side")
			}
			if !dual && !broke {
				t.Fatal("single KEM: expected the documented exposure (attacker derives epoch)")
			}
		})
	}
}

// V02-5 (PO-KS7): signed and hashed messages are injective encodings, and
// exact field lengths are enforced before any signature is verified.
func TestV02EncodingInjective(t *testing.T) {
	// Shifting a byte between adjacent fields changes the encoding.
	a := pack([]byte("ab"), []byte("c"))
	b := pack([]byte("a"), []byte("bc"))
	if bytes.Equal(a, b) {
		t.Fatal("pack is not injective")
	}
	if bytes.Equal(cat([]byte("ab"), []byte("c")), cat([]byte("a"), []byte("bc"))) == false {
		t.Fatal("sanity: cat is the ambiguous encoding")
	}
	// A TURN whose ek/x boundary is shifted is rejected as malformed, without
	// reaching signature verification.
	p := newPairOpt(t, true, v02)
	att := p.c.steal(p.attackerSign) // same chain position as the real TURN
	tr, _ := p.c.StartTurn()
	body, _, _ := openWith(p.s.recvCK, tr)
	f, _ := unpack(body, 3)
	shifted := pack(f[0][:len(f[0])-1], append([]byte{f[0][len(f[0])-1]}, f[1]...), f[2])
	rec := att.seal(TypeTurn, shifted)
	_, _, err := p.s.Open(rec)
	if !errors.Is(err, ErrMalformedBody) {
		t.Fatalf("shifted boundary: %v, want ErrMalformedBody", err)
	}
	// Different session IDs whose concatenation with the epoch counter would
	// collide under cat() produce distinct signed messages under pack().
	s1 := &Session{sid: []byte{1, 2}}
	m1 := s1.turnSigMsg(Client, 0, []byte{2, 3}, nil)
	m2 := s1.turnSigMsg(Client, 0, []byte{2}, []byte{3})
	if bytes.Equal(m1, m2) {
		t.Fatal("turnSigMsg collision across field boundaries")
	}
}

// V02-6: the peer turn-rate limit aborts a flooding peer and allows an
// honest pace (burst 10, then the configured rate).
func TestV02TurnRateLimit(t *testing.T) {
	fc := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	p := newPairOpt(t, true, func(c *Config) {
		v02(c)
		timed(fc, time.Hour, time.Minute, 2*time.Hour)(c)
		c.MaxPeerTurnRate = 1
	})
	for i := 0; i < 10; i++ { // burst
		dualTurn(t, p.c, p.s)
	}
	fc.advance(2 * time.Second) // refills 2 tokens
	dualTurn(t, p.c, p.s)
	dualTurn(t, p.c, p.s)
	tr, _ := p.c.StartTurn()
	if _, _, err := p.s.Open(tr); !errors.Is(err, ErrTurnRate) {
		t.Fatalf("13th turn in 2s: %v, want ErrTurnRate", err)
	}
	if st, r := p.s.Status(); st != StateClosed || r != AbortProtocolViolation {
		t.Fatalf("status %v/%v", st, r)
	}
}

// V02-7: the nested schedule really depends on every secret (no secret is
// silently dropped), and differs from the concatenated FK1-v2 schedule.
func TestV02NestedScheduleSensitivity(t *testing.T) {
	// Every derivation starts from the same fixed state (root key, sid, prevT),
	// so a difference in output can only come from the changed input.
	mk := func(suite KDFSuite, rk byte) *Session {
		p := newPairOpt(t, false, func(c *Config) { c.KDF = suite })
		p.c.rk = bytes.Repeat([]byte{rk}, 32)
		p.c.sid = []byte("sid")
		p.c.prevT = [32]byte{}
		return p.c
	}
	one, two, three := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	deriveRK := func(suite KDFSuite, rk byte, k1, k2, x []byte) []byte {
		return mk(suite, rk).deriveEpochN(0, [][]byte{k1, k2}, x, []byte("pub")).send
	}
	derive := func(suite KDFSuite, k1, k2, x []byte) []byte { return deriveRK(suite, 7, k1, k2, x) }
	base := derive(KDFNestedSHA256, one, two, three)
	if !bytes.Equal(base, derive(KDFNestedSHA256, one, two, three)) {
		t.Fatal("derivation not deterministic in its inputs")
	}
	for name, v := range map[string][]byte{
		"rootkey": deriveRK(KDFNestedSHA256, 8, one, two, three),
		"kem1":    derive(KDFNestedSHA256, three, two, three),
		"kem2":    derive(KDFNestedSHA256, one, one, three),
		"x25519":  derive(KDFNestedSHA256, one, two, one),
		"v2":      derive(KDFSHA256, one, two, three),
	} {
		if bytes.Equal(base, v) {
			t.Fatalf("changing %s did not change the key", name)
		}
	}
}

// V02-8: a TURN-FIN whose signature does not verify is rejected (AuthFailure),
// even when it is correctly encrypted under the initiator's chain.
func TestV02ForgedFinRejected(t *testing.T) {
	p := newPairOpt(t, true, v02)
	tr, _ := p.c.StartTurn()
	_, resp := deliver(t, p.s, tr)
	evil := p.c.steal(p.attackerSign) // chain position of the coming FIN
	_, finLock := deliver(t, p.c, resp...)
	body, _, ok := openWith(evil.sendCK, finLock[0])
	if !ok {
		t.Fatal("setup")
	}
	f, _ := unpack(body, 2)
	bad := append([]byte(nil), f[1]...)
	bad[len(bad)/2] ^= 1
	rec := evil.seal(TypeTurnFin, pack(f[0], bad))
	if _, _, err := p.s.Open(rec); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged FIN: %v", err)
	}
	if _, r := p.s.Status(); r != AbortAuthFailure {
		t.Fatalf("reason %v", r)
	}
}

// Cost of one complete turn in the v0.2 profile (dual KEM + nested schedule),
// to compare with BenchmarkTurnSigned / BenchmarkTurnUnsigned (single KEM).
func BenchmarkTurnV02Signed(b *testing.B)   { benchTurnV02(b, true) }
func BenchmarkTurnV02Unsigned(b *testing.B) { benchTurnV02(b, false) }

func benchTurnV02(b *testing.B, signed bool) {
	p := newPairOpt(b, signed, v02)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a, c := p.c, p.s
		if i%2 == 1 {
			a, c = p.s, p.c
		}
		dualTurn(b, a, c)
	}
}

// Simultaneous turns converge in the dual-KEM (three-message) turn too.
func TestV02SimultaneousTurns(t *testing.T) {
	for i := 0; i < 20; i++ {
		p := newPairOpt(t, true, v02)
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

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeClock gives deterministic time for lifecycle tests.
type fakeClock struct{ t time.Time }

func (f *fakeClock) now() time.Time          { return f.t }
func (f *fakeClock) advance(d time.Duration) { f.t = f.t.Add(d) }

func timed(fc *fakeClock, turn, lock, age time.Duration) func(*Config) {
	return func(c *Config) {
		c.Clock, c.TurnInterval, c.LockTimeout, c.MaxUnconfirmedAge = fc.now, turn, lock, age
	}
}

// H01: two-sided detection in all role/direction combinations.
func TestH1TwoSidedDetection(t *testing.T) {
	for _, clientInitiates := range []bool{true, false} {
		for _, dir := range []string{"c2s", "s2c"} {
			t.Run(fmt.Sprintf("clientInit=%v/%s", clientInitiates, dir), func(t *testing.T) {
				p := newPair(t, true)
				if dir == "c2s" {
					evil := p.c.steal(p.attackerSign)
					_ = seal(t, p.c, "real")
					f, _ := evil.Seal([]byte("forged"))
					deliver(t, p.s, f)
				} else {
					evil := p.s.steal(p.attackerSign)
					_ = seal(t, p.s, "real")
					f, _ := evil.Seal([]byte("forged"))
					deliver(t, p.c, f)
				}
				a, b := p.c, p.s
				if !clientInitiates {
					a, b = p.s, p.c
				}
				tr, _ := a.StartTurn()
				_, resp, _ := b.Open(tr)
				_, lockA, _ := a.Open(resp[0])
				_, lockB, errB := b.Open(lockA[0])
				if !errors.Is(errB, ErrLockMismatch) || len(lockB) != 1 {
					t.Fatalf("responder: %v replies=%d", errB, len(lockB))
				}
				_, _, errA := a.Open(lockB[0])
				if !errors.Is(errA, ErrLockMismatch) {
					t.Fatalf("initiator must detect: %v", errA)
				}
				for _, s := range []*Session{a, b} {
					if st, r := s.Status(); st != StateClosed || r != AbortTamperDetected {
						t.Fatalf("status %v/%v", st, r)
					}
				}
			})
		}
	}
}

// H01 residual: an active attacker drops LOCK_R. The initiator cannot obtain
// evidence; LockTimeout converts the stall into an ambiguous abort.
func TestH1DroppedLockRBecomesTimeout(t *testing.T) {
	fc := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	p := newPairOpt(t, true, timed(fc, 0, 5*time.Second, 0))
	evil := p.c.steal(p.attackerSign)
	_ = seal(t, p.c, "real")
	f, _ := evil.Seal([]byte("forged"))
	deliver(t, p.s, f)
	tr, _ := p.c.StartTurn()
	_, resp, _ := p.s.Open(tr)
	_, lockC, _ := p.c.Open(resp[0])
	_, _, errS := p.s.Open(lockC[0]) // responder detects; its LOCK_R is dropped by the attacker
	if !errors.Is(errS, ErrLockMismatch) {
		t.Fatal(errS)
	}
	fc.advance(4 * time.Second)
	if err := p.c.Tick(); err != nil {
		t.Fatalf("too early: %v", err)
	}
	fc.advance(2 * time.Second)
	if err := p.c.Tick(); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("expected lock timeout, got %v", err)
	}
	if _, r := p.c.Status(); r != AbortLockTimeout {
		t.Fatalf("reason %v", r)
	}
	if p.c.IsConfirmed(0) {
		t.Fatal("epoch 0 must stay unconfirmed")
	}
}

// H02: interrupted turn (TURN lost) aborts the initiator after LockTimeout.
func TestH2InterruptedTurn(t *testing.T) {
	fc := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	p := newPairOpt(t, true, timed(fc, 0, 3*time.Second, 0))
	_, _ = p.c.StartTurn() // lost in transit
	if st, _ := p.c.Status(); st != StateTurnInFlight {
		t.Fatalf("state %v", st)
	}
	fc.advance(4 * time.Second)
	if err := p.c.Tick(); !errors.Is(err, ErrLockTimeout) {
		t.Fatal(err)
	}
}

// H02: elapsed-time bound. TurnDue fires at TurnInterval; an epoch left
// unconfirmed past MaxUnconfirmedAge aborts on Tick/Seal/Open.
func TestH2ElapsedTimeBound(t *testing.T) {
	fc := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	p := newPairOpt(t, true, timed(fc, 10*time.Second, 2*time.Second, 15*time.Second))
	deliver(t, p.s, seal(t, p.c, "a"))
	fc.advance(9 * time.Second)
	if p.c.TurnDue() {
		t.Fatal("turn due too early")
	}
	fc.advance(1 * time.Second)
	if !p.c.TurnDue() {
		t.Fatal("turn should be due")
	}
	turn(t, p.c, p.s) // confirmation resets the epoch clock
	if p.c.TurnDue() || !p.s.IsConfirmed(0) {
		t.Fatal("after turn: not due, epoch 0 confirmed")
	}
	// now nobody turns: after 15 s the epoch expires on both sides
	fc.advance(16 * time.Second)
	if _, err := p.c.Seal([]byte("late")); !errors.Is(err, ErrEpochExpired) {
		t.Fatalf("seal after expiry: %v", err)
	}
	if err := p.s.Tick(); !errors.Is(err, ErrEpochExpired) {
		t.Fatalf("tick after expiry: %v", err)
	}
}

// H02: lifecycle states through a clean turn, and local close.
func TestH2StatusLifecycle(t *testing.T) {
	p := newPair(t, true)
	tr, _ := p.c.StartTurn()
	if st, _ := p.c.Status(); st != StateTurnInFlight {
		t.Fatal(st)
	}
	_, resp := deliver(t, p.s, tr)
	if st, _ := p.s.Status(); st != StateAwaitingLock {
		t.Fatal(st)
	}
	_, lc := deliver(t, p.c, resp...)
	if st, _ := p.c.Status(); st != StateAwaitingLock {
		t.Fatal(st)
	}
	_, ls := deliver(t, p.s, lc...)
	deliver(t, p.c, ls...)
	for _, s := range []*Session{p.c, p.s} {
		if st, _ := s.Status(); st != StateActive {
			t.Fatal(st)
		}
	}
	p.c.Close()
	if st, r := p.c.Status(); st != StateClosed || r != AbortLocalClose {
		t.Fatal(st, r)
	}
	if _, err := p.c.Seal([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

// H05: deliveries carry their epoch; tentative until confirmed; a forged
// epoch never confirms, so a commit-on-confirm application never acts on it.
func TestH5DeliverySemantics(t *testing.T) {
	p := newPair(t, true)
	var committed []string
	var pending []*Delivery
	recv := func(rec []byte) {
		d, _, err := p.s.OpenDelivery(rec)
		if err != nil {
			t.Fatal(err)
		}
		pending = append(pending, d)
	}
	commit := func() {
		var keep []*Delivery
		for _, d := range pending {
			if p.s.IsConfirmed(d.Epoch) {
				committed = append(committed, string(d.Data))
			} else {
				keep = append(keep, d)
			}
		}
		pending = keep
	}
	recv(seal(t, p.c, "pay 10 to Alice"))
	commit()
	if len(committed) != 0 {
		t.Fatal("nothing may commit before confirmation")
	}
	turn(t, p.c, p.s)
	commit()
	if len(committed) != 1 || committed[0] != "pay 10 to Alice" {
		t.Fatal(committed)
	}
	evil := p.c.steal(p.attackerSign)
	_ = seal(t, p.c, "pay 20 to Bob")
	f, _ := evil.Seal([]byte("pay 1000 to Mallory"))
	recv(f)
	tr, _ := p.c.StartTurn()
	_, resp, _ := p.s.Open(tr)
	_, lc, _ := p.c.Open(resp[0])
	_, _, err := p.s.Open(lc[0])
	if !errors.Is(err, ErrLockMismatch) {
		t.Fatal(err)
	}
	commit()
	if len(committed) != 1 || len(pending) != 1 || pending[0].Epoch != 1 {
		t.Fatalf("forged epoch must remain pending for discard: committed=%v pending=%d", committed, len(pending))
	}
}

// H04: the SHA-256 KDF suite meets the same attack tests; suites do not
// interoperate (the suite is bound into every derived key).
func TestH4KDFSuites(t *testing.T) {
	for _, kdf := range []KDFSuite{KDFSHA3_256, KDFSHA256} {
		t.Run(fmt.Sprint(kdf), func(t *testing.T) {
			opt := func(c *Config) { c.KDF = kdf }
			p := newPairOpt(t, true, opt)
			evil := p.c.steal(p.attackerSign)
			_ = seal(t, p.c, "real")
			f, _ := evil.Seal([]byte("forged"))
			deliver(t, p.s, f)
			tr, _ := p.c.StartTurn()
			_, resp := deliver(t, p.s, tr)
			_, lc := deliver(t, p.c, resp...)
			if _, _, err := p.s.Open(lc[0]); !errors.Is(err, ErrLockMismatch) {
				t.Fatal(err)
			}
			q := newPairOpt(t, true, opt)
			for i := 0; i < 5; i++ {
				deliver(t, q.s, seal(t, q.c, "x"))
				turn(t, q.c, q.s)
			}
		})
	}
	// mixed suites must fail closed on the first record
	if _, err := NewSession(Config{Role: Client, SessionID: []byte{1}, Secret: make([]byte, 32), KDF: 7}); !errors.Is(err, ErrBadConfig) {
		t.Fatal("unknown KDF accepted")
	}
	a, _ := NewSession(Config{Role: Client, SessionID: []byte{9}, Secret: make([]byte, 32), KDF: KDFSHA3_256})
	b, _ := NewSession(Config{Role: Server, SessionID: []byte{9}, Secret: make([]byte, 32), KDF: KDFSHA256})
	r, _ := a.Seal([]byte("x"))
	if _, _, err := b.Open(r); !errors.Is(err, ErrBadRecord) {
		t.Fatal("mixed suites must not interoperate")
	}
}

// H03: combiner logic (Ed25519 stand-ins for ML-DSA-65 + Ed25519).
func TestH3CompositeCombiner(t *testing.T) {
	a1, av1, _ := NewEd25519Identity()
	b1, bv1, _ := NewEd25519Identity()
	_, bv2, _ := NewEd25519Identity()
	signer := CompositeSigner{Label: "FK1-test", A: a1, B: b1}
	ver := CompositeVerifier{Label: "FK1-test", A: av1, B: bv1}
	msg := []byte("turn message")
	sig, err := signer.Sign(msg)
	if err != nil || !ver.Verify(msg, sig) {
		t.Fatal("valid composite rejected")
	}
	if (CompositeVerifier{Label: "FK1-test", A: av1, B: bv2}).Verify(msg, sig) {
		t.Fatal("one broken component must invalidate")
	}
	strip := append([]byte(nil), sig[:len(sig)-64]...)
	if ver.Verify(msg, strip) {
		t.Fatal("stripped composite accepted")
	}
	if (CompositeVerifier{Label: "other", A: av1, B: bv1}).Verify(msg, sig) {
		t.Fatal("label not bound")
	}
	// separability: the A component is over M', not msg, so it is not a valid plain signature on msg
	la := int(sig[0])<<8 | int(sig[1])
	if av1.Verify(msg, sig[2:2+la]) {
		t.Fatal("component signature valid outside the composite")
	}
	// full session in signed mode with composite identities: hijack still rejected
	compositeSessionHijack(t)
}

func compositeSessionHijack(t *testing.T) {
	mk := func() (CompositeSigner, CompositeVerifier) {
		a, av, _ := NewEd25519Identity()
		b, bv, _ := NewEd25519Identity()
		return CompositeSigner{"FK1", a, b}, CompositeVerifier{"FK1", av, bv}
	}
	cs, cv := mk()
	ss, sv := mk()
	as, _ := mk()
	secret := make([]byte, 32)
	sid := []byte("composite-session")
	c, _ := NewSession(Config{Role: Client, SessionID: sid, Secret: secret, Identity: cs, PeerIdentity: sv})
	s, _ := NewSession(Config{Role: Server, SessionID: sid, Secret: secret, Identity: ss, PeerIdentity: cv})
	turn(t, c, s)
	evilC, evilS := c.steal(as), s.steal(as)
	realTurn, _ := c.StartTurn()
	_, resp, _ := evilS.Open(realTurn)
	if _, _, err := c.Open(resp[0]); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("composite-signed hijack must be rejected: %v", err)
	}
	fake, _ := evilC.StartTurn()
	if _, _, err := s.Open(fake); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("composite-signed hijack must be rejected: %v", err)
	}
}

// H04: passive post-compromise secrecy under the FK1-v2 (SHA-256, RFC 9954-style
// ikm) key schedule, with the strongest passive attacker (all public values,
// stolen root key, guessed shared secrets), plus a check that ctx is still bound.
func TestH4PCSUnderV2Schedule(t *testing.T) {
	p := newPairOpt(t, true, func(c *Config) { c.KDF, c.TranscriptHash = KDFSHA256, TranscriptSHA256 })
	deliver(t, p.s, seal(t, p.c, "before"))
	att := p.s.steal(p.attackerSign)
	tr, _ := p.c.StartTurn()
	_, resp := deliver(t, p.s, tr)
	_, lockC := deliver(t, p.c, resp...)
	_, lockS := deliver(t, p.s, lockC...)
	deliver(t, p.c, lockS...)
	k := attackerDerive(t, att, tr, resp[0])
	if _, _, ok := openWith(k.recv, lockC[0]); ok {
		t.Fatal("attacker derived epoch-1 keys under v2 schedule")
	}
	// ctx binding: same secrets, different public context => different keys
	a := p.s.steal(nil)
	z := make([]byte, 32)
	k1 := a.deriveEpoch(0, z, z, []byte("ek1"), []byte("x1"), []byte("ct1"), []byte("xr1"))
	b := p.s.steal(nil)
	k2 := b.deriveEpoch(0, z, z, []byte("ek2"), []byte("x1"), []byte("ct1"), []byte("xr1"))
	if string(k1.lock) == string(k2.lock) || string(k1.send) == string(k2.send) {
		t.Fatal("ctx must remain bound in the v2 schedule")
	}
}

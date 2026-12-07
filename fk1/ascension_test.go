// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"crypto/sha256"
	"crypto/sha3"
	"errors"
	"fmt"
	"testing"
)

func suites() []struct {
	name string
	th   TranscriptHash
} {
	return []struct {
		name string
		th   TranscriptHash
	}{{"S3", TranscriptSHA3_256}, {"S2T", TranscriptSHA256}}
}

func withSuite(th TranscriptHash) func(*Config) { return func(c *Config) { c.TranscriptHash = th } }

// Both suites must meet the same security objectives: the G4 attack
// scenarios are re-run under each transcript hash.
func TestSuitesMeetSameObjectives(t *testing.T) {
	for _, su := range suites() {
		for _, m := range modes() {
			t.Run(su.name+"/"+m.name, func(t *testing.T) {
				// injection
				p := newPairOpt(t, m.signed, withSuite(su.th))
				evilC := p.c.steal(p.attackerSign)
				_ = seal(t, p.c, "pay 10 to Alice")
				forged, _ := evilC.Seal([]byte("pay 1000 to Mallory"))
				deliver(t, p.s, forged)
				tr, _ := p.c.StartTurn()
				_, resp := deliver(t, p.s, tr)
				_, lockC := deliver(t, p.c, resp...)
				if _, _, err := p.s.Open(lockC[0]); !errors.Is(err, ErrLockMismatch) {
					t.Fatalf("injection not detected: %v", err)
				}
				// honest multi-epoch run
				q := newPairOpt(t, m.signed, withSuite(su.th))
				for e := 0; e < 5; e++ {
					got, _ := deliver(t, q.s, seal(t, q.c, fmt.Sprint(e)))
					if string(got[0]) != fmt.Sprint(e) {
						t.Fatal("delivery")
					}
					turn(t, q.c, q.s)
				}
			})
		}
	}
}

func TestBadSuiteRejected(t *testing.T) {
	_, err := NewSession(Config{Role: Client, SessionID: []byte{1}, Secret: make([]byte, 32), TranscriptHash: 9})
	if !errors.Is(err, ErrBadConfig) {
		t.Fatal("unknown transcript hash accepted")
	}
}

// Application semantics: data is tentative until its epoch is confirmed.
// The forged "pay 1000" record is delivered, but its epoch is never
// confirmed, so an application that commits only confirmed epochs never
// acts on it.
func TestConfirmedEpochsSemantics(t *testing.T) {
	p := newPair(t, true)
	if p.s.ConfirmedEpochs() != 0 {
		t.Fatal("epoch 0 cannot start confirmed")
	}
	deliver(t, p.s, seal(t, p.c, "honest"))
	turn(t, p.c, p.s)
	if p.c.ConfirmedEpochs() != 1 || p.s.ConfirmedEpochs() != 1 {
		t.Fatalf("after one clean turn both sides must confirm epoch 0: %d %d", p.c.ConfirmedEpochs(), p.s.ConfirmedEpochs())
	}
	evilC := p.c.steal(p.attackerSign)
	_ = seal(t, p.c, "pay 10 to Alice")
	forged, _ := evilC.Seal([]byte("pay 1000 to Mallory"))
	got, _ := deliver(t, p.s, forged)
	if string(got[0]) != "pay 1000 to Mallory" {
		t.Fatal("setup")
	}
	tr, _ := p.c.StartTurn()
	_, resp := deliver(t, p.s, tr)
	_, lockC := deliver(t, p.c, resp...)
	_, _, err := p.s.Open(lockC[0])
	if !errors.Is(err, ErrLockMismatch) {
		t.Fatal("expected lock mismatch")
	}
	if p.s.ConfirmedEpochs() != 1 {
		t.Fatalf("epoch 1 (holding the forgery) must stay unconfirmed, got %d", p.s.ConfirmedEpochs())
	}
}

// Without a bound, an attacker holding stolen keys can suppress every turn
// and keep injecting indefinitely: detection never comes. The bound turns
// that into a hard stop after N records.
func TestTurnSuppressionBounded(t *testing.T) {
	const N = 5
	p := newPairOpt(t, false, func(c *Config) { c.MaxUnconfirmedRecords = N })
	evilC := p.c.steal(nil)
	for i := 0; i < N; i++ {
		deliver(t, p.s, seal(t, p.c, "data"))
		evilC.seal(TypeData, nil) // attacker keeps its copy in step
	}
	if _, err := p.c.Seal([]byte("one too many")); !errors.Is(err, ErrTurnOverdue) {
		t.Fatalf("honest sender must refuse past the bound: %v", err)
	}
	// Attacker ignores the bound and injects record N with stolen keys.
	forged := evilC.seal(TypeData, []byte("injected past bound"))
	if _, _, err := p.s.Open(forged); !errors.Is(err, ErrTurnOverdue) {
		t.Fatalf("receiver must reject data past the bound: %v", err)
	}
	// Honest path: a turn resets the budget.
	q := newPairOpt(t, false, func(c *Config) { c.MaxUnconfirmedRecords = N })
	for i := 0; i < N; i++ {
		deliver(t, q.s, seal(t, q.c, "data"))
	}
	turn(t, q.c, q.s)
	deliver(t, q.s, seal(t, q.c, "after turn"))
}

// ---- like-for-like benchmarks ----------------------------------------

var sizes = []int{64, 1024, 16384}

func BenchmarkPrimitiveSHA256(b *testing.B) {
	for _, n := range sizes {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			buf := make([]byte, n)
			b.SetBytes(int64(n))
			for i := 0; i < b.N; i++ {
				h := sha256.New()
				h.Write(buf)
				h.Sum(nil)
			}
		})
	}
}

func BenchmarkPrimitiveSHA3_256(b *testing.B) {
	for _, n := range sizes {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			buf := make([]byte, n)
			b.SetBytes(int64(n))
			for i := 0; i < b.N; i++ {
				h := sha3.New256()
				h.Write(buf)
				h.Sum(nil)
			}
		})
	}
}

func BenchmarkProtocolSealOpen(b *testing.B) {
	for _, su := range suites() {
		for _, n := range sizes {
			b.Run(fmt.Sprintf("%s/%d", su.name, n), func(b *testing.B) {
				p := newPairOpt(b, false, withSuite(su.th))
				msg := make([]byte, n)
				b.SetBytes(int64(n))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					r, _ := p.c.Seal(msg)
					if _, _, err := p.s.Open(r); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkProtocolTurn(b *testing.B) {
	for _, su := range suites() {
		for _, m := range modes() {
			b.Run(su.name+"/"+m.name, func(b *testing.B) {
				p := newPairOpt(b, m.signed, withSuite(su.th))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					turn(b, p.c, p.s)
				}
			})
		}
	}
}

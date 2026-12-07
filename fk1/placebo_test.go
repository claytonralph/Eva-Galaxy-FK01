// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

// Placebo-controlled detection experiment (Eva-Galaxy v0.2).
//
// Question: does FK-1 "tamper evidence" (AbortTamperDetected / AbortAuthFailure)
// fire ONLY for real attacks, never for ordinary faults? Benign faults are the
// placebo arm; attacks with stolen session state are the treatment arm. Each
// trial randomises record counts, the initiator role and the fault position.
//
//   go test ./fk1 -run TestPlacebo                      (30 trials/scenario, asserts)
//   EVA_PLACEBO=1 EVA_PLACEBO_N=200 EVA_PLACEBO_OUT=placebo.csv go test ./fk1 -run TestPlacebo -v
//
// Limits: simulated wire, one turn per trial, in-process attacker with a full
// state copy; it measures this implementation's classification, not a proof.

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type wmsg struct {
	dir int // 0: client->server, 1: server->client
	rec []byte
}

type sim struct {
	c, s      *Session
	fc        *fakeClock
	q         []wmsg
	hook      func(m wmsg) []wmsg
	stash     *wmsg
	initiator int // 0 client, 1 server
	n         int // records seen by the hook
}

func (x *sim) send(dir int, rec []byte) { x.q = append(x.q, wmsg{dir, rec}) }

func (x *sim) dst(dir int) *Session {
	if dir == 0 {
		return x.s
	}
	return x.c
}

func (x *sim) pump() {
	for len(x.q) > 0 || x.stash != nil {
		if len(x.q) == 0 { // release a held (reordered) record late
			x.q, x.stash = append(x.q, *x.stash), nil
			x.hook = nil
		}
		m := x.q[0]
		x.q = x.q[1:]
		outs := []wmsg{m}
		if x.hook != nil {
			outs = x.hook(m)
		}
		for _, o := range outs {
			d := x.dst(o.dir)
			if d.Closed() {
				continue
			}
			_, replies, _ := d.Open(o.rec)
			for _, r := range replies {
				x.send(1-o.dir, r)
			}
		}
	}
}

func recType(rec []byte) RecordType {
	if len(rec) < headerLen {
		return 0
	}
	return RecordType(rec[1])
}
func recEpoch(rec []byte) uint64 { return binary.BigEndian.Uint64(rec[2:10]) }

type scenario struct {
	name   string
	arm    string // "placebo" or "attack"
	signed bool
	setup  func(x *sim, p *pair, rng *rand.Rand, nC int)
	hijack bool
}

func benign(name string, mk func(x *sim, rng *rand.Rand, total int) func(wmsg) []wmsg) scenario {
	return scenario{name: name, arm: "placebo", signed: true, setup: func(x *sim, p *pair, rng *rand.Rand, nC int) {
		if mk != nil {
			x.hook = mk(x, rng, nC)
		}
	}}
}

// atIndex applies f to the k-th record that passes the wire (k random).
func atIndex(f func(x *sim, m wmsg) []wmsg) func(x *sim, rng *rand.Rand, total int) func(wmsg) []wmsg {
	return func(x *sim, rng *rand.Rand, total int) func(wmsg) []wmsg {
		k := rng.Intn(total + 6)
		return func(m wmsg) []wmsg {
			i := x.n
			x.n++
			if i == k {
				return f(x, m)
			}
			return []wmsg{m}
		}
	}
}

func onType(t RecordType, responderOnly bool, f func(x *sim, m wmsg) []wmsg) func(x *sim, rng *rand.Rand, total int) func(wmsg) []wmsg {
	return func(x *sim, rng *rand.Rand, total int) func(wmsg) []wmsg {
		done := false
		return func(m wmsg) []wmsg {
			if !done && recType(m.rec) == t && (!responderOnly || m.dir != x.initiator) {
				done = true
				return f(x, m)
			}
			return []wmsg{m}
		}
	}
}

var drop = func(x *sim, m wmsg) []wmsg { return nil }

// mitm: the attacker holds a copy of the CLIENT state from the start and
// re-encrypts every epoch-0 client->server record, tampering with data record j.
func mitm(kind string, blockLockR bool) func(x *sim, p *pair, rng *rand.Rand, nC int) {
	return func(x *sim, p *pair, rng *rand.Rand, nC int) {
		ck := append([]byte(nil), p.c.sendCK...)
		evil := p.c.steal(p.attackerSign)
		j, idx := rng.Intn(nC), 0
		x.hook = func(m wmsg) []wmsg {
			if blockLockR && recType(m.rec) == TypeLock && m.dir != x.initiator {
				return nil
			}
			if m.dir != 0 || recEpoch(m.rec) != 0 {
				return []wmsg{m}
			}
			body, next, ok := openWith(ck, m.rec)
			if !ok {
				return []wmsg{m}
			}
			ck = next
			typ := recType(m.rec)
			if typ == TypeData {
				i := idx
				idx++
				if i == j {
					switch kind {
					case "modify":
						b := append([]byte(nil), body...)
						if len(b) == 0 {
							b = []byte{0}
						}
						b[0] ^= 0x01
						return []wmsg{{0, evil.seal(TypeData, b)}}
					case "drop":
						return nil
					case "inject":
						return []wmsg{{0, evil.seal(TypeData, body)}, {0, evil.seal(TypeData, []byte("evil"))}}
					}
				}
			}
			return []wmsg{{0, evil.seal(typ, body)}}
		}
	}
}

func scenarios() []scenario {
	return []scenario{
		benign("honest", nil),
		benign("drop-record", atIndex(drop)),
		benign("duplicate-record", atIndex(func(x *sim, m wmsg) []wmsg { return []wmsg{m, m} })),
		benign("reorder-record", atIndex(func(x *sim, m wmsg) []wmsg {
			x.stash = &m
			return nil
		})),
		benign("bit-flip", atIndex(func(x *sim, m wmsg) []wmsg {
			b := append([]byte(nil), m.rec...)
			i := len(b) - 1 - (x.n*7)%len(b)
			b[i] ^= 1 << uint(x.n%8)
			return []wmsg{{m.dir, b}}
		})),
		benign("lost-TURN-RESP", onType(TypeTurnResp, false, drop)),
		benign("lost-TURN-FIN", onType(TypeTurnFin, false, drop)),
		benign("lost-LOCK_R", onType(TypeLock, true, drop)),
		benign("stall-past-LockTimeout", onType(TypeTurnResp, false, func(x *sim, m wmsg) []wmsg {
			x.fc.advance(6 * time.Second)
			return []wmsg{m}
		})),
		{name: "mitm-modify", arm: "attack", signed: true, setup: mitm("modify", false)},
		{name: "mitm-drop-reencrypt", arm: "attack", signed: true, setup: mitm("drop", false)},
		{name: "mitm-inject", arm: "attack", signed: true, setup: mitm("inject", false)},
		{name: "mitm-modify+block-LOCK_R", arm: "attack", signed: true, setup: mitm("modify", true)},
		{name: "naive-inject", arm: "attack", signed: true, setup: func(x *sim, p *pair, rng *rand.Rand, nC int) {
			evil := p.c.steal(p.attackerSign)
			forged, _ := evil.Seal([]byte("evil"))
			first := true
			x.hook = func(m wmsg) []wmsg {
				if first && m.dir == 0 {
					first = false
					return []wmsg{{0, forged}, m}
				}
				return []wmsg{m}
			}
		}},
		{name: "hijack-signed", arm: "attack", signed: true, hijack: true},
		{name: "hijack-unsigned", arm: "attack", signed: false, hijack: true},
	}
}

func classify(rc, rs AbortReason, cc, cs bool) string {
	ev := func(r AbortReason) bool { return r == AbortTamperDetected || r == AbortAuthFailure }
	switch {
	case ev(rc) || ev(rs):
		return "evidence"
	case cc || cs:
		return "ambiguous-abort"
	default:
		return "clean"
	}
}

func runTrial(t testing.TB, sc scenario, rng *rand.Rand) (string, AbortReason, AbortReason, int) {
	fc := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	p := newPairOpt(t, sc.signed, func(c *Config) { v02(c); timed(fc, 0, 5*time.Second, 0)(c) })
	x := &sim{c: p.c, s: p.s, fc: fc, initiator: rng.Intn(2)}
	nC, nS := 1+rng.Intn(5), 1+rng.Intn(5)
	if sc.setup != nil {
		sc.setup(x, p, rng, nC)
	}
	for i, a, b := 0, nC, nS; a+b > 0; i++ {
		if a > 0 && (b == 0 || rng.Intn(2) == 0) {
			x.send(0, seal(t, p.c, "c"+strconv.Itoa(i)))
			a--
		} else {
			x.send(1, seal(t, p.s, "s"+strconv.Itoa(i)))
			b--
		}
	}
	x.pump()
	if sc.hijack {
		x.initiator = 0
		evil := p.c.steal(p.attackerSign)
		tr, _ := evil.StartTurn()
		q := [][]byte{tr}
		for toServer := true; len(q) > 0; toServer = !toServer {
			var next [][]byte
			for _, r := range q {
				d := p.s
				if !toServer {
					d = evil
				}
				if d.Closed() {
					continue
				}
				_, out, _ := d.Open(r)
				next = append(next, out...)
			}
			q = next
		}
		// the real client is cut off; server keeps running on attacker keys
	} else {
		init := []*Session{p.c, p.s}[x.initiator]
		if tr, err := init.StartTurn(); err == nil {
			x.send(x.initiator, tr)
		}
		if r, err := init.Seal([]byte("in-flight")); err == nil {
			x.send(x.initiator, r)
		}
		x.pump()
		for dir, s := range []*Session{p.c, p.s} {
			if r, err := s.Seal([]byte("post")); err == nil {
				x.send(dir, r)
			}
		}
		x.pump()
	}
	fc.advance(6 * time.Second)
	p.c.Tick()
	p.s.Tick()
	_, rc := p.c.Status()
	_, rs := p.s.Status()
	return classify(rc, rs, p.c.Closed(), p.s.Closed()), rc, rs, x.initiator
}

func TestPlacebo(t *testing.T) {
	n := 30
	if os.Getenv("EVA_PLACEBO") == "1" {
		if v, err := strconv.Atoi(os.Getenv("EVA_PLACEBO_N")); err == nil && v > 0 {
			n = v
		}
	}
	const seed = 20261203
	rng := rand.New(rand.NewSource(seed))
	var csv strings.Builder
	csv.WriteString("scenario,arm,trial,initiator,outcome,reason_client,reason_server\n")
	type agg struct{ ev, amb, clean int }
	sum := map[string]*agg{}
	for _, sc := range scenarios() {
		a := &agg{}
		sum[sc.name] = a
		for i := 0; i < n; i++ {
			out, rc, rs, ini := runTrial(t, sc, rng)
			fmt.Fprintf(&csv, "%s,%s,%d,%s,%s,%d,%d\n", sc.name, sc.arm, i, []string{"client", "server"}[ini], out, rc, rs)
			switch out {
			case "evidence":
				a.ev++
			case "ambiguous-abort":
				a.amb++
			default:
				a.clean++
			}
		}
		t.Logf("%-26s %-7s n=%d evidence=%d ambiguous=%d clean=%d", sc.name, sc.arm, n, a.ev, a.amb, a.clean)
		// Assertions on the hypotheses (any change here is a finding to report).
		switch {
		case sc.arm == "placebo" && a.ev > 0:
			t.Errorf("FALSE ALARM: %s produced tamper evidence %d/%d", sc.name, a.ev, n)
		case sc.name == "honest" && a.clean != n:
			t.Errorf("honest runs not clean: %+v", *a)
		case strings.HasPrefix(sc.name, "mitm-") && a.ev != n:
			t.Errorf("MISS: %s evidence only %d/%d", sc.name, a.ev, n)
		case sc.name == "hijack-signed" && a.ev != n:
			t.Errorf("MISS: signed hijack evidence %d/%d", a.ev, n)
		case sc.name == "hijack-unsigned" && a.clean != n:
			t.Errorf("unexpected: unsigned hijack should go unnoticed (known limit), got %+v", *a)
		}
	}
	// 95% upper bound on the false-alarm rate with zero events: 1-0.05^(1/N).
	np := 0
	for _, sc := range scenarios() {
		if sc.arm == "placebo" && sc.name != "honest" {
			np += n
		}
	}
	t.Logf("pooled benign-fault trials=%d; 95%% upper bound on false-alarm rate if 0 alarms: %.4f", np, 1-math.Pow(0.05, 1/float64(np)))
	if out := os.Getenv("EVA_PLACEBO_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(csv.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

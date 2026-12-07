// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import "testing"

// FuzzOpenRaw: arbitrary bytes on the wire never panic a session.
func FuzzOpenRaw(f *testing.F) {
	p := newPairOpt(f, true, v02)
	tr, _ := p.c.StartTurn()
	f.Add(tr)
	f.Add([]byte{})
	f.Add(make([]byte, headerLen))
	f.Fuzz(func(t *testing.T, rec []byte) {
		q := newPairOpt(t, true, v02)
		_, _, _ = q.s.Open(rec)
	})
}

// FuzzOpenAuthed: arbitrary record types and bodies that PASS the AEAD (sealed
// with the peer's real chain key) never panic the protocol parsers, in either
// the idle state or mid-turn at either role.
func FuzzOpenAuthed(f *testing.F) {
	f.Add(uint8(TypeTurn), []byte{0, 1, 2}, uint8(0))
	f.Add(uint8(TypeTurnResp), pack(make([]byte, 1088), make([]byte, 32), make([]byte, 1184), nil), uint8(1))
	f.Add(uint8(TypeTurnFin), pack(make([]byte, 1088), nil), uint8(2))
	f.Add(uint8(TypeLock), make([]byte, 32), uint8(1))
	f.Fuzz(func(t *testing.T, typ uint8, body []byte, phase uint8) {
		for _, signed := range []bool{false, true} {
			p := newPairOpt(t, signed, v02)
			dst, src := p.s, p.c
			switch phase % 3 {
			case 1: // initiator waiting for TURN-RESP
				tr, _ := p.c.StartTurn()
				_, _, _ = p.s.Open(tr)
				dst, src = p.c, p.s
				// the responder's chain was advanced by TURN-RESP; forge the next record
			case 2: // responder waiting for TURN-FIN
				tr, _ := p.c.StartTurn()
				_, _, _ = p.s.Open(tr)
			}
			if signed && dst.signer == nil {
				t.Fatal("setup")
			}
			att := src.steal(p.attackerSign)
			att.turn = nil
			rec := att.seal(RecordType(typ), body)
			_, _, _ = dst.Open(rec)
		}
	})
}

// FuzzUnpack: the length-prefixed decoder is total and round-trips.
func FuzzUnpack(f *testing.F) {
	f.Add([]byte{0, 1, 9}, 1)
	f.Fuzz(func(t *testing.T, b []byte, n int) {
		n = n % 8
		if n < 0 {
			n = -n
		}
		out, err := unpack(b, n)
		if err == nil && string(pack(out...)) != string(b) {
			t.Fatal("unpack/pack round trip failed")
		}
	})
}

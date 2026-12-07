// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// Known-answer vectors for the FK1-v3 nested key schedule and the
// length-prefixed signed-message encoding, for independent implementations.
// Regenerate (only after a deliberate, versioned change) with
//   EVA_UPDATE_VECTORS=1 go test ./fk1 -run TestVectors

type kdfVector struct {
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	RK       string   `json:"root_key"`
	SID      string   `json:"sid"`
	PrevT    string   `json:"prev_transcript"`
	Epoch    uint64   `json:"epoch"`
	KEM      []string `json:"kem_secrets"`
	X25519   string   `json:"x25519_secret"`
	Pubs     []string `json:"public_values"`
	NewRK    string   `json:"out_root_key"`
	Send     string   `json:"out_send_chain"`
	Recv     string   `json:"out_recv_chain"`
	Lock     string   `json:"out_lock_key"`
	TurnMsg  string   `json:"turn_sig_msg,omitempty"`
	RespMsg  string   `json:"resp_sig_msg,omitempty"`
	FinMsg   string   `json:"fin_sig_msg,omitempty"`
	Comments string   `json:"comment"`
}

func fill(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func vecSession(role Role, rk, sid, prevT []byte) *Session {
	s, err := NewSession(Config{Role: role, SessionID: sid, Secret: fill(9, 32), KDF: KDFNestedSHA256,
		TranscriptHash: TranscriptSHA256, DualKEM: true})
	if err != nil {
		panic(err)
	}
	s.rk = append([]byte(nil), rk...)
	copy(s.prevT[:], prevT)
	return s
}

func makeVectors() []kdfVector {
	h := hex.EncodeToString
	var out []kdfVector
	for _, c := range []struct {
		name string
		role Role
		kems [][]byte
	}{
		{"dual-kem-client", Client, [][]byte{fill(0x11, 32), fill(0x22, 32)}},
		{"dual-kem-server", Server, [][]byte{fill(0x11, 32), fill(0x22, 32)}},
		{"single-kem-client", Client, [][]byte{fill(0x11, 32)}},
	} {
		rk, sid, prevT, x := fill(0xA0, 32), fill(0xB0, 32), fill(0xC0, 32), fill(0x33, 32)
		ek, xI, ct, xR, ekR, ctI := fill(1, 1184), fill(2, 32), fill(3, 1088), fill(4, 32), fill(5, 1184), fill(6, 1088)
		pubs := [][]byte{ek, xI, ct, xR}
		if len(c.kems) == 2 {
			pubs = append(pubs, ekR, ctI)
		}
		s := vecSession(c.role, rk, sid, prevT)
		k := s.deriveEpochN(7, c.kems, x, pubs...)
		v := kdfVector{Name: c.name, Role: map[Role]string{Client: "client", Server: "server"}[c.role],
			RK: h(rk), SID: h(sid), PrevT: h(prevT), Epoch: 7, X25519: h(x),
			NewRK: h(s.rk), Send: h(k.send), Recv: h(k.recv), Lock: h(k.lock),
			Comments: "public values are given as 'byte*length'; see pubs_spec"}
		for _, kk := range c.kems {
			v.KEM = append(v.KEM, h(kk))
		}
		for _, p := range pubs {
			v.Pubs = append(v.Pubs, hex.EncodeToString(p[:1])+"*"+itoa(len(p)))
		}
		if c.name == "dual-kem-client" {
			s2 := vecSession(Client, rk, sid, prevT)
			v.TurnMsg = h(s2.turnSigMsg(Client, 7, ek, xI))
			v.RespMsg = h(s2.respSigMsg(Server, 7, cat(ek, xI), ct, xR, ekR))
			v.FinMsg = h(s2.finSigMsg(Client, 7, cat(ek, xI), ct, xR, ekR, ctI))
		}
		out = append(out, v)
	}
	return out
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestVectors(t *testing.T) {
	const path = "testdata/kdf_nested_v3.json"
	got, err := json.MarshalIndent(makeVectors(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("EVA_UPDATE_VECTORS") == "1" {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing %s (generate with EVA_UPDATE_VECTORS=1): %v", path, err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Fatal("key schedule or encoding output changed: known-answer vectors no longer match")
	}
}

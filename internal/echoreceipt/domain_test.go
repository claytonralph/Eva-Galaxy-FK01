//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package echoreceipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

func TestV1ReceiptDomain(t *testing.T) {
	var pins []Pin
	e := Export{Format: V1Format}
	for _, role := range []string{"client", "server"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, Pin{Role: role, Ed: pub, PQ: pq.PublicKey().Bytes()})
		previous := Genesis()
		for n := uint64(1); n <= 2; n++ {
			r := Receipt{Role: role, Count: n, Session: strings.Repeat("12", 32), Transcript: strings.Repeat("34", 32), Previous: previous}
			body, err := BodyFor(V1Format, r)
			if err != nil {
				t.Fatal(err)
			}
			if n == 1 && role == "client" {
				// Independently specified length-prefixed body with a zero predecessor.
				want := "001a" + hex.EncodeToString([]byte("Eva-Galaxy ECHO receipt v1")) + "0006636c69656e74" + "0020" + strings.Repeat("12", 32) + "00080000000000000001" + "0020" + strings.Repeat("34", 32) + "0020" + strings.Repeat("00", 32)
				if hex.EncodeToString(body) != want {
					t.Fatalf("body vector: %x", body)
				}
			}
			r.Ed = ed25519.Sign(priv, body)
			r.PQ, err = pq.Sign(nil, body, &mldsa.Options{Context: V1Context})
			if err != nil {
				t.Fatal(err)
			}
			previous, err = FingerprintFor(V1Format, r)
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := Fingerprint(r)
			if err != nil || legacy == previous {
				t.Fatal("fingerprint domain not separated")
			}
			e.Receipts = append(e.Receipts, r)
		}
	}
	v, err := Review(pins, e)
	if err != nil || v.Format != V1Format || v.Agreement != 2 || v.Signatures != 8 || v.Links != 2 {
		t.Fatalf("review: %+v %v", v, err)
	}
	dir := filepath.Join(t.TempDir(), "v1")
	if err := CreateLedger(dir); err != nil {
		t.Fatal(err)
	}
	for _, r := range e.Receipts {
		if err := AppendReceiptFor(V1Format, dir, pins, r); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := ReadLedgerFor(V1Format, dir, pins); err != nil || len(got.Receipts) != 4 {
		t.Fatalf("reopen v1: %v", err)
	}
	if _, err := ReadLedger(dir, pins); err == nil {
		t.Fatal("v1 ledger accepted as lab")
	}
	e.Format = Format
	if _, err = Review(pins, e); err == nil {
		t.Fatal("v1 accepted as lab")
	}
	e.Format = "unknown"
	if _, err = Review(pins, e); err == nil {
		t.Fatal("unknown domain accepted")
	}
	e.Format = V1Format
	e.Receipts[0].PQ = bytes.Repeat([]byte{0}, len(e.Receipts[0].PQ))
	if _, err = Review(pins, e); err == nil {
		t.Fatal("invalid signature accepted")
	}
}

func TestLegacyDomainNotV1(t *testing.T) {
	pins, e := sample(t, 1)
	e.Format = V1Format
	if _, err := Review(pins, e); err == nil {
		t.Fatal("lab accepted as v1")
	}
}

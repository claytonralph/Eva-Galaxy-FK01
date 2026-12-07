//go:build go1.27

package echoreceipt

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"strings"
	"testing"
)

func TestCompareViews(t *testing.T) {
	var pins []Pin
	var left, right, variant Export
	left.Format, right.Format, variant.Format = V1Format, V1Format, V1Format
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
		sign := func(n uint64, transcript, previous string) Receipt {
			r := Receipt{Role: role, Count: n, Session: strings.Repeat("12", 32), Transcript: strings.Repeat(transcript, 32), Previous: previous}
			b, err := BodyFor(V1Format, r)
			if err != nil {
				t.Fatal(err)
			}
			r.Ed = ed25519.Sign(priv, b)
			r.PQ, err = pq.Sign(nil, b, &mldsa.Options{Context: V1Context})
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		a := sign(1, "34", Genesis())
		variant.Receipts = append(variant.Receipts, sign(1, "34", Genesis()))
		b := a
		if role == "client" {
			b = sign(1, "56", Genesis())
		}
		af, err := FingerprintFor(V1Format, a)
		if err != nil {
			t.Fatal(err)
		}
		bf, err := FingerprintFor(V1Format, b)
		if err != nil {
			t.Fatal(err)
		}
		c := sign(2, "78", af)
		d := c
		if role == "client" {
			d = sign(2, "78", bf)
		}
		left.Receipts = append(left.Receipts, a, c)
		right.Receipts = append(right.Receipts, b, d)
	}
	result, err := CompareViews(pins, left, right)
	if err != nil || result.TranscriptConflicts != 1 || result.HistoryDifferences != 1 || result.Matching != 2 || len(result.Differences) != 2 {
		t.Fatalf("comparison: %+v %v", result, err)
	}
	if result.Differences[0].Verdict != "TRANSCRIPT_CONFLICT" || result.Differences[1].Verdict != "HISTORY_DIFFERENCE" {
		t.Fatal("unexpected ordering")
	}
	same, err := CompareViews(pins, left, left)
	if err != nil || same.Matching != 4 || len(same.Differences) != 0 {
		t.Fatalf("identical: %+v %v", same, err)
	}
	first := left
	first.Receipts = []Receipt{left.Receipts[0], left.Receipts[2]}
	v, err := CompareViews(pins, first, variant)
	if err != nil || v.SignatureVariants != 2 || v.TranscriptConflicts != 0 || v.HistoryDifferences != 0 {
		t.Fatalf("signature variants: %+v %v", v, err)
	}
	short := right
	short.Receipts = right.Receipts[:1]
	partial, err := CompareViews(pins, left, short)
	if err != nil || partial.OnlyLeft != 3 || partial.TranscriptConflicts != 1 {
		t.Fatalf("partial: %+v %v", partial, err)
	}
	invalid := right
	invalid.Receipts = append([]Receipt(nil), right.Receipts...)
	invalid.Receipts[0].Ed = make([]byte, 64)
	if _, err := CompareViews(pins, left, invalid); err == nil {
		t.Fatal("unverified view accepted")
	}
	if _, err := CompareViews(pins, left, Export{Format: V1Format}); err == nil {
		t.Fatal("empty view accepted")
	}
	if _, err := Review(pins, Export{Format: V1Format, Receipts: []Receipt{left.Receipts[0], right.Receipts[0]}}); err == nil {
		t.Fatal("ordered ledger accepted branch")
	}
}

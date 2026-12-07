//go:build go1.27

package echoreceipt

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLedgerRoundTrip(t *testing.T) {
	pins, sample := sample(t, 1)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := CreateLedger(dir); err != nil {
		t.Fatal(err)
	}
	if err := CreateLedger(dir); err == nil {
		t.Fatal("existing directory accepted")
	}
	for _, r := range sample.Receipts {
		if err := AppendReceipt(dir, pins, r); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := ReadLedger(dir, pins)
	if err != nil || !reflect.DeepEqual(sample, loaded) {
		t.Fatalf("reopen mismatch: %v", err)
	}
	v, err := Review(pins, loaded)
	if err != nil || v.Agreement != 8 || v.Signatures != 32 || v.Links != 14 {
		t.Fatalf("review: %+v %v", v, err)
	}
	first := filepath.Join(dir, recordName(1))
	before, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := AppendReceipt(dir, pins, sample.Receipts[0]); err == nil {
		t.Fatal("duplicate accepted")
	}
	after, err := os.ReadFile(first)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("prior record changed")
	}
	if err := os.Remove(filepath.Join(dir, recordName(2))); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLedger(dir, pins); err == nil {
		t.Fatal("sequence gap accepted")
	}
}

func TestReceiptEncoding(t *testing.T) {
	_, s := sample(t, 1)
	r := s.Receipts[0]
	b, err := EncodeReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeReceipt(b)
	if err != nil || !reflect.DeepEqual(r, got) {
		t.Fatalf("decode: %v", err)
	}
	if _, err := DecodeReceipt(bytes.TrimSpace(b)); err == nil {
		t.Fatal("noncanonical record accepted")
	}
	if _, err := DecodeReceipt(b[:len(b)/2]); err == nil {
		t.Fatal("partial record accepted")
	}
}

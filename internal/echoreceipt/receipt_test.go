//go:build go1.27

package echoreceipt

import (
	"fmt"
	"path/filepath"
	"testing"
)

func sample(t *testing.T, n int) ([]Pin, Export) {
	t.Helper()
	base := filepath.Join("..", "..", "evidence", "echo-receipts", fmt.Sprintf("run-%d", n))
	var p []Pin
	var e Export
	if err := Read(filepath.Join(base, "trusted-sample-pins.json"), &p); err != nil {
		t.Fatal(err)
	}
	if err := Read(filepath.Join(base, "epoch-receipts.json"), &e); err != nil {
		t.Fatal(err)
	}
	return p, e
}
func TestSavedLocalSessions(t *testing.T) {
	for n := 1; n <= 2; n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p, e := sample(t, n)
			v, err := Review(p, e)
			if err != nil || v.Agreement != 8 || v.Signatures != 32 || v.Links != 14 || v.Conflict != 0 || v.Incomplete != 0 {
				t.Fatalf("%+v %v", v, err)
			}
		})
	}
}
func TestOnePartyExport(t *testing.T) {
	p, e := sample(t, 1)
	var rs []Receipt
	for _, r := range e.Receipts {
		if r.Role == "client" {
			rs = append(rs, r)
		}
	}
	e.Receipts = rs
	v, err := Review(p, e)
	if err != nil || v.Incomplete != 8 || v.Links != 7 || v.Signatures != 16 {
		t.Fatalf("%+v %v", v, err)
	}
}
func TestEmptyExport(t *testing.T) {
	p, e := sample(t, 1)
	e.Receipts = nil
	v, err := Review(p, e)
	if err != nil || len(v.Checkpoints) != 0 || v.Signatures != 0 {
		t.Fatalf("%+v %v", v, err)
	}
}

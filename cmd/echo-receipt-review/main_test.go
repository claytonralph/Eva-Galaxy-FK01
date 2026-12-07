//go:build go1.27

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoreceipt"
)

func TestPublicPinReview(t *testing.T) {
	root := "../../evidence/echo-receipts/run-1"
	pinFile := filepath.Join(root, "trusted-sample-pins.json")
	var pins []echoreceipt.Pin
	if err := echoreceipt.Read(pinFile, &pins); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, p := range pins {
		der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(p.Ed))
		if err != nil {
			t.Fatal(err)
		}
		b := append(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EVA-GALAXY ML-DSA-65 PUBLIC KEY", Bytes: p.PQ})...)
		if err := os.WriteFile(filepath.Join(dir, p.Role+".pub"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	client, server := filepath.Join(dir, "client.pub"), filepath.Join(dir, "server.pub")
	receipts := filepath.Join(root, "epoch-receipts.json")
	var legacy, direct bytes.Buffer
	if err := run([]string{pinFile, receipts}, &legacy); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-pub", client, server, receipts}, &direct); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(legacy.Bytes(), direct.Bytes()) {
		t.Fatal("public PEM review differs from historical JSON pin review")
	}
	var export echoreceipt.Export
	if err := echoreceipt.Read(receipts, &export); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(dir, "ledger")
	if err := echoreceipt.CreateLedger(ledger); err != nil {
		t.Fatal(err)
	}
	for _, r := range export.Receipts {
		if err := echoreceipt.AppendReceipt(ledger, pins, r); err != nil {
			t.Fatal(err)
		}
	}
	direct.Reset()
	if err := run([]string{"-ledger", "-pub", client, server, ledger}, &direct); err != nil || !bytes.Equal(legacy.Bytes(), direct.Bytes()) {
		t.Fatalf("ledger public pin review: %v", err)
	}
	if err := run([]string{"-ledger-v1", "-pub", client, server, ledger}, &direct); err == nil {
		t.Fatal("historical ledger accepted under v1 domain")
	}
	if err := run([]string{"-pub", server, client, receipts}, &direct); err == nil {
		t.Fatal("incorrect role assignment accepted")
	}
	if err := run([]string{"-pub", client, client, receipts}, &direct); err == nil {
		t.Fatal("duplicate pins accepted")
	}
	b, err := os.ReadFile(client)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"extra": append(append([]byte(nil), b...), '\n'), "oversize": make([]byte, 8193), "empty": nil} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".pub")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := echoreceipt.ReadPublicPin("client", path); err == nil {
				t.Fatal("invalid public pin accepted")
			}
		})
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

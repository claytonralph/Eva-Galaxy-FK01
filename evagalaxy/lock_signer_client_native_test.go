//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

func TestLockSignerClientEncryptedProcess(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {
		requireNative(t)
		t.Skip("native signer executable not supplied")
	}
	dir := t.TempDir()
		if err := os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
	key, pub, unlock := filepath.Join(dir, "identity.key"), filepath.Join(dir, "identity.pub"), filepath.Join(dir, "storage.key")
	if err := GenerateStorageKey(unlock); err != nil {
		t.Fatal(err)
	}
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.SaveProtectedNew(key, pub, unlock); err != nil {
		t.Fatal(err)
	}
	id = nil
	ed, pq, err := LoadPeerKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	c, err := StartLockSignerClient(exe, key, unlock, fk1.Server, ed, pq, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newLockRequest(t, fk1.Server)
	for i := 0; i < 24; i++ {
		r.Epoch = uint64(i)
		sig, err := c.SignLock(context.Background(), r)
		if err != nil || !VerifyLockSignature(ed, pq, r, sig) {
			t.Fatalf("verified confirmation %d: %v", i, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := StartLockSignerClient(exe, key, unlock, fk1.Server, other.Public(), other.PQPublic(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	r = newLockRequest(t, fk1.Server)
	if _, err := wrong.SignLock(context.Background(), r); !errors.Is(err, ErrLockSignerUnavailable) {
		t.Fatal("incorrect public pins", err)
	}
	select {
	case <-wrong.done:
	case <-time.After(5 * time.Second):
		t.Fatal("retired child not reaped")
	}
	t.Log("24 verified encrypted-identity confirmations through the bounded client; incorrect public pins refused")
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

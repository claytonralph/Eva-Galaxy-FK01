//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// Local receive-side E-C1 regression adapted from the supplied Series B.
func TestLockSRejectsEpochZeroApplicationData(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {
		requireNative(t)
		t.Skip("native signer executable not supplied")
	}
	type endpoint struct {
		id    *Identity
		child *LockSignerClient
	}
	provision := func(role fk1.Role) endpoint {
		t.Helper()
		id, err := GeneratePQIdentity()
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		key, pub, unlock := filepath.Join(dir, "id.key"), filepath.Join(dir, "id.pub"), filepath.Join(dir, "storage.key")
		if err := GenerateStorageKey(unlock); err != nil {
			t.Fatal(err)
		}
		if err := id.SaveProtectedNew(key, pub, unlock); err != nil {
			t.Fatal(err)
		}
		child, err := StartLockSignerClient(exe, key, unlock, role, id.Public(), id.PQPublic(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Close() })
		return endpoint{id, child}
	}
	c, s := provision(fk1.Client), provision(fk1.Server)
	config := func(a, b endpoint) Config {
		cfg := fastCfg(a.id, b.id)
		cfg.LockS, cfg.LockSigner = true, a.child
		cfg.Identity = nil
		cfg.TurnInterval, cfg.LockTimeout, cfg.MaxUnconfirmedAge = 10*time.Second, 4*time.Second, 20*time.Second
		return cfg
	}
	scfg, ccfg := config(s, c), config(c, s)
	ln, err := Listen("tcp", "127.0.0.1:0", scfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	result := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		_, err = conn.Recv()
		if err == nil {
			result <- errors.New("epoch-0 application data was released")
			return
		}
		result <- err
	}()
	conn, err := Dial("tcp", ln.Addr().String(), ccfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.mu.Lock()
	if e := conn.sendEpochLocked(); e != 0 {
		conn.mu.Unlock()
		t.Fatalf("required epoch-zero regression did not exercise intended state: %d", e)
	}
	rec, err := conn.sess.Seal([]byte("synthetic epoch-0 sample"))
	if err != nil {
		conn.mu.Unlock()
		t.Fatal("local fixture failed:", err)
	}
	conn.enqueueDataLocked(rec, len("synthetic epoch-0 sample"))
	conn.cond.Broadcast()
	conn.mu.Unlock()
	select {
	case err := <-result:
		if !errors.Is(err, ErrProfile) {
			t.Fatalf("receiver did not reject epoch-0 application data with ErrProfile: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("receiver neither rejected nor released epoch-0 data")
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

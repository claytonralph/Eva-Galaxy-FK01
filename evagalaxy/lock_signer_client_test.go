//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// The test child exercises only disposable local identities and inherited pipes.
func TestLockSignerClientHelper(t *testing.T) {
	mode := os.Getenv("EVA_SIGNER_CLIENT_TEST_CHILD")
	if mode == "" {
		return
	}
	if mode == "idle" {
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	id, err := LoadIdentity(os.Getenv("EVA_SIGNER_CLIENT_TEST_KEY"))
	if err != nil {
		os.Exit(2)
	}
	s, err := NewLockSigner(id, fk1.Client)
	if err != nil {
		os.Exit(2)
	}
	if err = ServeLockSigner(os.Stdin, os.Stdout, s); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestLockSignerClientTimeout(t *testing.T) {
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockSignerClientHelper$")
	cmd.Env = append(os.Environ(), "EVA_SIGNER_CLIENT_TEST_CHILD=idle")
	c, err := startLockSignerClient(cmd, fk1.Client, id.Public(), id.PQPublic(), 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newLockRequest(t, fk1.Client)
	if _, err = c.SignLock(context.Background(), r); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err = c.SignLock(context.Background(), r); !errors.Is(err, ErrLockSignerUnavailable) {
		t.Fatal(err)
	}
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("child not reaped")
	}
}

func TestLockSignerClientConcurrent(t *testing.T) {
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "test.key")
	pub := filepath.Join(dir, "test.pub")
	if err := id.Save(key, pub); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockSignerClientHelper$")
	cmd.Env = append(os.Environ(), "EVA_SIGNER_CLIENT_TEST_CHILD=sign", "EVA_SIGNER_CLIENT_TEST_KEY="+key)
	c, err := startLockSignerClient(cmd, fk1.Client, id.Public(), id.PQPublic(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newLockRequest(t, fk1.Client)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		request := r
		request.Epoch = uint64(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			sig, err := c.SignLock(context.Background(), request)
			if err != nil || !VerifyLockSignature(id.Public(), id.PQPublic(), request, sig) {
				t.Errorf("confirmation failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if _, err := c.SignLock(context.Background(), r); !errors.Is(err, ErrLockSignerConflict) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.Epoch = 12
	if _, err := c.SignLock(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := c.SignLock(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignLock(context.Background(), r); !errors.Is(err, ErrLockSignerUnavailable) {
		t.Fatal(err)
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

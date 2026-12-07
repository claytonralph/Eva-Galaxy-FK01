//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

func TestLockSignerNetworkApplication(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {
		requireNative(t)
		t.Skip("native signer executable not supplied")
	}
	for _, apex := range []bool{false, true} {
		t.Run(fmt.Sprintf("apex=%v", apex), func(t *testing.T) {
			type endpoint struct {
				id *Identity
				child *LockSignerClient
			}
			provision := func(role fk1.Role) endpoint {
				t.Helper()
				id, err := GeneratePQIdentity()
				if err != nil { t.Fatal(err) }
				dir := t.TempDir()
		if err := os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
				key, pub, unlock := filepath.Join(dir, "id.key"), filepath.Join(dir, "id.pub"), filepath.Join(dir, "storage.key")
				if err := GenerateStorageKey(unlock); err != nil { t.Fatal(err) }
				if err := id.SaveProtectedNew(key, pub, unlock); err != nil { t.Fatal(err) }
				child, err := StartLockSignerClient(exe, key, unlock, role, id.Public(), id.PQPublic(), time.Second)
				if err != nil { t.Fatal(err) }
				t.Cleanup(func() { if err := child.Close(); err != nil { t.Error(err) } })
				return endpoint{id, child}
			}
			c, s := provision(fk1.Client), provision(fk1.Server)
			config := func(a, b endpoint) Config {
				cfg := fastCfg(a.id, b.id)
				cfg.LockS, cfg.LockSigner, cfg.OpeningPQ = true, a.child, apex
				cfg.Identity = nil
				cfg.TurnInterval, cfg.LockTimeout, cfg.MaxUnconfirmedAge = 10*time.Second, 4*time.Second, 20*time.Second
				return cfg
			}
			scfg, ccfg := config(s, c), config(c, s)
			ln, err := Listen("tcp", "127.0.0.1:0", scfg)
			if err != nil { t.Fatal(err) }
			defer ln.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil { done <- err; return }
				defer conn.Close()
				for i := 0; i < 8; i++ {
					m, err := conn.Recv()
					if err != nil { done <- err; return }
					if st := conn.Stats(); m.Epoch == 0 || m.Epoch >= st.AuthenticatedEpochs || st.Profile != scfg.lockProfile() {
						done <- fmt.Errorf("unexpected server acceptance state")
						return
					}
					if err := conn.Send(m.Data); err != nil { done <- err; return }
				}
				m,err:=conn.Recv()
				if err!=nil||string(m.Data)!="final locally pending sample"{done<-fmt.Errorf("final confirmed sample: %v",err);return}
				_, err = conn.Recv()
				done <- err
			}()
			conn, err := Dial("tcp", ln.Addr().String(), ccfg)
			if err != nil { t.Fatal(err) }
			defer conn.Close()
			deadline := time.Now().Add(3*time.Second)
			for conn.Stats().AuthenticatedEpochs == 0 && time.Now().Before(deadline) {
				if err := conn.Err(); err != nil { t.Fatal(err) }
				time.Sleep(10*time.Millisecond)
			}
			if st := conn.Stats(); st.AuthenticatedEpochs != 1 || st.SendEpoch != 1 || st.RecvEpoch != 1 {
				t.Fatal("E-C1: initial authenticated turn did not complete before traffic", st)
			}
			for i := 0; i < 8; i++ {
				msg := fmt.Sprintf("ordinary LOCK-S network sample %d", i)
				if err := conn.Send([]byte(msg)); err != nil { t.Fatal(err) }
				m, err := conn.Recv()
				if err != nil || string(m.Data) != msg { t.Fatal("reply mismatch", err) }
				if st := conn.Stats(); m.Epoch == 0 || m.Epoch >= st.AuthenticatedEpochs || st.Profile != ccfg.lockProfile() {
					t.Fatal("unexpected client acceptance state", st)
				}
			}
			if err:=conn.Send([]byte("final locally pending sample"));err!=nil{t.Fatal(err)}
			ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second)
			result,err:=conn.CloseGraceful(ctx);cancel()
			if err!=nil||result.UnresolvedSentBytes!=0||result.PendingRecvBytes!=0||result.PeerAgreedSentBytes!=result.SentBytes{t.Fatal("graceful final turn",result,err)}
			select {
			case err := <-done:
				if !errors.Is(err, ErrPeerClosed) { t.Fatal("server shutdown", err) }
			case <-time.After(10 * time.Second):
				t.Fatal("server did not close")
			}
			t.Log("8 ordered signed-confirmed TCP replies; initial authenticated turn, nonzero application epochs and graceful final pending message")
		})
	}
}

func TestLockSignerNetworkExplicitConfig(t *testing.T) {
	a, err := GeneratePQIdentity()
	if err != nil { t.Fatal(err) }
	b, err := GeneratePQIdentity()
	if err != nil { t.Fatal(err) }
	cfg := fastCfg(a, b)
	legacy, err := cfg.withDefaults()
	if err != nil || legacy.alpn() != "eva-galaxy/0.2+mldsa65" {
		t.Fatal("legacy configuration changed", err)
	}
	cfg.LockS = true
	if _, err := cfg.withDefaults(); err == nil {
		t.Fatal("signed profile without signer was accepted")
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

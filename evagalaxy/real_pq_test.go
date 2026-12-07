// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
)

// Exercise the real compiled PQ implementation with ordinary local traffic.
func TestRealPQIdentityRoundTrip(t *testing.T) {
	if !PQAvailable() || PQScheme() != "mldsa65" {
		t.Fatal("real ML-DSA unavailable")
	}
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	k, p := filepath.Join(d, "sample.key"), filepath.Join(d, "sample.pub")
	if err := id.Save(k, p); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadIdentity(k)
	if err != nil {
		t.Fatal(err)
	}
	ed, pq, err := LoadPeerKeys(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(pq) != 1952 || !bytes.Equal(pq, loaded.PQPublic()) || !bytes.Equal(pq, id.PQPublic()) || !ed.Equal(id.Public()) {
		t.Fatal("identity round trip")
	}
	t.Logf("real %s key round trip, %d public key bytes", PQScheme(), len(pq))
}

func TestRealPQConfirmedDelivery(t *testing.T) {
	if !PQAvailable() || PQScheme() != "mldsa65" {
		t.Fatal("real ML-DSA unavailable")
	}
	s, c := ids(t, true)
	cli, srv := pipePair(t, fastCfg(c, s), fastCfg(s, c), nil)
	if cli.Stats().Profile != "eva-galaxy/0.2+mldsa65" || srv.Stats().Profile != cli.Stats().Profile {
		t.Fatal("unexpected profile")
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 8; i++ {
			m, err := srv.Recv()
			if err != nil {
				done <- err
				return
			}
			if err = srv.Send(m.Data); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 8; i++ {
		payload := []byte(fmt.Sprintf("ordinary sample record %d", i))
		if err := cli.Send(payload); err != nil {
			t.Fatal(err)
		}
		m, err := cli.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(m.Data, payload) {
			t.Fatal("reply mismatch")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a, b := cli.Stats(), srv.Stats()
	if a.ConfirmedEpochs < 2 || b.ConfirmedEpochs < 2 {
		t.Fatal("expected multiple confirmed epochs")
	}
	t.Logf("profile=%s records=8 client_confirmed=%d server_confirmed=%d client_turns=%d server_turns=%d", a.Profile, a.ConfirmedEpochs, b.ConfirmedEpochs, a.TurnsStarted, b.TurnsStarted)
}

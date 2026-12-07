//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

func TestLockSignerFK1Native(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {
		requireNative(t)
		t.Skip("native signer executable not supplied")
	}
	type endpoint struct {
		id     *Identity
		child  *LockSignerClient
		turn   fk1.Signer
		verify fk1.Verifier
	}
	provision := func(role fk1.Role) endpoint {
		t.Helper()
		id, err := GeneratePQIdentity()
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
		key, pub, unlock := filepath.Join(dir, "id.key"), filepath.Join(dir, "id.pub"), filepath.Join(dir, "storage.key")
		if err := GenerateStorageKey(unlock); err != nil {
			t.Fatal(err)
		}
		if err := id.SaveProtectedNew(key, pub, unlock); err != nil {
			t.Fatal(err)
		}
		child, err := StartLockSignerClient(exe, key, unlock, role, id.Public(), id.PQPublic(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := child.Close(); err != nil {
				t.Error(err)
			}
		})
		// Existing TURN operations still use the disposable in-process identity.
		ps, _, err := pqImpl.signer(id.pqSeed)
		if err != nil {
			t.Fatal(err)
		}
		pv, err := pqImpl.verifier(id.PQPublic())
		if err != nil {
			t.Fatal(err)
		}
		return endpoint{id, child, fk1.CompositeSigner{Label: pqContext, A: ps, B: fk1.Ed25519IdentityFromKey(id.priv)}, fk1.CompositeVerifier{Label: pqContext, A: pv, B: fk1.Ed25519Verifier(id.Public())}}
	}
	c, s := provision(fk1.Client), provision(fk1.Server)
	sid, secret := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(sid); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	build := func(role fk1.Role, a, b endpoint) *fk1.Session {
		session, err := fk1.NewSession(fk1.Config{Role: role, SessionID: sid, Secret: secret, Identity: a.turn, PeerIdentity: b.verify, DualKEM: true, KDF: fk1.KDFNestedSHA256, LockSign: a.child.SignConfirmation, LockVerify: ConfirmationVerifier(b.id.Public(), b.id.PQPublic())})
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	a, b := build(fk1.Client, c, s), build(fk1.Server, s, c)
	for e := uint64(0); e < 24; e++ {
		for _, pair := range [][2]*fk1.Session{{a, b}, {b, a}} {
			rec, err := pair[0].Seal([]byte("local acceptance sample"))
			if err != nil {
				t.Fatal(err)
			}
			d, _, err := pair[1].OpenDelivery(rec)
			if err != nil || d == nil || !bytes.Equal(d.Data, []byte("local acceptance sample")) || pair[1].IsConfirmed(d.Epoch) {
				t.Fatal("unexpected tentative delivery", err)
			}
		}
		from, to := a, b
		if e%2 != 0 {
			from, to = to, from
		}
		rec, err := from.StartTurn()
		if err != nil {
			t.Fatal(err)
		}
		q := [][]byte{rec}
		for step := 0; len(q) > 0; step++ {
			if step > 8 {
				t.Fatal("turn did not converge")
			}
			var next [][]byte
			for _, r := range q {
				_, reply, err := to.Open(r)
				if err != nil {
					t.Fatal(err)
				}
				next = append(next, reply...)
			}
			q = next
			from, to = to, from
		}
		if a.AuthenticatedEpochs() != e+1 || b.AuthenticatedEpochs() != e+1 {
			t.Fatal("agreement count")
		}
	}
	t.Log("24 completed dual-KEM turns and 48 tentative-then-confirmed messages with native child LOCK signatures")
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

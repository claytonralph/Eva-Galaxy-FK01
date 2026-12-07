// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveNewIdentityLifecycle(t *testing.T) {
	for _, pq := range []bool{false, true} {
		name := "classical"
		gen := GenerateIdentity
		if pq {
			name = "composite"
			gen = GeneratePQIdentity
		}
		t.Run(name, func(t *testing.T) {
			if pq && !PQAvailable() {
				t.Skip("PQ unavailable")
			}
			id, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			d := t.TempDir()
			k, p := filepath.Join(d, "a.key"), filepath.Join(d, "a.pub")
			if err = id.SaveNew(k, p); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(k)
			if err != nil {
				t.Fatal(err)
			}
			public, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadIdentity(k)
			if err != nil {
				t.Fatal(err)
			}
			ed, post, err := LoadPeerKeys(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(loaded.Public(), ed) || !bytes.Equal(loaded.PQPublic(), post) || !bytes.Equal(ed, id.Public()) || !bytes.Equal(post, id.PQPublic()) {
				t.Fatal("pair mismatch")
			}
			other, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			if err = other.SaveNew(k, p); !errors.Is(err, os.ErrExist) {
				t.Fatalf("expected existing-file error: %v", err)
			}
			after, err := os.ReadFile(k)
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("private key changed")
			}
			after, err = os.ReadFile(p)
			if err != nil || !bytes.Equal(public, after) {
				t.Fatal("public key changed")
			}
			k2 := filepath.Join(d, "b.key")
			if err = other.SaveNew(k2, p); !errors.Is(err, os.ErrExist) {
				t.Fatalf("expected public collision: %v", err)
			}
			if _, err = os.Stat(k2); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial private file remains: %v", err)
			}
			after, err = os.ReadFile(p)
			if err != nil || !bytes.Equal(public, after) {
				t.Fatal("public key changed on collision")
			}
			if runtime.GOOS != "windows" {
				st, err := os.Stat(k)
				if err != nil {
					t.Fatal(err)
				}
				if st.Mode().Perm()&0077 != 0 {
					t.Fatal("private file accessible to group or others")
				}
			}
		})
	}
}

func TestSaveIdentityReconciled(t *testing.T) {
	for _, pq := range []bool{false, true} {
		name, gen := "classical", GenerateIdentity
		if pq {
			name, gen = "composite", GeneratePQIdentity
		}
		t.Run(name, func(t *testing.T) {
			if pq && !PQAvailable() {
				t.Skip("PQ unavailable")
			}
			id, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			d := t.TempDir()
			k, p := filepath.Join(d, "identity.key"), filepath.Join(d, "identity.pub")
			if err := id.Save(k, p); err != nil {
				t.Fatal(err)
			}
			beforeK, err := os.ReadFile(k)
			if err != nil {
				t.Fatal(err)
			}
			beforeP, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			other, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			if err := other.Save(k, p); !errors.Is(err, os.ErrExist) {
				t.Fatalf("legacy API replaced pair: %v", err)
			}
			for path, before := range map[string][]byte{k: beforeK, p: beforeP} {
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("existing file changed: %s", path)
				}
			}
			collision := filepath.Join(d, "same")
			if err := id.SaveNew(collision, collision); !errors.Is(err, os.ErrExist) {
				t.Fatalf("same path accepted: %v", err)
			}
			if _, err := os.Stat(collision); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("same path reservation remains: %v", err)
			}
			missing := filepath.Join(d, "missing", "identity.pub")
			fresh := filepath.Join(d, "fresh.key")
			if err := id.Save(fresh, missing); err == nil {
				t.Fatal("missing parent accepted")
			}
			if _, err := os.Stat(fresh); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial reservation remains: %v", err)
			}
		})
	}
}

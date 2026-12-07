// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"
)

func TestCheckIdentityPair(t *testing.T) {
	for _, pq := range []bool{false, true} {
		name, gen := "classical", GenerateIdentity
		if pq {
			name, gen = "composite", GeneratePQIdentity
		}
		t.Run(name, func(t *testing.T) {
			if pq && !PQAvailable() {
				t.Skip("PQ unavailable")
			}
			d := t.TempDir()
			k, p := filepath.Join(d, "identity.key"), filepath.Join(d, "identity.pub")
			id, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			if err := id.SaveNew(k, p); err != nil {
				t.Fatal(err)
			}
			info, err := CheckIdentityPair(k, p)
			if err != nil || info.Classical != Fingerprint(id.Public()) || info.EdSHA256 != fmt.Sprintf("%x", sha256.Sum256(id.Public())) {
				t.Fatalf("pair: %v", err)
			}
			if pq && info.PQSHA256 != fmt.Sprintf("%x", sha256.Sum256(id.PQPublic())) {
				t.Fatal("wrong PQ fingerprint")
			}
			if !pq && info.PQSHA256 != "" {
				t.Fatal("unexpected PQ fingerprint")
			}
			if _, err := CheckIdentityPair(k, filepath.Join(d, "missing.pub")); err == nil {
				t.Fatal("missing file accepted")
			}
			other, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			k2, p2 := filepath.Join(d, "other.key"), filepath.Join(d, "other.pub")
			if err := other.SaveNew(k2, p2); err != nil {
				t.Fatal(err)
			}
			if _, err := CheckIdentityPair(k, p2); err == nil {
				t.Fatal("different identity accepted")
			}
		})
	}
}

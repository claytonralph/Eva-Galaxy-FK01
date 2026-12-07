//go:build unix

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateIdentityPermissions(t *testing.T) {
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
			k, p := filepath.Join(d, "a.key"), filepath.Join(d, "a.pub")
			if err := id.SaveNew(k, p); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []os.FileMode{0644, 0640, 0620, 0601, 0666} {
				if err := os.Chmod(k, mode); err != nil {
					t.Fatal(err)
				}
				if _, err := LoadIdentity(k); err == nil {
					t.Fatalf("accepted private mode %o", mode)
				}
			}
			for _, mode := range []os.FileMode{0600, 0400} {
				if err := os.Chmod(k, mode); err != nil {
					t.Fatal(err)
				}
				if _, err := CheckIdentityPair(k, p); err != nil {
					t.Fatalf("mode %o: %v", mode, err)
				}
			}
		})
	}
}

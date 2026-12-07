// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedIdentity(t *testing.T) {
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
			k := filepath.Join(d, "a.key")
			p := filepath.Join(d, "a.pub")
			u := filepath.Join(d, "unlock")
			v := filepath.Join(d, "other")
			for _, path := range []string{u, v} {
				if err := GenerateStorageKey(path); err != nil {
					t.Fatal(err)
				}
			}
			originalKey, err := os.ReadFile(u)
			if err != nil {
				t.Fatal(err)
			}
			if err := GenerateStorageKey(u); err == nil {
				t.Fatal("storage key replaced")
			}
			after, err := os.ReadFile(u)
			if err != nil || !bytes.Equal(after, originalKey) {
				t.Fatal("storage key changed")
			}
			id, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			if err := id.SaveProtectedNew(k, p, u); err != nil {
				t.Fatal(err)
			}
			if _, err := CheckProtectedIdentityPair(k, p, u); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(k)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(b, []byte(storageHeader)) || bytes.Contains(b, []byte("-----BEGIN PRIVATE KEY-----")) {
				t.Fatal("not protected envelope")
			}
			if _, err := LoadIdentity(k); err == nil {
				t.Fatal("plaintext loader accepted protected identity")
			}
			if _, err := LoadProtectedIdentity(k, v); err == nil {
				t.Fatal("wrong storage key accepted")
			}
			if err := id.SaveProtectedNew(k, p, u); err == nil {
				t.Fatal("identity replaced")
			}
			after, err = os.ReadFile(k)
			if err != nil || !bytes.Equal(b, after) {
				t.Fatal("protected identity changed")
			}
			plainK, plainP := filepath.Join(d, "plain.key"), filepath.Join(d, "plain.pub")
			if err := id.SaveNew(plainK, plainP); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadProtectedIdentity(plainK, u); err == nil {
				t.Fatal("protected loader accepted plaintext")
			}
			k2, p2 := filepath.Join(d, "b.key"), filepath.Join(d, "b.pub")
			if err := id.SaveProtectedNew(k2, p2, u); err != nil {
				t.Fatal(err)
			}
			b2, err := os.ReadFile(k2)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(b, b2) {
				t.Fatal("repeated envelope")
			}
			for label, data := range map[string][]byte{"short": b[:len(storageHeader)+1], "oversize": make([]byte, 8193), "invalid": append([]byte(nil), b...)} {
				t.Run(label, func(t *testing.T) {
					if label == "invalid" {
						data[len(data)-1] ^= 1
					}
					path := filepath.Join(d, "invalid.key")
					if err := os.WriteFile(path, data, 0600); err != nil {
						t.Fatal(err)
					}
					if _, err := LoadProtectedIdentity(path, u); err == nil {
						t.Fatal("invalid envelope accepted")
					}
				})
			}
		})
	}
}

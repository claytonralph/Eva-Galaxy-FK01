// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalIdentityFiles(t *testing.T) {
	for _, composite := range []bool{false, true} {
		name, generate := "classical", GenerateIdentity
		if composite {
			name, generate = "composite", GeneratePQIdentity
		}
		t.Run(name, func(t *testing.T) {
			if composite && !PQAvailable() {
				t.Skip("PQ unavailable")
			}
			id, err := generate()
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			k, p := filepath.Join(dir, "a.key"), filepath.Join(dir, "a.pub")
			if err = id.SaveNew(k, p); err != nil {
				t.Fatal(err)
			}
			if _, err = CheckIdentityPair(k, p); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{k, p} {
				original, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				for name, b := range map[string][]byte{"empty": nil, "oversize": make([]byte, 8193), "extra-whitespace": append(append([]byte(nil), original...), '\n')} {
					t.Run(filepath.Ext(path)+"/"+name, func(t *testing.T) {
						candidate := filepath.Join(dir, "candidate")
						if err := os.WriteFile(candidate, b, 0600); err != nil {
							t.Fatal(err)
						}
						if path == k {
							if _, err := LoadIdentity(candidate); err == nil {
								t.Fatal("invalid private identity accepted")
							}
						} else {
							if _, _, err := LoadPeerKeys(candidate); err == nil {
								t.Fatal("invalid public identity accepted")
							}
							if _, err := LoadPeer(candidate); err == nil {
								t.Fatal("invalid public identity accepted by classical accessor")
							}
						}
					})
				}
			}
		})
	}
}

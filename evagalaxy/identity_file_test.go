// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityRegularFiles(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	k, p := filepath.Join(d, "a.key"), filepath.Join(d, "a.pub")
	if err := id.SaveNew(k, p); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckIdentityPair(k, p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(d); err == nil {
		t.Fatal("private directory accepted")
	}
	if _, _, err := LoadPeerKeys(d); err == nil {
		t.Fatal("public directory accepted")
	}
	for _, item := range []struct {
		path    string
		private bool
	}{{k, true}, {p, false}} {
		link := item.path + ".link"
		if err := os.Symlink(item.path, link); err != nil {
			t.Logf("symlink unavailable: %v", err)
			continue
		}
		if item.private {
			if _, err := LoadIdentity(link); err == nil {
				t.Fatal("private symlink accepted")
			}
		} else {
			if _, _, err := LoadPeerKeys(link); err == nil {
				t.Fatal("public symlink accepted")
			}
		}
	}
}

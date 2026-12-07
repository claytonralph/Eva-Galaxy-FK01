// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

func TestVersionInformation(t *testing.T) {
	var b bytes.Buffer
	if err := writeVersion([]string{"-json"}, &b); err != nil {
		t.Fatal(err)
	}
	var v versionInfo
	if err := json.Unmarshal(b.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Version != evagalaxy.Version || v.Protocol != "eva-galaxy/0.2" || v.Confirmation != "legacy-mac" || v.SigningBoundary != "in-process" || !v.Experimental || v.OS != runtime.GOOS || v.Arch != runtime.GOARCH || v.PQAvailable != evagalaxy.PQAvailable() {
		t.Fatalf("incorrect capability report: %+v", v)
	}
	b.Reset()
	if err := writeVersion(nil, &b); err != nil || b.Len() == 0 {
		t.Fatal("missing text banner", err)
	}
	for _, args := range [][]string{{"-unknown"}, {"-json", "extra"}} {
		b.Reset()
		if err := writeVersion(args, &b); err == nil || b.Len() != 0 {
			t.Fatal("accepted invalid version arguments")
		}
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

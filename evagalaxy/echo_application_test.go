// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"testing"
	"time"
)

func TestEchoApplicationDataAndObservation(t *testing.T) {
	s, c := ids(t, true)
	for _, enabled := range []bool{false, true} {
		cc, sc := fastCfg(c, s), fastCfg(s, c)
		cc.EchoConsent, sc.EchoConsent = enabled, enabled
		cli, srv := pipePair(t, cc, sc, nil)
		payload := []byte{1, 0, 255, 42}
		if err := cli.Send(payload); err != nil {
			t.Fatal(err)
		}
		m, err := srv.Recv()
		if err != nil || !bytes.Equal(m.Data, payload) {
			t.Fatalf("application round trip: %v", err)
		}
		if !enabled {
			if _, ok := srv.EchoObservation(); ok {
				t.Fatal("observation exposed without consent")
			}
		} else {
			deadline := time.Now().Add(2 * time.Second)
			for {
				a, aok := cli.EchoObservation()
				b, bok := srv.EchoObservation()
				if aok && bok && a.Count == b.Count {
					if a != b || a.Count <= m.Epoch {
						t.Fatal("confirmed observation mismatch")
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no matching confirmed observation")
				}
				time.Sleep(time.Millisecond)
			}
		}
		cli.Close()
		if _, ok := cli.EchoObservation(); ok {
			t.Fatal("observation exposed after close")
		}
		srv.Close()
	}
}

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"testing"
	"time"
)

func TestEchoHistoryBound(t *testing.T) {
	var h observationHistory
	for n := uint64(1); n <= EchoHistoryLimit+2; n++ {
		h.add(ConfirmedObservation{Count: n, Transcript: [32]byte{byte(n)}})
	}
	for _, n := range []uint64{0, 1, 2, EchoHistoryLimit + 3} {
		if _, ok := h.at(n); ok {
			t.Fatalf("unavailable count %d returned", n)
		}
	}
	for n := uint64(3); n <= EchoHistoryLimit+2; n++ {
		o, ok := h.at(n)
		if !ok || o.Count != n || o.Transcript[0] != byte(n) {
			t.Fatalf("wrong observation at %d", n)
		}
	}
	h.add(ConfirmedObservation{Count: EchoHistoryLimit + 2})
	h.add(ConfirmedObservation{Count: 3})
	if o, _ := h.at(EchoHistoryLimit + 2); o.Transcript[0] != 2 {
		t.Fatal("existing observation replaced")
	}
}

func TestEchoHistoricalObservation(t *testing.T) {
	if !PQAvailable() {
		t.Skip("PQ unavailable")
	}
	s, c := ids(t, true)
	for _, enabled := range []bool{false, true} {
		cc, sc := fastCfg(c, s), fastCfg(s, c)
		cc.EchoConsent, sc.EchoConsent = enabled, enabled
		cli, srv := pipePair(t, cc, sc, nil)
		var first ConfirmedObservation
		for i := 0; i < 3; i++ {
			if err := cli.Send([]byte("history regression")); err != nil {
				t.Fatal(err)
			}
			m, err := srv.Recv()
			if err != nil {
				t.Fatal(err)
			}
			count := m.Epoch + 1
			if !enabled {
				if _, ok := srv.EchoObservationAt(count); ok {
					t.Fatal("history available without consent")
				}
				continue
			}
			deadline := time.Now().Add(2 * time.Second)
			for {
				a, aok := cli.EchoObservationAt(count)
				b, bok := srv.EchoObservationAt(count)
				if aok && bok {
					if a != b {
						t.Fatal("historical snapshot mismatch")
					}
					if i == 0 {
						first = a
					} else if count <= first.Count {
						t.Fatal("expected later confirmation")
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("historical confirmation missing")
				}
				time.Sleep(time.Millisecond)
			}
		}
		if enabled {
			if a, ok := srv.EchoObservationAt(first.Count); !ok || a != first {
				t.Fatal("earlier snapshot not retained")
			}
		}
		cli.Close()
		srv.Close()
		if _, ok := srv.EchoObservationAt(first.Count); ok {
			t.Fatal("history exposed after close")
		}
		srv.mu.Lock()
		retained := srv.echoHistory != nil
		srv.mu.Unlock()
		if retained {
			t.Fatal("history retained after close")
		}
	}
}

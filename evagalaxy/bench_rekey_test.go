// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"testing"
	"time"
)

// BenchmarkConnRekeyLatency: wall time from Rekey() until the new epoch is
// confirmed by both locks, over loopback TCP (public API only, so the same
// file runs against v0.1 and v0.2).
func BenchmarkConnRekeyLatency(b *testing.B) {
	s, _ := GenerateIdentity()
	c, _ := GenerateIdentity()
	cfg := func(id, peer *Identity) Config {
		return Config{Identity: id, Peer: peer.Public(), TurnInterval: 20 * time.Second, LockTimeout: 5 * time.Second,
			MaxUnconfirmedAge: 30 * time.Second, ConfirmDelay: -1, TickInterval: 50 * time.Millisecond,
			MaxPeerTurnRate: -1} // latency, not rate: limiter off (line removed for v0.1)
	}
	ln, err := Listen("tcp", "127.0.0.1:0", cfg(s, c))
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		sc.Recv() // keep the server open until the client closes
	}()
	cc, err := Dial("tcp", ln.Addr().String(), cfg(c, s))
	if err != nil {
		b.Fatal(err)
	}
	defer cc.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		want := cc.Stats().ConfirmedEpochs + 1
		if err := cc.Rekey(); err != nil {
			b.Fatal(err)
		}
		for cc.Stats().ConfirmedEpochs < want {
			if err := cc.Err(); err != nil {
				b.Fatal(err)
			}
			time.Sleep(20 * time.Microsecond)
		}
	}
}

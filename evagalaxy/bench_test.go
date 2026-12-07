// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"testing"
	"time"
)

// BenchmarkConnConfirmedThroughput measures end-to-end throughput of
// confirmed delivery over loopback: TLS 1.3 + FK-1, including the turns that
// confirm the data. Reported MB/s counts application bytes.
func BenchmarkConnConfirmedThroughput(b *testing.B) {
	for _, size := range []int{1024, 16 * 1024} {
		b.Run(sizeName(size), func(b *testing.B) {
			s, _ := GenerateIdentity()
			c, _ := GenerateIdentity()
			cfg := func(id, peer *Identity) Config {
				return Config{Identity: id, Peer: peer.Public(), TurnInterval: 2 * time.Second, LockTimeout: 5 * time.Second,
					MaxUnconfirmedAge: 30 * time.Second, ConfirmDelay: 5 * time.Millisecond, TickInterval: 2 * time.Millisecond}
			}
			ln, err := Listen("tcp", "127.0.0.1:0", cfg(s, c))
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()
			got := make(chan int, 1)
			go func() {
				sc, err := ln.Accept()
				if err != nil {
					return
				}
				defer sc.Close()
				n := 0
				for n < b.N {
					if _, err := sc.Recv(); err != nil {
						break
					}
					n++
				}
				got <- n
			}()
			cc, err := Dial("tcp", ln.Addr().String(), cfg(c, s))
			if err != nil {
				b.Fatal(err)
			}
			defer cc.Close()
			msg := make([]byte, size)
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := cc.Send(msg); err != nil {
					b.Fatal(err)
				}
			}
			if n := <-got; n != b.N {
				b.Fatalf("received %d of %d", n, b.N)
			}
		})
	}
}

func sizeName(n int) string {
	if n >= 1024 {
		return itoa(n/1024) + "KiB"
	}
	return itoa(n) + "B"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}

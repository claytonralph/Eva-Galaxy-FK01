// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"fmt"
	"testing"
	"time"
)

type suiteH struct {
	name string
	opt  func(*Config)
}

func harderSuites() []suiteH {
	return []suiteH{
		{"S3-noTimers", func(c *Config) {}},
		{"S3-timers", func(c *Config) {
			c.TurnInterval, c.LockTimeout, c.MaxUnconfirmedAge = time.Hour, time.Minute, 2*time.Hour
		}},
		{"SHA256-all", func(c *Config) { c.KDF, c.TranscriptHash = KDFSHA256, TranscriptSHA256 }},
	}
}

func BenchmarkHSealOpen(b *testing.B) {
	for _, su := range harderSuites() {
		for _, n := range []int{1024, 16384} {
			b.Run(fmt.Sprintf("%s/%d", su.name, n), func(b *testing.B) {
				p := newPairOpt(b, false, su.opt)
				msg := make([]byte, n)
				b.SetBytes(int64(n))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					r, _ := p.c.Seal(msg)
					if _, _, err := p.s.Open(r); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkHTurn(b *testing.B) {
	for _, su := range []suiteH{harderSuites()[0], harderSuites()[2]} {
		for _, signed := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/signed=%v", su.name, signed), func(b *testing.B) {
				p := newPairOpt(b, signed, su.opt)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					turn(b, p.c, p.s)
				}
			})
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestEchoConsentProfiles(t *testing.T) {
	s, c := ids(t, true)
	for _, apex := range []bool{false, true} {
		for _, client := range []bool{false, true} {
			for _, server := range []bool{false, true} {
				t.Run(fmt.Sprintf("apex=%v/client=%v/server=%v", apex, client, server), func(t *testing.T) {
					cc, sc := fastCfg(c, s), fastCfg(s, c)
					cc.OpeningPQ, sc.OpeningPQ = apex, apex
					cc.EchoConsent, sc.EchoConsent = client, server
					if client == server {
						cli, srv := pipePair(t, cc, sc, nil)
						want := "eva-galaxy/0.2+mldsa65"
						if apex {
							want += "+apex-lab"
						}
						if client {
							want += "+echo-r-lab"
						}
						if cli.Stats().Profile != want || srv.Stats().Profile != want {
							t.Fatal("profile mismatch")
						}
						if err := cli.Send([]byte("public consent regression")); err != nil {
							t.Fatal(err)
						}
						m, err := srv.Recv()
						if err != nil || string(m.Data) != "public consent regression" {
							t.Fatalf("confirmed delivery: %v", err)
						}
						return
					}
					a, b := net.Pipe()
					defer a.Close()
					defer b.Close()
					deadline := time.Now().Add(5 * time.Second)
					a.SetDeadline(deadline)
					b.SetDeadline(deadline)
					done := make(chan error, 1)
					go func() {
						ep, err := Server(b, sc)
						if ep != nil {
							ep.Close()
						}
						done <- err
					}()
					ep, err := Client(a, cc)
					if ep != nil {
						ep.Close()
					}
					serverErr := <-done
					if err == nil || serverErr == nil || !strings.Contains(serverErr.Error(), "unsupported application protocols") {
						t.Fatalf("expected ALPN rejection: client=%v server=%v", err, serverErr)
					}
				})
			}
		}
	}
}

func TestEchoConsentRequiresComposite(t *testing.T) {
	s, c := ids(t, false)
	cfg := fastCfg(c, s)
	cfg.EchoConsent = true
	if _, err := cfg.withDefaults(); err == nil {
		t.Fatal("classical consent accepted")
	}
}

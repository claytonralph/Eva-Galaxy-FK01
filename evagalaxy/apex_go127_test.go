// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"testing"
)

func TestApexNativeOpeningConfirmedDelivery(t *testing.T) {
	s, c := ids(t, true)
	sc, cc := fastCfg(s, c), fastCfg(c, s)
	sc.OpeningPQ, cc.OpeningPQ = true, true
	cli, srv := pipePair(t, cc, sc, nil)
	for _, ep := range []*Conn{cli, srv} {
		cs := ep.tc.ConnectionState()
		if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != "eva-galaxy/0.2+mldsa65+apex-lab" || len(cs.PeerCertificates) != 1 {
			t.Fatal("unexpected opening profile")
		}
		crt := cs.PeerCertificates[0]
		pk, ok := crt.PublicKey.(*mldsa.PublicKey)
		if !ok || pk.Parameters() != mldsa.MLDSA65() || crt.SignatureAlgorithm != x509.MLDSA65 {
			t.Fatal("expected native ML-DSA-65 certificate")
		}
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 8; i++ {
			m, e := srv.Recv()
			if e == nil {
				e = srv.Send(m.Data)
			}
			if e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 8; i++ {
		p := []byte(fmt.Sprintf("APEX ordinary sample %d", i))
		if err := cli.Send(p); err != nil {
			t.Fatal(err)
		}
		m, err := cli.Recv()
		if err != nil || !bytes.Equal(m.Data, p) {
			t.Fatalf("reply %d: %v", i, err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("both TLS peer certificates ML-DSA-65, profile=%s, 8 confirmed replies, client epochs=%d server epochs=%d", cli.Stats().Profile, cli.Stats().ConfirmedEpochs, srv.Stats().ConfirmedEpochs)
}

func TestApexRequiresPQIdentity(t *testing.T) {
	s, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := fastCfg(c, s)
	cfg.OpeningPQ = true
	if _, err := cfg.withDefaults(); err == nil {
		t.Fatal("APEX without PQ pins must fail configuration")
	}
}

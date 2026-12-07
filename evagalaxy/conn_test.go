// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type pair struct {
	srvID, cliID *Identity
	ln           *Listener
}

func fastCfg(id *Identity, peer *Identity) Config {
	return Config{Identity: id, Peer: peer.Public(), PeerPQ: peer.PQPublic(), TurnInterval: 300 * time.Millisecond,
		LockTimeout: 2 * time.Second, MaxUnconfirmedAge: 5 * time.Second,
		ConfirmDelay: 20 * time.Millisecond, TickInterval: 5 * time.Millisecond}
}

func newPair(t *testing.T) *pair {
	t.Helper()
	s, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen("tcp", "127.0.0.1:0", fastCfg(s, c))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &pair{srvID: s, cliID: c, ln: ln}
}

// echo server: returns every confirmed message prefixed with "echo:".
func (p *pair) serveEcho(t *testing.T) <-chan error {
	done := make(chan error, 1)
	go func() {
		sc, err := p.ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer sc.Close()
		for {
			m, err := sc.Recv()
			if err != nil {
				done <- err
				return
			}
			if err := sc.Send(append([]byte("echo:"), m.Data...)); err != nil {
				done <- err
				return
			}
		}
	}()
	return done
}

func TestEndToEndConfirmedDeliveryAcrossTurns(t *testing.T) {
	p := newPair(t)
	srvDone := p.serveEcho(t)
	c, err := Dial("tcp", p.ln.Addr().String(), fastCfg(p.cliID, p.srvID))
	if err != nil {
		t.Fatal(err)
	}
	const n = 60
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			if err := c.Send([]byte(fmt.Sprintf("msg-%03d", i))); err != nil {
				t.Errorf("send %d: %v", i, err)
				return
			}
			if i%10 == 9 {
				time.Sleep(60 * time.Millisecond) // let several turns happen mid-stream
			}
		}
	}()
	for i := 0; i < n; i++ {
		m, err := c.Recv()
		if err != nil {
			t.Fatalf("recv %d: %v", i, err)
		}
		if want := fmt.Sprintf("echo:msg-%03d", i); string(m.Data) != want {
			t.Fatalf("got %q want %q", m.Data, want)
		}
	}
	wg.Wait()
	st := c.Stats()
	if st.SendEpoch < 2 || st.ConfirmedEpochs < 2 {
		t.Fatalf("expected several confirmed rekeys, got %+v", st)
	}
	c.Close()
	select {
	case err := <-srvDone:
		if !errors.Is(err, ErrPeerClosed) {
			t.Fatalf("server ended with %v, want ErrPeerClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not observe close")
	}
}

// Recv must never release data before its epoch is confirmed (H05 contract).
func TestRecvReleasesOnlyConfirmedEpochs(t *testing.T) {
	p := newPair(t)
	go func() {
		sc, err := p.ln.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		for {
			m, err := sc.Recv()
			if err != nil {
				return
			}
			st := sc.Stats()
			if m.Epoch >= st.ConfirmedEpochs {
				t.Errorf("released message from unconfirmed epoch %d (confirmed < %d)", m.Epoch, st.ConfirmedEpochs)
			}
			sc.Send(m.Data)
		}
	}()
	c, err := Dial("tcp", p.ln.Addr().String(), fastCfg(p.cliID, p.srvID))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 20; i++ {
		c.Send([]byte{byte(i)})
		m, err := c.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if st := c.Stats(); m.Epoch >= st.ConfirmedEpochs {
			t.Fatalf("client released unconfirmed epoch %d", m.Epoch)
		}
	}
}

func TestPinnedIdentityMismatchRejected(t *testing.T) {
	p := newPair(t)
	go func() {
		for {
			sc, err := p.ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err == nil { // rejected handshakes return an error; keep accepting
				sc.Close()
			}
		}
	}()
	stranger, _ := GenerateIdentity()
	// Client pins the wrong server key.
	if _, err := Dial("tcp", p.ln.Addr().String(), fastCfg(p.cliID, stranger)); err == nil {
		t.Fatal("client accepted an unpinned server key")
	}
	// Unknown client (server pins cliID).
	if c, err := Dial("tcp", p.ln.Addr().String(), fastCfg(stranger, p.srvID)); err == nil {
		// TLS 1.3 client may finish before the server rejects; the server then closes.
		if _, rerr := c.Recv(); rerr == nil {
			t.Fatal("server accepted an unpinned client key")
		}
	}
}

// A peer that does not offer the hybrid post-quantum group cannot connect.
func TestPostQuantumKeyExchangeMandatory(t *testing.T) {
	p := newPair(t)
	go func() {
		if sc, err := p.ln.Accept(); err == nil {
			sc.Close()
		}
	}()
	cert, _ := p.cliID.certificate()
	conf := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}, Certificates: []tls.Certificate{cert}}
	nc, err := net.Dial("tcp", p.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if err := tls.Client(nc, conf).Handshake(); err == nil {
		t.Fatal("classical-only key exchange was accepted")
	}
}

func TestManualRekeyAndKeyFiles(t *testing.T) {
	dir := t.TempDir()
	id, _ := GenerateIdentity()
	if err := id.Save(filepath.Join(dir, "a.key"), filepath.Join(dir, "a.pub")); err != nil {
		t.Fatal(err)
	}
	id2, err := LoadIdentity(filepath.Join(dir, "a.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPeer(filepath.Join(dir, "a.pub"))
	if err != nil || !pub.Equal(id.Public()) || !id2.Public().Equal(id.Public()) {
		t.Fatal("key file round trip failed")
	}

	p := newPair(t)
	srvDone := p.serveEcho(t)
	cfg := fastCfg(p.cliID, p.srvID)
	cfg.TurnInterval, cfg.ConfirmDelay = 20*time.Second, -1 // only manual turns
	cfg.MaxUnconfirmedAge = 30 * time.Second
	c, err := Dial("tcp", p.ln.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := c.Stats().SendEpoch
	if err := c.Rekey(); err != nil {
		t.Fatal(err)
	}
	if err := c.Send([]byte("after rekey")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.Stats().ConfirmedEpochs <= before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if c.Stats().ConfirmedEpochs <= before {
		t.Fatalf("manual rekey not confirmed: %+v", c.Stats())
	}
	_ = srvDone
}

func TestLC6RejectedAtConfig(t *testing.T) {
	a, _ := GenerateIdentity()
	cfg := Config{Identity: a, Peer: a.Public(), TurnInterval: 50 * time.Second, LockTimeout: 10 * time.Second, MaxUnconfirmedAge: 60 * time.Second}
	if _, err := Listen("tcp", "127.0.0.1:0", cfg); err == nil {
		t.Fatal("LC-6 violation accepted")
	}
	if _, err := Listen("tcp", "127.0.0.1:0", Config{}); err == nil {
		t.Fatal("missing identity accepted")
	}
}

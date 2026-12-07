// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// installFakePQ installs an Ed25519 stand-in for ML-DSA-65 so that the
// composite-signature path, profile negotiation and key files are tested on
// toolchains without crypto/mldsa. It proves the plumbing, not ML-DSA.
func installFakePQ(t *testing.T) {
	old := pqImpl
	pqImpl = &pqScheme{
		name: "fakepq",
		generate: func() ([]byte, error) {
			s := make([]byte, ed25519.SeedSize)
			_, err := rand.Read(s)
			return s, err
		},
		signer: func(seed []byte) (fk1.Signer, []byte, error) {
			k := ed25519.NewKeyFromSeed(seed)
			return fk1.Ed25519IdentityFromKey(k), k.Public().(ed25519.PublicKey), nil
		},
		verifier: func(pub []byte) (fk1.Verifier, error) {
			if len(pub) != ed25519.PublicKeySize {
				return nil, errors.New("bad fake key")
			}
			return fk1.Ed25519Verifier(pub), nil
		},
	}
	t.Cleanup(func() { pqImpl = old })
}

func ids(t *testing.T, pq bool) (*Identity, *Identity) {
	t.Helper()
	gen := GenerateIdentity
	if pq {
		gen = GeneratePQIdentity
	}
	a, err := gen()
	if err != nil {
		t.Fatal(err)
	}
	b, err := gen()
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

// pipePair connects a client and server over net.Pipe (optionally wrapping
// the server side).
func pipePair(t *testing.T, cc, sc Config, wrap func(net.Conn) net.Conn) (*Conn, *Conn) {
	t.Helper()
	a, b := net.Pipe()
	if wrap != nil {
		b = wrap(b)
	}
	var srv *Conn
	var serr error
	done := make(chan struct{})
	go func() { srv, serr = Server(b, sc); close(done) }()
	cli, err := Client(a, cc)
	<-done
	if err != nil || serr != nil {
		t.Fatalf("handshake: %v / %v", err, serr)
	}
	t.Cleanup(func() { cli.Close(); srv.Close() })
	return cli, srv
}

func waitErr(t *testing.T, c *Conn, d time.Duration) error {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if err := c.Err(); err != nil {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// The v0.2 profile is in force: nested schedule + dual KEM, version labels.
func TestV02ProfileAndTurns(t *testing.T) {
	s, c := ids(t, false)
	cli, srv := pipePair(t, fastCfg(c, s), fastCfg(s, c), nil)
	if p := cli.Stats().Profile; p != "eva-galaxy/0.2" {
		t.Fatalf("profile %q", p)
	}
	go func() {
		for {
			m, err := srv.Recv()
			if err != nil {
				return
			}
			srv.Send(m.Data)
		}
	}()
	for i := 0; i < 5; i++ {
		if err := cli.Send([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		cli.Rekey()
		if m, err := cli.Recv(); err != nil || string(m.Data) != "ping" {
			t.Fatalf("recv: %v", err)
		}
	}
	if st := cli.Stats(); st.ConfirmedEpochs < 5 {
		t.Fatalf("confirmed epochs %d", st.ConfirmedEpochs)
	}
}

// Resource bound 1: a receiver that is not reading aborts the peer once
// buffered data exceeds MaxPendingBytes (instead of growing without limit).
func TestV02PendingBytesBound(t *testing.T) {
	s, c := ids(t, false)
	sc := fastCfg(s, c)
	sc.MaxPendingBytes = 4 * MaxMessageSize
	cli, srv := pipePair(t, fastCfg(c, s), sc, nil)
	go func() {
		msg := make([]byte, MaxMessageSize)
		for i := 0; i < 8; i++ {
			if cli.Send(msg) != nil {
				return
			}
		}
	}()
	err := waitErr(t, srv, 10*time.Second)
	var ae *AbortError
	if !errors.As(err, &ae) || ae.Reason != fk1.AbortRecordBound || !errors.Is(err, ErrBuffered) {
		t.Fatalf("server err %v, want RecordBound/ErrBuffered", err)
	}
	if ae.Evidence() {
		t.Fatal("a resource bound is not tamper evidence")
	}
}

// Resource bound 2: a sender keeps its unconfirmed data under half of
// MaxPendingBytes by rekeying early, so honest bulk transfer never trips it.
func TestV02SenderSelfLimits(t *testing.T) {
	s, c := ids(t, false)
	slow := func(cfg Config) Config {
		cfg.TurnInterval, cfg.LockTimeout, cfg.MaxUnconfirmedAge = 20*time.Second, 2*time.Second, 30*time.Second
		cfg.ConfirmDelay = -1
		cfg.MaxPendingBytes = 4 * MaxMessageSize
		return cfg
	}
	cli, srv := pipePair(t, slow(fastCfg(c, s)), slow(fastCfg(s, c)), nil)
	const n = 12
	var got atomic.Int64
	go func() {
		for {
			if _, err := srv.Recv(); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	msg := make([]byte, MaxMessageSize)
	for i := 0; i < n; i++ {
		if err := cli.Send(msg); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	cli.Rekey() // confirm the tail
	deadline := time.Now().Add(10 * time.Second)
	for got.Load() < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got.Load() != n {
		t.Fatalf("received %d/%d (server err %v)", got.Load(), n, srv.Err())
	}
	if turns := cli.Stats().TurnsStarted; turns < 4 {
		t.Fatalf("self-limit started only %d turns for %d MiB", turns, n)
	}
}

type gatedConn struct {
	net.Conn
	paused atomic.Bool
}

func (g *gatedConn) Read(b []byte) (int, error) {
	for g.paused.Load() {
		time.Sleep(time.Millisecond)
	}
	return g.Conn.Read(b)
}

// Resource bound 3: the send queue is bounded; Send blocks while the network
// is stalled instead of buffering without limit.
func TestV02SendQueueBound(t *testing.T) {
	s, c := ids(t, false)
	cc := fastCfg(c, s)
	cc.MaxQueuedBytes = 1 << 20
	var g *gatedConn
	cli, srv := pipePair(t, cc, fastCfg(s, c), func(n net.Conn) net.Conn { g = &gatedConn{Conn: n}; return g })
	go func() {
		for {
			if _, err := srv.Recv(); err != nil {
				return
			}
		}
	}()
	g.paused.Store(true)
	var sent atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		msg := make([]byte, 256<<10)
		for i := 0; i < 40; i++ {
			if cli.Send(msg) != nil {
				return
			}
			sent.Add(1)
		}
	}()
	time.Sleep(400 * time.Millisecond)
	q, k := cli.Stats().QueuedBytes, sent.Load()
	if q > cc.MaxQueuedBytes || k >= 40 {
		t.Fatalf("queue not bounded: queued=%d sent=%d", q, k)
	}
	g.paused.Store(false)
	wg.Wait()
	if sent.Load() != 40 || cli.Err() != nil {
		t.Fatalf("after release: sent=%d err=%v", sent.Load(), cli.Err())
	}
}

// PQ composite turn signatures (fake ML-DSA): profile, traffic and rekeys.
func TestV02CompositeTurnsWithFakePQ(t *testing.T) {
	installFakePQ(t)
	s, c := ids(t, true)
	cli, srv := pipePair(t, fastCfg(c, s), fastCfg(s, c), nil)
	if p := srv.Stats().Profile; p != "eva-galaxy/0.2+fakepq" {
		t.Fatalf("profile %q", p)
	}
	go func() {
		for {
			m, err := srv.Recv()
			if err != nil {
				return
			}
			srv.Send(m.Data)
		}
	}()
	for i := 0; i < 3; i++ {
		cli.Send([]byte("pq"))
		cli.Rekey()
		if _, err := cli.Recv(); err != nil {
			t.Fatal(err)
		}
	}
}

// A peer with a mismatched profile (PQ vs classical) cannot connect.
func TestV02ProfileMismatchRejected(t *testing.T) {
	installFakePQ(t)
	s, c := ids(t, true)
	sc := fastCfg(s, c) // server expects PQ
	cPlain, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cPlain.priv = c.priv // same Ed25519 key, but no PQ key
	cc := Config{Identity: cPlain, Peer: s.Public(), TurnInterval: 300 * time.Millisecond,
		LockTimeout: 2 * time.Second, MaxUnconfirmedAge: 5 * time.Second}
	a, b := net.Pipe()
	errc := make(chan error, 1)
	go func() { _, err := Server(b, sc); b.Close(); errc <- err }()
	_, cerr := Client(a, cc)
	a.Close()
	if serr := <-errc; cerr == nil && serr == nil {
		t.Fatal("PQ server accepted a classical client")
	}
}

// The wrong pinned ML-DSA key is caught at the first turn: authentication
// failure (evidence), not silent acceptance.
func TestV02WrongPQKeyIsAuthFailure(t *testing.T) {
	installFakePQ(t)
	s, c := ids(t, true)
	other, _ := GeneratePQIdentity()
	cc := fastCfg(c, s)
	cc.PeerPQ = other.PQPublic()
	cli, _ := pipePair(t, cc, fastCfg(s, c), nil)
	cli.Rekey()
	err := waitErr(t, cli, 5*time.Second)
	var ae *AbortError
	if !errors.As(err, &ae) || ae.Reason != fk1.AbortAuthFailure || !ae.Evidence() {
		t.Fatalf("client err %v, want AuthFailure evidence", err)
	}
}

func TestV02PQKeyFiles(t *testing.T) {
	installFakePQ(t)
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	kp, pp := filepath.Join(dir, "a.key"), filepath.Join(dir, "a.pub")
	if err := id.Save(kp, pp); err != nil {
		t.Fatal(err)
	}
	back, err := LoadIdentity(kp)
	if err != nil {
		t.Fatal(err)
	}
	pub, pq, err := LoadPeerKeys(pp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.PQPublic(), id.PQPublic()) || !bytes.Equal(pq, id.PQPublic()) || !pub.Equal(id.Public()) {
		t.Fatal("PQ key files did not round-trip")
	}
	if p, err := LoadPeer(pp); err != nil || !p.Equal(id.Public()) {
		t.Fatal("LoadPeer must still read the Ed25519 key from a PQ file")
	}
}

func TestV02NoPQWithoutGo127(t *testing.T) {
	old := pqImpl
	pqImpl = nil
	defer func() { pqImpl = old }()
	if _, err := GeneratePQIdentity(); !errors.Is(err, ErrNoPQ) {
		t.Fatalf("got %v", err)
	}
}

// An application that calls Rekey in a tight loop is throttled locally
// (ErrRekeyRate) instead of being aborted by the peer's turn-rate limit.
func TestV02RekeyFloodThrottledLocally(t *testing.T) {
	s, c := ids(t, false)
	cli, srv := pipePair(t, fastCfg(c, s), fastCfg(s, c), nil)
	throttled := 0
	for i := 0; i < 400; i++ {
		if err := cli.Rekey(); errors.Is(err, ErrRekeyRate) {
			throttled++
		} else if err != nil {
			t.Fatalf("rekey %d: %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if cli.Err() != nil || srv.Err() != nil {
		t.Fatalf("session died: client %v server %v", cli.Err(), srv.Err())
	}
	if throttled == 0 {
		t.Fatal("local limiter never engaged")
	}
	t.Logf("400 Rekey calls: %d throttled locally, %d turns started", throttled, cli.Stats().TurnsStarted)
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

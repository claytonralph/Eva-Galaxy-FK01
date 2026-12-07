// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

// Package evagalaxy implements the EVA-GALAXY research transport: FK-1
// continuous rekeying inside a hybrid post-quantum TLS 1.3 connection.
// It retains the historical v0.2 profile and supports explicit v0.3 LOCK-S
// and LOCK-S-APEX profiles. Select the intended profile explicitly.
//
// Layering:
//
//	application  <- Recv returns only CONFIRMED data (commit-on-confirm)
//	FK-1         <- signed hybrid turns, ML-KEM-768 from BOTH sides + X25519,
//	                two-sided lock, lifecycle timers, nested FK1-v3 key schedule;
//	                optional ML-DSA-65+Ed25519 composite turn signatures (Go 1.27);
//	                LOCK-S requires identity-signed epoch confirmation
//	TLS 1.3      <- X25519MLKEM768 only, mutual auth by pinned identity keys;
//	                FK-1 epoch 0 is derived from the TLS exporter
//	TCP
//
// RESEARCH PROTOTYPE. Not independently reviewed. Do not use to protect real
// data. See README.md and SECURITY.md.
package evagalaxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoframe"
)

// Version identifies the historical v0.2 prototype, not the SDK release
// version or the explicitly negotiated v0.3 LOCK-S profile.
const Version = "0.2.0"

// TLS exporter labels that bind FK-1 epoch 0 to the TLS session.
const (
	exporterSecret = "EXPORTER-Eva-Galaxy FK1-v3 secret"
	exporterSID    = "EXPORTER-Eva-Galaxy FK1-v3 session-id"
)

// MaxMessageSize bounds one application message.
const MaxMessageSize = 1 << 20

var (
	ErrClosed       = errors.New("evagalaxy: connection closed")
	ErrPeerClosed   = errors.New("evagalaxy: peer closed the connection")
	ErrPeerMismatch = errors.New("evagalaxy: peer identity does not match the pinned key")
	ErrTooLarge     = errors.New("evagalaxy: message exceeds MaxMessageSize")
	ErrBuffered     = errors.New("evagalaxy: peer exceeded MaxPendingBytes of unread/unconfirmed data")
	ErrProfile      = errors.New("evagalaxy: peer negotiated a different protocol profile")
	ErrRekeyRate    = errors.New("evagalaxy: Rekey called faster than the turn-rate limit allows")
)

// alpnBase is the protocol profile; "+<scheme>" is appended when turns use a
// post-quantum composite signature. Both peers must agree exactly.
const alpnBase = "eva-galaxy/0.2"

// Config configures an endpoint. Identity and Peer are required: Eva-Galaxy
// always runs FK-1 in signed mode (unsigned mode cannot heal against an active
// attacker; Note 16, P4).
type Config struct {
	Identity *Identity
	Peer     ed25519.PublicKey
	// PeerPQ is the peer's ML-DSA-65 public key. Set it (and give Identity a
	// PQ key) to sign turns with ML-DSA-65+Ed25519; both peers must do so.
	PeerPQ []byte

	// OpeningPQ explicitly selects the experimental native ML-DSA TLS profile.
	OpeningPQ bool

	// LockS explicitly selects signed confirmation. The caller owns the signer.
	LockS bool
	LockSigner *LockSignerClient

	// EchoConsent requires explicit matching ECHO-R application consent in
	// the authenticated TLS profile. It does not enable receipt generation.
	EchoConsent bool

	// FK-1 lifecycle (zero = default). LC-6 requires
	// TurnInterval + LockTimeout < MaxUnconfirmedAge.
	TurnInterval          time.Duration // scheduled rekey; default 30s
	LockTimeout           time.Duration // turn must finish within; default 10s
	MaxUnconfirmedAge     time.Duration // epoch must be confirmed within; default 60s
	MaxUnconfirmedRecords uint64        // data records per direction per epoch; default 100000

	// ConfirmDelay: after data has waited this long unconfirmed, start a turn
	// so that it becomes confirmed (and thus deliverable). Default 200ms.
	// Negative disables (data then waits for the scheduled turn).
	ConfirmDelay time.Duration
	// MinTurnSpacing limits honest local signed-profile turn starts after a
	// successful start or authenticated epoch closure. Zero selects one second.
	MinTurnSpacing time.Duration
	// TickInterval drives timers; default 50ms.
	TickInterval time.Duration

	// MaxPendingBytes bounds received data held by this endpoint (tentative +
	// confirmed-but-unread). A peer that exceeds it is aborted (RecordBound).
	// The sender keeps its own unconfirmed data under half of this value by
	// rekeying early. Default 64 MiB; minimum 4*MaxMessageSize.
	MaxPendingBytes int
	// MaxQueuedBytes bounds data waiting in the send queue; Send blocks while
	// it is full (control records are exempt). Default 8 MiB.
	MaxQueuedBytes int
	// MaxPeerTurnRate bounds turns the peer may start (per second, burst 10).
	// Default 50; negative disables.
	MaxPeerTurnRate float64
}

func (c Config) withDefaults() (Config, error) {
	if (!c.LockS && c.Identity == nil) || len(c.Peer) != ed25519.PublicKeySize {
		return c, errors.New("evagalaxy: Config.Identity and Config.Peer are required")
	}
	if c.TurnInterval == 0 {
		c.TurnInterval = 30 * time.Second
	}
	if c.LockTimeout == 0 {
		c.LockTimeout = 10 * time.Second
	}
	if c.MaxUnconfirmedAge == 0 {
		c.MaxUnconfirmedAge = 60 * time.Second
	}
	if c.MaxUnconfirmedRecords == 0 {
		c.MaxUnconfirmedRecords = 100000
	}
	if c.LockS {
		if c.MinTurnSpacing == 0 { c.MinTurnSpacing = time.Second }
		if c.MinTurnSpacing < time.Second || c.MinTurnSpacing >= c.TurnInterval {
			return c, errors.New("evagalaxy: signed profile minimum turn spacing must be at least one second and shorter than TurnInterval")
		}
	}
	if c.ConfirmDelay == 0 {
		c.ConfirmDelay = 200 * time.Millisecond
	}
	if c.TickInterval == 0 {
		c.TickInterval = 50 * time.Millisecond
	}
	if c.MaxPendingBytes == 0 {
		c.MaxPendingBytes = 64 << 20
	}
	if c.MaxPendingBytes < 4*MaxMessageSize {
		return c, errors.New("evagalaxy: MaxPendingBytes must be at least 4*MaxMessageSize")
	}
	if c.MaxQueuedBytes == 0 {
		c.MaxQueuedBytes = 8 << 20
	}
	if c.MaxPeerTurnRate == 0 {
		c.MaxPeerTurnRate = 50
	}
	if !c.LockS && (c.Identity.pqSeed != nil) != (len(c.PeerPQ) != 0) {
		return c, errors.New("evagalaxy: PQ signatures need BOTH Identity's ML-DSA key and Config.PeerPQ")
	}
	if len(c.PeerPQ) != 0 && pqImpl == nil {
		return c, ErrNoPQ
	}
	if c.EchoConsent && !c.LockS && (len(c.PeerPQ) != 1952 || c.Identity.pqSeed == nil || pqImpl == nil) {
		return c, errors.New("evagalaxy: ECHO-R consent requires both composite identity pins")
	}
	if c.OpeningPQ && !c.LockS && (len(c.PeerPQ) != 1952 || c.Identity.pqSeed == nil || apexTLSConfig == nil) {
		return c, errors.New("evagalaxy: APEX requires native ML-DSA support and both PQ identity pins")
	}
	if c.TurnInterval+c.LockTimeout >= c.MaxUnconfirmedAge {
		return c, errors.New("evagalaxy: LC-6 violated: TurnInterval + LockTimeout must be < MaxUnconfirmedAge")
	}
	if err := c.validateLockProfile(); err != nil { return c, err }
	return c, nil
}

// Set by the Go 1.27 APEX adapter; nil on older builds.
var apexTLSConfig func(Config, bool) (*tls.Config, error)

func tlsConfig(c Config, server bool) (*tls.Config, error) {
	if c.LockS { return protectedTLSConfig(c, server) }
	if c.OpeningPQ {
		if apexTLSConfig == nil {
			return nil, ErrNoPQ
		}
		return apexTLSConfig(c, server)
	}
	cert, err := c.Identity.certificate()
	if err != nil {
		return nil, err
	}
	peer := c.Peer
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return ErrPeerMismatch
		}
		crt, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		pub, ok := crt.PublicKey.(ed25519.PublicKey)
		if !ok || !bytes.Equal(pub, peer) {
			return ErrPeerMismatch
		}
		// Possession of the key is proven by the TLS CertificateVerify message;
		// this also checks the certificate is self-signed by the pinned key.
		return crt.CheckSignature(crt.SignatureAlgorithm, crt.RawTBSCertificate, crt.Signature)
	}
	tc := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, // post-quantum key exchange is mandatory
		Certificates:     []tls.Certificate{cert},
		// Trust is by pinned key, checked in VerifyPeerCertificate, not by CA chain.
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: verify,
		NextProtos:            []string{c.alpn()},
	}
	if server {
		tc.ClientAuth = tls.RequireAnyClientCert
	}
	return tc, nil
}

// alpn names the exact profile this endpoint speaks.
func (c Config) alpn() string {
	if c.LockS { return c.lockProfile() }
	profile := alpnBase
	if c.OpeningPQ {
		profile += "+mldsa65+apex-lab"
	} else if len(c.PeerPQ) != 0 {
		profile += "+" + pqImpl.name
	}
	if c.EchoConsent {
		profile += "+echo-r-lab"
	}
	return profile
}

// turnKeys builds the FK-1 turn signer and verifier: Ed25519 alone, or the
// AND-composite of ML-DSA-65 and Ed25519 when both sides have PQ keys.
func (c Config) turnKeys() (fk1.Signer, fk1.Verifier, error) {
	if c.LockS {
		pv, err := pqImpl.verifier(c.PeerPQ)
		if err != nil { return nil, nil, err }
		return c.LockSigner, fk1.CompositeVerifier{Label:pqContext,A:pv,B:fk1.Ed25519Verifier(c.Peer)},nil
	}
	var s fk1.Signer = fk1.Ed25519IdentityFromKey(c.Identity.priv)
	var v fk1.Verifier = fk1.Ed25519Verifier(c.Peer)
	if len(c.PeerPQ) == 0 {
		return s, v, nil
	}
	pv, err := pqImpl.verifier(c.PeerPQ)
	if err != nil {
		return nil, nil, err
	}
	ps, _, err := pqImpl.signer(c.Identity.pqSeed)
	if err != nil {
		return nil, nil, err
	}
	return fk1.CompositeSigner{Label: pqContext, A: ps, B: s},
		fk1.CompositeVerifier{Label: pqContext, A: pv, B: v}, nil
}

// Message is application data with the FK-1 epoch it arrived in.
type Message struct {
	Data  []byte
	Epoch uint64
}

// AbortError reports why a connection ended.
type AbortError struct {
	Reason fk1.AbortReason
	Err    error
}

func (e *AbortError) Error() string {
	return fmt.Sprintf("evagalaxy: session aborted (%s): %v", ReasonString(e.Reason), e.Err)
}
func (e *AbortError) Unwrap() error { return e.Err }

// Evidence reports whether the abort is cryptographic evidence of compromise
// (as opposed to an ambiguous timeout or a benign close).
func (e *AbortError) Evidence() bool {
	return e.Reason == fk1.AbortTamperDetected || e.Reason == fk1.AbortAuthFailure
}

// ReasonString names an abort reason.
func ReasonString(r fk1.AbortReason) string {
	switch r {
	case fk1.AbortNone:
		return "none"
	case fk1.AbortTamperDetected:
		return "TAMPER DETECTED"
	case fk1.AbortAuthFailure:
		return "authentication failure"
	case fk1.AbortProtocolViolation:
		return "protocol violation"
	case fk1.AbortLockTimeout:
		return "lock timeout"
	case fk1.AbortEpochExpired:
		return "epoch expired"
	case fk1.AbortRecordBound:
		return "record bound exceeded"
	case fk1.AbortLocalClose:
		return "closed"
	case fk1.AbortLocalSigner:
		return "local signer unavailable"
	}
	return fmt.Sprintf("reason %d", r)
}

// Stats is a snapshot of the connection.
type Stats struct {
	State           fk1.State
	Reason          fk1.AbortReason
	SendEpoch       uint64
	RecvEpoch       uint64
	ConfirmedEpochs uint64 // locally confirmed epochs
	AuthenticatedEpochs uint64 // signed profile only
	TurnsStarted    uint64
	RekeySentBytes uint64
	RekeyReceivedBytes uint64
	RekeyBytesPerSecond float64 // bidirectional framed FK-1 control bytes; excludes TLS/TCP overhead
	SessionSeconds float64
	Pending         int // received messages still tentative (not yet released)
	Ready           int // confirmed messages waiting in Recv
	BufferedBytes   int // bytes of Pending + Ready
	QueuedBytes     int // application bytes waiting in the send queue
	Profile         string
}

// Conn is an Eva-Galaxy connection. It is safe for concurrent use.
type Conn struct {
	tc  *tls.Conn
	cfg Config

	mu    sync.Mutex
	cond  *sync.Cond
	sess  *fk1.Session
	err   error
	outq  [][]byte
	done  bool // writer finished
	closing bool // graceful closure refuses new sends
	sentBytes,discardedRecvBytes uint64
	turns uint64
	opened time.Time
	nextTurnAt time.Time
	rekeySent,rekeyReceived uint64

	echoHistory *observationHistory // allocated only after consent and confirmation

	queuedBytes int          // application data bytes in outq
	bufBytes    int          // bytes in pending + ready
	sentUnconf  []epochBytes // data sent per not-yet-confirmed epoch

	// Local turn limiter: stays under the PEER's MaxPeerTurnRate (assumed equal
	// to ours) with margin, so an eager application cannot get its own session
	// aborted for flooding.
	turnTokens float64
	turnLast   time.Time

	pending []Message // tentative: received, epoch not yet confirmed
	ready   []Message // confirmed: may be committed by the application

	lastDataEpoch uint64
	lastDataAt    time.Time
	haveData      bool

	stop chan struct{}
}

type epochBytes struct {
	epoch uint64
	n     int
}

// Dial connects to an Eva-Galaxy server.
func Dial(network, addr string, cfg Config) (*Conn, error) {
	nc, err := net.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	return Client(nc, cfg)
}

// Client takes ownership of nc and runs the client side. On failure it closes nc.
func Client(nc net.Conn, cfg Config) (*Conn, error) { return handshake(nc, cfg, false) }

// Server takes ownership of nc and runs the server side. On failure it closes nc.
func Server(nc net.Conn, cfg Config) (*Conn, error) { return handshake(nc, cfg, true) }

func handshake(nc net.Conn, cfg Config, server bool) (*Conn, error) {
	// Until setup succeeds, this function owns the underlying connection.
	// Close the raw stream on failure rather than attempting a TLS shutdown.
	ready := false
	defer func() {
		if !ready {
			nc.Close()
		}
	}()
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	tcfg, err := tlsConfig(cfg, server)
	if err != nil {
		return nil, err
	}
	var tc *tls.Conn
	role := fk1.Client
	if server {
		tc, role = tls.Server(nc, tcfg), fk1.Server
	} else {
		tc = tls.Client(nc, tcfg)
	}
	lockSign, lockVerify, err := cfg.lockCallbacks(role)
	if err != nil { return nil, err }
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	cs := tc.ConnectionState()
	if cs.NegotiatedProtocol != cfg.alpn() { // defence in depth; TLS already refuses a mismatch
		return nil, ErrProfile
	}
	signer, verifier, err := cfg.turnKeys()
	if err != nil {
		return nil, err
	}
	secretLabel, sidLabel := cfg.exporterLabels()
	secret, err := cs.ExportKeyingMaterial(secretLabel, nil, 32)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	sid, err := cs.ExportKeyingMaterial(sidLabel, nil, 32)
	if err != nil {
		return nil, err
	}
	sess, err := fk1.NewSession(fk1.Config{
		Role:                  role,
		SessionID:             sid,
		Secret:                secret,
		Identity:              signer,
		PeerIdentity:          verifier,
		LockSign:              lockSign,
		LockVerify:            lockVerify,
		KDF:                   fk1.KDFNestedSHA256, // FK1-v3 nested key schedule
		DualKEM:               true,                // both sides encapsulate every turn
		MaxPeerTurnRate:       max(cfg.MaxPeerTurnRate, 0),
		TranscriptHash:        fk1.TranscriptSHA256, // 3x faster than SHA3 on SHA-NI hardware
		MaxUnconfirmedRecords: cfg.MaxUnconfirmedRecords,
		TurnInterval:          cfg.TurnInterval,
		LockTimeout:           cfg.LockTimeout,
		MaxUnconfirmedAge:     cfg.MaxUnconfirmedAge,
	})
	if err != nil {
		return nil, err
	}
	c := &Conn{tc: tc, cfg: cfg, sess: sess, stop: make(chan struct{}), turnTokens: localTurnBurst, turnLast: time.Now(), opened:time.Now()}
	c.cond = sync.NewCond(&c.mu)
	// E-C1: the client initiates the empty first turn before application I/O.
	// The server responds; using one initiator avoids an unnecessary collision.
	if cfg.LockS && role == fk1.Client {
		c.startTurnLocked()
		if c.err != nil {
			return nil, c.err
		}
	}
	ready = true
	go c.readLoop()
	go c.writeLoop()
	go c.tickLoop()
	return c, nil
}

// Send seals and queues one message. It blocks briefly while a new epoch
// awaits the peer's lock, and starts a turn when the record bound is reached.
func (c *Conn) Send(data []byte) error {
	if c.cfg.EchoConsent {
		frame, err := echoframe.Encode(echoframe.Data, data)
		if err != nil {
			return ErrTooLarge
		}
		data = frame
	}
	return c.sendConfirmed(data)
}

func (c *Conn) sendConfirmed(data []byte) error {
	if len(data) > MaxMessageSize {
		return ErrTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if c.err != nil {
			return c.err
		}
		if c.closing { return ErrClosed }
		// E-C1: do not seal application data with exporter-derived epoch-0 keys.
		if c.cfg.LockS && (c.sess.AuthenticatedEpochs() == 0 || c.sendEpochLocked() == 0) {
			c.cond.Wait()
			continue
		}
		// Send-queue bound: wait for the writer to drain.
		if c.queuedBytes > 0 && c.queuedBytes+len(data) > c.cfg.MaxQueuedBytes {
			c.cond.Wait()
			continue
		}
		// Unconfirmed-data bound: keep below half the peer's MaxPendingBytes
		// (assumed equal to ours) by confirming the epoch first.
		if u := c.unconfSentLocked(); u > 0 && u+len(data) > c.cfg.MaxPendingBytes/2 {
			c.startTurnLocked()
			c.cond.Wait()
			continue
		}
		rec, err := c.sess.Seal(data)
		switch {
		case err == nil:
			e := c.sendEpochLocked()
			c.enqueueDataLocked(rec, len(data))
			c.noteSentLocked(e, len(data))
			c.sentBytes += uint64(len(data))
			c.noteDataLocked(e)
			return nil
		case errors.Is(err, fk1.ErrAwaitingLock):
			c.cond.Wait()
		case errors.Is(err, fk1.ErrTurnOverdue):
			c.startTurnLocked()
			c.cond.Wait()
		default:
			c.failLocked(err)
			return c.err
		}
	}
}

// Recv returns the next CONFIRMED message: one whose epoch has been confirmed
// by both locks. Tentative data is never released; if the session aborts,
// pending tentative data is discarded and the abort is returned.
func (c *Conn) Recv() (Message, error) {
	m, err := c.recvConfirmed()
	if err != nil || !c.cfg.EchoConsent {
		return m, err
	}
	kind, data, err := echoframe.Decode(m.Data)
	if err != nil || kind != echoframe.Data {
		c.Close()
		return Message{}, ErrEchoFrame
	}
	m.Data = data
	return m, nil
}

func (c *Conn) recvConfirmed() (Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.ready) == 0 {
		if c.err != nil {
			return Message{}, c.err
		}
		c.cond.Wait()
	}
	m := c.ready[0]
	c.ready = c.ready[1:]
	c.bufBytes -= len(m.Data)
	return m, nil
}

// Rekey starts a turn now (a fresh hybrid KEM exchange).
func (c *Conn) Rekey() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	if !c.startTurnLocked() {
		return ErrRekeyRate
	}
	return nil
}

// Stats returns a snapshot.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, r := c.sess.Status()
	se, re := c.sess.Epochs()
	elapsed := time.Since(c.opened).Seconds()
	rate := float64(0)
	if elapsed > 0 { rate = float64(c.rekeySent+c.rekeyReceived)/elapsed }
	return Stats{State: st, Reason: r, SendEpoch: se, RecvEpoch: re, ConfirmedEpochs: c.sess.ConfirmedEpochs(),
		AuthenticatedEpochs: c.sess.AuthenticatedEpochs(),
		RekeySentBytes:c.rekeySent,RekeyReceivedBytes:c.rekeyReceived,RekeyBytesPerSecond:rate,SessionSeconds:elapsed,
		TurnsStarted: c.turns, Pending: len(c.pending), Ready: len(c.ready),
		BufferedBytes: c.bufBytes, QueuedBytes: c.queuedBytes, Profile: c.cfg.alpn()}
}

// Err returns the terminal error, or nil while the connection is open.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close ends the session. Tentative data is discarded.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.err == nil {
		c.sess.Close()
		c.err = ErrClosed
		c.dropPendingLocked()
		c.cond.Broadcast()
	}
	c.mu.Unlock()
	c.waitWriter(2 * time.Second)
	return nil
}

// RemoteAddr returns the peer's network address.
func (c *Conn) RemoteAddr() net.Addr { return c.tc.RemoteAddr() }

// ---- internals ----------------------------------------------------------

func (c *Conn) sendEpochLocked() uint64 { se, _ := c.sess.Epochs(); return se }

func (c *Conn) noteDataLocked(epoch uint64) {
	if !c.haveData || epoch >= c.lastDataEpoch {
		c.lastDataEpoch, c.haveData = epoch, true
		c.lastDataAt = time.Now()
	}
}

// enqueueLocked queues a control record (turn, lock): never blocked.
func (c *Conn) enqueueLocked(rec []byte) { c.enqueueDataLocked(rec, 0) }

func (c *Conn) enqueueDataLocked(rec []byte, n int) {
	c.outq = append(c.outq, rec)
	c.queuedBytes += n
	c.cond.Broadcast()
}

func (c *Conn) noteSentLocked(epoch uint64, n int) {
	if k := len(c.sentUnconf); k > 0 && c.sentUnconf[k-1].epoch == epoch {
		c.sentUnconf[k-1].n += n
		return
	}
	c.sentUnconf = append(c.sentUnconf, epochBytes{epoch, n})
}

// unconfSentLocked returns data bytes sent in epochs not yet confirmed.
func (c *Conn) unconfSentLocked() int {
	i := 0
	for i < len(c.sentUnconf) && c.sess.IsConfirmed(c.sentUnconf[i].epoch) {
		i++
	}
	c.sentUnconf = c.sentUnconf[i:]
	sum := 0
	for _, e := range c.sentUnconf {
		sum += e.n
	}
	return sum
}

func (c *Conn) dropPendingLocked() {
	for _, m := range c.pending {
		c.bufBytes -= len(m.Data)
		c.discardedRecvBytes += uint64(len(m.Data))
		clear(m.Data)
	}
	c.pending = nil
	c.echoHistory = nil
}

// Local limiter: 80% of the peer's rate, burst 8 (the peer allows burst 10).
const localTurnBurst = 8

func (c *Conn) allowTurnLocked() bool {
	if c.cfg.LockS && time.Now().Before(c.nextTurnAt) { return false }
	if c.cfg.MaxPeerTurnRate <= 0 {
		return true
	}
	now := time.Now()
	c.turnTokens = min(localTurnBurst, c.turnTokens+now.Sub(c.turnLast).Seconds()*0.8*c.cfg.MaxPeerTurnRate)
	c.turnLast = now
	if c.turnTokens < 1 {
		return false
	}
	c.turnTokens--
	return true
}

// startTurnLocked starts a turn if none is pending. It returns false only
// when the local turn-rate limiter refused (the caller may retry later).
func (c *Conn) startTurnLocked() bool {
	if st, _ := c.sess.Status(); st != fk1.StateActive {
		return true // a turn is already in progress (or the session is ending)
	}
	if !c.allowTurnLocked() {
		return false
	}
	rec, err := c.sess.StartTurn()
	switch {
	case err == nil:
		c.turns++
		if c.cfg.LockS { c.nextTurnAt = time.Now().Add(c.cfg.MinTurnSpacing) }
		c.enqueueLocked(rec)
	case errors.Is(err, fk1.ErrTurnPending):
	default:
		c.failLocked(err)
	}
	return true
}

// promoteLocked releases tentative messages whose epoch is now confirmed.
func (c *Conn) promoteLocked() {
	i := 0
	for ; i < len(c.pending) && c.releaseEpochLocked(c.pending[i].Epoch); i++ {
		c.ready = append(c.ready, c.pending[i])
	}
	if i > 0 {
		c.pending = c.pending[i:]
		c.cond.Broadcast()
	}
}

func (c *Conn) failLocked(err error) {
	if c.err != nil {
		return
	}
	_, r := c.sess.Status()
	if r == fk1.AbortNone {
		c.sess.Close()
		if errors.Is(err, ErrPeerClosed) || errors.Is(err, ErrClosed) {
			c.err = err
		} else {
			c.err = &AbortError{Reason: fk1.AbortProtocolViolation, Err: err}
		}
	} else {
		c.err = &AbortError{Reason: r, Err: err}
	}
	c.dropPendingLocked() // tentative data is never released after an abort
	c.cond.Broadcast()
}

func (c *Conn) readLoop() {
	var lenb [4]byte
	for {
		if _, err := io.ReadFull(c.tc, lenb[:]); err != nil {
			c.mu.Lock()
			if errors.Is(err, io.EOF) {
				err = ErrPeerClosed
			}
			c.failLocked(err)
			c.mu.Unlock()
			return
		}
		n := binary.BigEndian.Uint32(lenb[:])
		if n > MaxMessageSize+64*1024 {
			c.mu.Lock()
			c.failLocked(ErrTooLarge)
			c.mu.Unlock()
			return
		}
		rec := make([]byte, n)
		if _, err := io.ReadFull(c.tc, rec); err != nil {
			c.mu.Lock()
			c.failLocked(err)
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		if c.err != nil {
			c.mu.Unlock()
			return
		}
		before := c.sess.AuthenticatedEpochs()
		if rekeyRecord(rec) { c.rekeyReceived += uint64(len(rec)+4) }
		d, replies, err := c.sess.OpenDelivery(rec)
		if err == nil && c.cfg.LockS && c.sess.AuthenticatedEpochs() > before {
			c.nextTurnAt = time.Now().Add(c.cfg.MinTurnSpacing)
		}
		for _, r := range replies { // sent even with ErrLockMismatch (two-sided lock)
			c.enqueueLocked(r)
		}
		if d != nil {
			// E-C1: epoch zero is control-only in the explicit signed profile.
			if c.cfg.LockS && d.Epoch == 0 {
				clear(d.Data)
				c.failLocked(ErrProfile)
				c.mu.Unlock()
				return
			}
			if c.bufBytes+len(d.Data) > c.cfg.MaxPendingBytes {
				c.sess.Close()
				c.err = &AbortError{Reason: fk1.AbortRecordBound, Err: ErrBuffered}
				c.dropPendingLocked()
				c.cond.Broadcast()
				c.mu.Unlock()
				return
			}
			c.pending = append(c.pending, Message{Data: d.Data, Epoch: d.Epoch})
			c.bufBytes += len(d.Data)
			c.noteDataLocked(d.Epoch)
		}
		if err == nil {
			c.rememberEchoLocked()
		}
		c.promoteLocked()
		if err != nil && !errors.Is(err, fk1.ErrAwaitingLock) {
			c.failLocked(err)
		}
		c.cond.Broadcast()
		c.mu.Unlock()
	}
}

func (c *Conn) writeLoop() {
	defer func() {
		c.mu.Lock()
		c.done = true
		c.cond.Broadcast()
		c.mu.Unlock()
		c.tc.Close()
		close(c.stop)
	}()
	for {
		c.mu.Lock()
		for len(c.outq) == 0 && c.err == nil {
			c.cond.Wait()
		}
		if len(c.outq) == 0 { // terminal and drained (LOCK_R already flushed)
			c.mu.Unlock()
			return
		}
		batch := c.outq
		c.outq, c.queuedBytes = nil, 0
		c.cond.Broadcast() // wake senders blocked on MaxQueuedBytes
		c.mu.Unlock()
		var buf bytes.Buffer
		var controlBytes uint64
		for _, rec := range batch {
			if rekeyRecord(rec) { controlBytes += uint64(len(rec)+4) }
			var lb [4]byte
			binary.BigEndian.PutUint32(lb[:], uint32(len(rec)))
			buf.Write(lb[:])
			buf.Write(rec)
		}
		c.tc.SetWriteDeadline(time.Now().Add(c.cfg.LockTimeout))
		if _, err := c.tc.Write(buf.Bytes()); err != nil {
			c.mu.Lock()
			c.failLocked(err)
			c.outq = nil
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		c.rekeySent += controlBytes
		c.mu.Unlock()
	}
}

func rekeyRecord(rec []byte) bool {
	if len(rec)<2{return false}
	switch fk1.RecordType(rec[1]) {case fk1.TypeTurn,fk1.TypeTurnResp,fk1.TypeTurnFin,fk1.TypeLock:return true}
	return false
}

func (c *Conn) tickLoop() {
	t := time.NewTicker(c.cfg.TickInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		c.mu.Lock()
		if c.err != nil {
			c.mu.Unlock()
			return
		}
		if err := c.sess.Tick(); err != nil {
			c.failLocked(err)
			c.mu.Unlock()
			return
		}
		st, _ := c.sess.Status()
		if st == fk1.StateActive {
			due := c.sess.TurnDue()
			if !due && c.cfg.ConfirmDelay > 0 && c.haveData && !c.sess.IsConfirmed(c.lastDataEpoch) &&
				time.Since(c.lastDataAt) >= c.cfg.ConfirmDelay {
				due = true
			}
			if due {
				c.startTurnLocked()
			}
		}
		c.promoteLocked()
		c.cond.Broadcast() // lets Send retry a turn the local limiter deferred
		c.mu.Unlock()
	}
}

func (c *Conn) waitWriter(d time.Duration) {
	select {
	case <-c.stop:
	case <-time.After(d):
		c.tc.Close()
	}
}

// Listener accepts Eva-Galaxy connections.
type Listener struct {
	ln  net.Listener
	cfg Config
}

// Listen starts a listener. Every accepted peer must present the pinned key.
func Listen(network, addr string, cfg Config) (*Listener, error) {
	if _, err := cfg.withDefaults(); err != nil {
		return nil, err
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	return &Listener{ln: ln, cfg: cfg}, nil
}

// Accept waits for a connection and completes the TLS and FK-1 setup.
func (l *Listener) Accept() (*Conn, error) {
	nc, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	return Server(nc, l.cfg)
}

// Addr returns the listening address.
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

// Close stops listening.
func (l *Listener) Close() error { return l.ln.Close() }

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

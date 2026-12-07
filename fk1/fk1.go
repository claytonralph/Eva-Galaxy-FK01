// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

// Package fk1 is a research reference implementation of FK-1, the first
// concrete Flying Key protocol for EVA-GALAXY.
//
// FK-1 is a continuous-rekeying layer for an ordered, reliable transport
// (for example a TLS 1.3 record stream). It is built only from established
// primitives:
//
//   - ML-KEM-768 (FIPS 203) + X25519, combined as a hybrid KEM, for "turns"
//   - HKDF and HMAC with selectable SHA3-256 or SHA-256 suites; the
//     evagalaxy transport selects the nested SHA-256 (FK1-v3) suite
//   - AES-256-GCM for record protection
//   - pluggable identity signatures for signed turns; the core provides
//     Ed25519 and a composite combiner, and the evagalaxy transport supports
//     ML-DSA-65 with Ed25519 using Go 1.27
//
// The Flying Key metaphor maps onto three mechanisms:
//
//	trajectory  = per-record symmetric chain (forward secrecy)
//	turn        = fresh hybrid KEM exchange mixed into the root key
//	              (post-compromise security)
//	lock        = mandatory, bidirectional key confirmation over a chained
//	              hash of every record of the closed epoch (detects any
//	              injection, deletion or modification made with stolen keys)
//
// This is the FK-1 core of Eva-Galaxy, taken from the HARDEN candidate
// (Research Note 17): two-sided lock, lifecycle states and timers, selectable
// KDF suite, delivery epochs. Eva-Galaxy additionally enforces LC-6 and always
// runs in signed mode. v0.2 adds length-prefixed encodings (wire version 2),
// the nested FK1-v3 key schedule, the optional dual-KEM turn (TURN-FIN) and a
// peer turn-rate limit; the Eva-Galaxy transport enables all of them.
// The v0.3 LOCK-S profile additionally uses explicit identity-signed epoch
// confirmation callbacks; the historical v0.2 profile remains distinct.
//
// RESEARCH CODE. Not reviewed, not constant-time audited, no guaranteed
// zeroisation (Go cannot guarantee it). Do not use to protect real data.
package fk1

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"hash"
	"time"
)

// Version is the wire version of this draft.
const Version = 2 // Eva-Galaxy v0.2: length-prefixed encodings, optional dual-KEM turn

// Role is fixed by the underlying handshake.
type Role uint8

const (
	Client Role = 1
	Server Role = 2
)

// RecordType identifies the content of a record.
type RecordType uint8

const (
	TypeData     RecordType = 1
	TypeTurn     RecordType = 2
	TypeTurnResp RecordType = 3
	TypeLock     RecordType = 4
	TypeTurnFin  RecordType = 5 // dual-KEM turn: initiator's encapsulation to the responder
)

const (
	headerLen = 18 // version(1) type(1) epoch(8) seq(8)
	tagLen    = 16 // AES-GCM tag
)

var (
	ErrClosed        = errors.New("fk1: session closed after a fatal error")
	ErrAwaitingLock  = errors.New("fk1: new epoch not yet confirmed by the peer's lock")
	ErrTurnPending   = errors.New("fk1: a turn is already in progress")
	ErrBadRecord     = errors.New("fk1: record failed authentication or is out of order")
	ErrBadSignature  = errors.New("fk1: turn signature invalid")
	ErrLockMismatch  = errors.New("fk1: lock mismatch: keys or epoch transcripts diverge (tampering detected)")
	ErrUnexpected    = errors.New("fk1: unexpected record for current state")
	ErrBadConfig     = errors.New("fk1: invalid configuration")
	ErrMalformedBody = errors.New("fk1: malformed control body")
	ErrTurnOverdue   = errors.New("fk1: too many records without a confirmed turn; start a turn")
	ErrLockTimeout   = errors.New("fk1: peer did not complete the turn within LockTimeout")
	ErrEpochExpired  = errors.New("fk1: epoch exceeded MaxUnconfirmedAge without confirmation")
	ErrLocalClose    = errors.New("fk1: session closed by the application")
	ErrTurnRate      = errors.New("fk1: peer started turns faster than MaxPeerTurnRate allows")
)

// KDFSuite selects the hash for HKDF, the lock MAC and the ctx/transcript
// summaries. The per-record chain step stays cSHAKE256 in both suites.
type KDFSuite uint8

const (
	KDFSHA3_256 KDFSuite = 0 // baseline
	KDFSHA256   KDFSuite = 1 // H04 candidate: HMAC/HKDF-SHA-256 (analysed dual-PRF class)
	// KDFNestedSHA256 (Eva-Galaxy v0.2, "FK1-v3"): one secret per Extract,
	// PRK = HMAC(...HMAC(HMAC(RK, ss_KEM1), ss_KEM2)..., ss_X25519). With the root
	// key revealed, a single uniform 32-byte KEM secret makes its Extract a
	// swap-PRF instance with a fixed-length uniform key (Backendal et al. 2023,
	// Thm 11) instead of the unproven CONCAT-PRF assumption (Notes 18-19).
	KDFNestedSHA256 KDFSuite = 2
)

// State is the externally visible lifecycle state (H02).
type State uint8

const (
	StateActive       State = 1 // no turn in progress
	StateTurnInFlight State = 2 // initiator: TURN sent, TURN-RESP not yet received
	StateAwaitingLock State = 3 // new keys agreed, peer lock not yet verified
	StateClosed       State = 4 // terminal
)

// AbortReason records why a session closed (H02).
type AbortReason uint8

const (
	AbortNone              AbortReason = 0
	AbortTamperDetected    AbortReason = 1 // lock mismatch: cryptographic evidence of compromise
	AbortAuthFailure       AbortReason = 2 // turn signature invalid
	AbortProtocolViolation AbortReason = 3 // record auth/order failure or out-of-state record
	AbortLockTimeout       AbortReason = 4 // turn not completed in time (ambiguous: loss or attack)
	AbortEpochExpired      AbortReason = 5 // epoch unconfirmed for longer than MaxUnconfirmedAge
	AbortRecordBound       AbortReason = 6 // G6 record bound exceeded by the peer
	AbortLocalClose        AbortReason = 7 // application closed the session
	AbortLocalSigner       AbortReason = 8 // local signer unavailable; no peer attribution
)

// Delivery is application data with the epoch it was received in. It is
// TENTATIVE until Session.IsConfirmed(Epoch) is true (H05).
type Delivery struct {
	Data  []byte
	Epoch uint64
}

// TranscriptHash selects the collision-resistant hash used for the per-epoch
// record transcript (the LOCK input). Both options target 128-bit collision
// resistance. The key schedule and lock MAC use the independently selected
// KDFSuite hash (SHA3-256 or SHA-256).
type TranscriptHash uint8

const (
	TranscriptSHA3_256 TranscriptHash = 0 // default, suite FK1-S3
	TranscriptSHA256   TranscriptHash = 1 // suite FK1-S2T
)

// Signer produces signatures with a long-term identity key that is held
// outside the session state (for example in an HSM).
type Signer interface {
	Sign(msg []byte) ([]byte, error)
}

// Verifier checks the peer's long-term identity signatures.
type Verifier interface {
	Verify(msg, sig []byte) bool
}

// Config configures a session.
type Config struct {
	// LockSign and LockVerify jointly enable the explicit version-3 confirmation mode.
	// Both are required, together with signed TURN identities and a 32-byte SID.
	LockSign   func(LockConfirmation) ([]byte, error)
	LockVerify func(LockConfirmation, []byte) bool

	Role      Role
	SessionID []byte // unique per session, from the handshake
	Secret    []byte // >= 32 bytes, authenticated handshake output (e.g. TLS exporter)

	// Signed mode: set both. Unsigned mode: leave both nil.
	Identity     Signer
	PeerIdentity Verifier

	// TranscriptHash selects the LOCK transcript hash (default SHA3-256).
	TranscriptHash TranscriptHash

	// MaxUnconfirmedRecords, if > 0, bounds the data records per direction in
	// an epoch. When reached, Seal returns ErrTurnOverdue until a turn is
	// confirmed, and Open rejects further data records as fatal. This turns
	// "detection at the next lock" into a bounded exposure window.
	MaxUnconfirmedRecords uint64

	// KDF selects the key-schedule hash (default SHA3-256, as the baseline).
	KDF KDFSuite

	// Lifecycle timers (zero disables). Clock defaults to time.Now.
	// TurnInterval: TurnDue() reports true once the epoch is this old.
	// LockTimeout: abort if a started turn is not completed within it.
	// MaxUnconfirmedAge: abort if the current epoch exceeds this age.
	Clock             func() time.Time
	TurnInterval      time.Duration
	LockTimeout       time.Duration
	MaxUnconfirmedAge time.Duration

	// DualKEM (Eva-Galaxy v0.2): both parties contribute an ML-KEM-768
	// encapsulation to every turn (three-message turn: TURN, TURN-RESP, TURN-FIN).
	// The new epoch stays secret if EITHER KEM exchange is uncompromised, e.g.
	// an attacker who steals one side's in-flight turn secrets (its ML-KEM
	// decapsulation key) still lacks the other exchange. It does NOT help if
	// one party's RNG is fully broken: in ML-KEM the encapsulator's coin fixes
	// the shared secret, so a bad RNG leaks both exchanges that party touches.
	DualKEM bool

	// MaxPeerTurnRate, if > 0, bounds turns started by the peer (per second,
	// burst 10). Exceeding it aborts with ProtocolViolation (DoS protection).
	MaxPeerTurnRate float64
}

// Session is one endpoint of an FK-1 session. Not safe for concurrent use.
type Session struct {
	role       Role
	sid        []byte
	signer     Signer
	peer       Verifier
	closed     bool
	lockSign   func(LockConfirmation) ([]byte, error)
	lockVerify func(LockConfirmation, []byte) bool

	rk    []byte   // root key of the newest agreed epoch
	prevT [32]byte // transcript hash of the last confirmed epoch

	sendEpoch, recvEpoch uint64
	sendSeq, recvSeq     uint64
	sendCK, recvCK       []byte
	hSend, hRecv         hash.Hash // running hash of every record of the current epoch, per direction
	newTH                func() hash.Hash
	maxUnconf            uint64
	confirmed            uint64 // records of epochs < confirmed are confirmed by both locks
	kdf                  func() hash.Hash
	kdfSuite             KDFSuite
	clock                func() time.Time
	turnInterval         time.Duration
	lockTimeout          time.Duration
	maxAge               time.Duration
	epochStart           time.Time
	pendingSince         time.Time
	reason               AbortReason
	lastEpoch            uint64
	dualKEM              bool
	turnRate             float64
	turnTokens           float64
	turnRefill           time.Time

	turn *turnState
}

type turnState struct {
	initiator bool
	epoch     uint64 // epoch being closed

	// initiator secrets before agreement
	dk      *mlkem.DecapsulationKey768
	xk      *ecdh.PrivateKey
	turnPub []byte // ekKEM || xPub sent in TURN

	agreed           bool
	awaitingPeerLock bool
	kLock            []byte
	nextRecvCK       []byte // responder only: receive chain for epoch+1
	sendFinal        [32]byte
	recvFinal        [32]byte
	recvFinalSet     bool

	// dual-KEM responder state while waiting for TURN-FIN
	waitFin bool
	ssR     []byte // responder's encapsulation secret (to the initiator's key)
	ssX     []byte
	dkR     *mlkem.DecapsulationKey768
	ekR     []byte
	ct      []byte
	xPubR   []byte
}

// NewSession creates an endpoint in epoch 0.
func NewSession(cfg Config) (*Session, error) {
	if (cfg.Role != Client && cfg.Role != Server) || len(cfg.Secret) < 32 || len(cfg.SessionID) == 0 {
		return nil, ErrBadConfig
	}
	if (cfg.Identity == nil) != (cfg.PeerIdentity == nil) {
		return nil, ErrBadConfig
	}
	if (cfg.LockSign == nil) != (cfg.LockVerify == nil) || (cfg.LockSign != nil && (!cfg.DualKEM || cfg.Identity == nil || len(cfg.SessionID) != 32)) {
		return nil, ErrBadConfig
	}
	s := &Session{
		lockSign:   cfg.LockSign,
		lockVerify: cfg.LockVerify,
		role:       cfg.Role,
		sid:        append([]byte(nil), cfg.SessionID...),
		signer:     cfg.Identity,
		peer:       cfg.PeerIdentity,
		maxUnconf:  cfg.MaxUnconfirmedRecords,
	}
	s.kdfSuite = cfg.KDF
	switch cfg.KDF {
	case KDFSHA3_256:
		s.kdf = newSHA3
	case KDFSHA256:
		s.kdf = sha256.New
	case KDFNestedSHA256:
		s.kdf = sha256.New // nested suite
	default:
		return nil, ErrBadConfig
	}
	// LC-6 (Note 17): an honest session must be able to start and finish a
	// turn before its epoch expires, otherwise it aborts with EpochExpired.
	if cfg.TurnInterval > 0 && cfg.LockTimeout > 0 && cfg.MaxUnconfirmedAge > 0 &&
		cfg.TurnInterval+cfg.LockTimeout >= cfg.MaxUnconfirmedAge {
		return nil, ErrBadConfig
	}
	s.clock = cfg.Clock
	if s.clock == nil {
		s.clock = time.Now
	}
	s.turnInterval, s.lockTimeout, s.maxAge = cfg.TurnInterval, cfg.LockTimeout, cfg.MaxUnconfirmedAge
	s.epochStart = s.clock()
	s.dualKEM, s.turnRate = cfg.DualKEM, cfg.MaxPeerTurnRate
	s.turnTokens, s.turnRefill = turnBurst, s.epochStart
	switch cfg.TranscriptHash {
	case TranscriptSHA3_256:
		s.newTH = newSHA3
	case TranscriptSHA256:
		s.newTH = sha256.New
	default:
		return nil, ErrBadConfig
	}
	prk := must(hkdf.Extract(s.kdf, cfg.Secret, cat([]byte("FK1-v1 init"), s.sid)))
	s.rk = must(hkdf.Expand(s.kdf, prk, "FK1 root", 32))
	c2s := must(hkdf.Expand(s.kdf, prk, "FK1 c2s", 32))
	s2c := must(hkdf.Expand(s.kdf, prk, "FK1 s2c", 32))
	clear(prk)
	s.sendCK, s.recvCK = s.dirKeys(c2s, s2c)
	s.hSend, s.hRecv = s.newTH(), s.newTH()
	s.prevT = s.sum(cat([]byte("FK1 genesis"), s.sid))
	return s, nil
}

// Signed reports whether turns are signed with long-term identities.
func (s *Session) Signed() bool { return s.signer != nil }

// Epochs returns the current send and receive epochs.
func (s *Session) Epochs() (send, recv uint64) { return s.sendEpoch, s.recvEpoch }

// Confirmed reports whether the newest epoch has been confirmed by both locks.
func (s *Session) Confirmed() bool { return s.turn == nil || !s.turn.agreed }

// ConfirmedEpochs returns n such that every record of epochs < n has been
// confirmed by both locks. Data from epoch >= n is TENTATIVE: it was
// authenticated with keys an attacker who compromised the session could
// hold, and is only confirmed retrospectively by the next lock. Applications
// with irreversible effects should commit data only once its epoch is < n.
func (s *Session) ConfirmedEpochs() uint64 { return s.confirmed }

// Closed reports whether the session hit a fatal error.
func (s *Session) Closed() bool { return s.closed }

// Seal protects application data. It fails with ErrAwaitingLock while the
// sender has moved to a new epoch whose keys the peer has not yet confirmed.
func (s *Session) Seal(plaintext []byte) ([]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	if s.turn != nil && s.turn.awaitingPeerLock && s.sendEpoch == s.turn.epoch+1 {
		return nil, ErrAwaitingLock
	}
	if s.turn != nil && s.turn.waitFin { // dual-KEM responder: epoch-e send direction is final
		return nil, ErrAwaitingLock
	}
	if s.maxUnconf > 0 && s.sendSeq >= s.maxUnconf {
		return nil, ErrTurnOverdue
	}
	if err := s.Tick(); err != nil {
		return nil, err
	}
	return s.seal(TypeData, plaintext), nil
}

// StartTurn begins a turn: a fresh hybrid KEM exchange that will move both
// parties to the next epoch. Returns the TURN record to send.
func (s *Session) StartTurn() ([]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	if s.turn != nil {
		return nil, ErrTurnPending
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ekKEM := dk.EncapsulationKey().Bytes()
	xPub := xk.PublicKey().Bytes()
	e := s.sendEpoch
	var sig []byte
	if s.signer != nil {
		if sig, err = s.signer.Sign(s.turnSigMsg(s.role, e, ekKEM, xPub)); err != nil {
			return nil, err
		}
	}
	rec := s.seal(TypeTurn, pack(ekKEM, xPub, sig))
	s.turn = &turnState{initiator: true, epoch: e, dk: dk, xk: xk, turnPub: cat(ekKEM, xPub)}
	s.pendingSince = s.clock()
	return rec, nil
}

// Open authenticates and processes one record from the peer. It returns any
// application data and any control records that must be sent back, in order.
// Every error except ErrAwaitingLock is fatal and closes the session.
func (s *Session) Open(rec []byte) (data []byte, replies [][]byte, err error) {
	if s.closed {
		return nil, nil, ErrClosed
	}
	if err := s.Tick(); err != nil {
		return nil, nil, err
	}
	data, replies, err = s.open(rec)
	if err != nil {
		s.abort(reasonFor(err))
	}
	return data, replies, err // replies may accompany ErrLockMismatch (two-sided lock)
}

func (s *Session) open(rec []byte) ([]byte, [][]byte, error) {
	if len(rec) < headerLen+tagLen || rec[0] != s.WireVersion() {
		return nil, nil, ErrBadRecord
	}
	typ := RecordType(rec[1])
	epoch := binary.BigEndian.Uint64(rec[2:10])
	seq := binary.BigEndian.Uint64(rec[10:18])

	// Responder cut-over: the initiator's first record of epoch+1 closes the
	// initiator->responder direction of the old epoch.
	if t := s.turn; t != nil && t.nextRecvCK != nil && epoch == s.recvEpoch+1 {
		t.recvFinal, t.recvFinalSet = sum32(s.hRecv), true
		clear(s.recvCK)
		s.recvEpoch++
		s.recvCK, s.recvSeq, s.hRecv = t.nextRecvCK, 0, s.newTH()
		t.nextRecvCK = nil
	}
	if epoch != s.recvEpoch || seq != s.recvSeq {
		return nil, nil, ErrBadRecord
	}
	if typ == TypeData && s.maxUnconf > 0 && seq >= s.maxUnconf {
		return nil, nil, ErrTurnOverdue
	}
	body, next, ok := openWith(s.recvCK, rec)
	if !ok {
		return nil, nil, ErrBadRecord
	}
	s.lastEpoch = epoch
	absorb(s.hRecv, rec)
	clear(s.recvCK)
	s.recvCK = next
	s.recvSeq++

	// After a turn, the peer's first record in the new epoch must be its lock.
	if t := s.turn; t != nil && t.awaitingPeerLock && s.recvEpoch == t.epoch+1 && typ != TypeLock {
		return nil, nil, ErrUnexpected
	}
	switch typ {
	case TypeData:
		return body, nil, nil
	case TypeTurn:
		r, err := s.onTurn(body)
		return nil, r, err
	case TypeTurnResp:
		r, err := s.onTurnResp(body)
		return nil, r, err
	case TypeLock:
		r, err := s.onLock(body)
		return nil, r, err
	case TypeTurnFin:
		r, err := s.onTurnFin(body)
		return nil, r, err
	}
	return nil, nil, ErrUnexpected
}

func (s *Session) onTurn(body []byte) ([][]byte, error) {
	f, err := unpack(body, 3)
	if err != nil {
		return nil, err
	}
	ekKEM, xPubI, sig := f[0], f[1], f[2]
	// Exact lengths are checked BEFORE any signature is verified (PO-KS7).
	if len(ekKEM) != mlkem.EncapsulationKeySize768 || len(xPubI) != x25519Len {
		return nil, ErrMalformedBody
	}
	if !s.allowPeerTurn() {
		return nil, ErrTurnRate
	}
	if t := s.turn; t != nil {
		if t.agreed || !t.initiator {
			return nil, ErrUnexpected
		}
		// Simultaneous turns: the request with the lower hash is ignored.
		ours, theirs := s.sum(t.turnPub), s.sum(cat(ekKEM, xPubI))
		if bytes.Compare(theirs[:], ours[:]) < 0 {
			return nil, nil // peer abandons its turn when it sees ours
		}
		s.turn = nil // abandon ours and respond to theirs
	}
	e := s.sendEpoch
	if s.peer != nil && !s.peer.Verify(s.turnSigMsg(s.peerRole(), e, ekKEM, xPubI), sig) {
		return nil, ErrBadSignature
	}
	ek, err := mlkem.NewEncapsulationKey768(ekKEM)
	if err != nil {
		return nil, ErrMalformedBody
	}
	peerX, err := ecdh.X25519().NewPublicKey(xPubI)
	if err != nil {
		return nil, ErrMalformedBody
	}
	ssK, ct := ek.Encapsulate()
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssX, err := xk.ECDH(peerX)
	if err != nil {
		return nil, ErrMalformedBody
	}
	xPubR := xk.PublicKey().Bytes()
	var ekR []byte
	var dkR *mlkem.DecapsulationKey768
	if s.dualKEM {
		if dkR, err = mlkem.GenerateKey768(); err != nil {
			return nil, err
		}
		ekR = dkR.EncapsulationKey().Bytes()
	}
	var rsig []byte
	if s.signer != nil {
		if rsig, err = s.signer.Sign(s.respSigMsg(s.role, e, cat(ekKEM, xPubI), ct, xPubR, ekR)); err != nil {
			return nil, err
		}
	}
	var resp []byte
	if s.dualKEM {
		resp = s.seal(TypeTurnResp, pack(ct, xPubR, ekR, rsig))
		// Keys are derived only when TURN-FIN arrives; TURN-RESP is our last
		// epoch-e record, so our send direction of epoch e is final now.
		s.turn = &turnState{epoch: e, waitFin: true, sendFinal: sum32(s.hSend), turnPub: cat(ekKEM, xPubI),
			ssR: ssK, ssX: ssX, dkR: dkR, ekR: ekR, ct: ct, xPubR: xPubR}
		s.pendingSince = s.clock()
		return [][]byte{resp}, nil
	}
	resp = s.seal(TypeTurnResp, pack(ct, xPubR, rsig))

	k := s.deriveEpoch(e, ssK, ssX, ekKEM, xPubI, ct, xPubR)
	clear(ssK)
	clear(ssX)
	t := &turnState{epoch: e, agreed: true, awaitingPeerLock: true, kLock: k.lock, sendFinal: sum32(s.hSend)}
	t.nextRecvCK = k.recv
	s.turn = t
	s.pendingSince = s.clock()
	// switch send direction to epoch e+1 (TURN-RESP was our last epoch-e record)
	clear(s.sendCK)
	s.sendEpoch++
	s.sendCK, s.sendSeq, s.hSend = k.send, 0, s.newTH()
	return [][]byte{resp}, nil
}

func (s *Session) onTurnResp(body []byte) ([][]byte, error) {
	t := s.turn
	if t == nil || !t.initiator || t.agreed {
		return nil, ErrUnexpected
	}
	nf := 3
	if s.dualKEM {
		nf = 4
	}
	f, err := unpack(body, nf)
	if err != nil {
		return nil, err
	}
	ct, xPubR, sig := f[0], f[1], f[nf-1]
	var ekR []byte
	if s.dualKEM {
		ekR = f[2]
		if len(ekR) != mlkem.EncapsulationKeySize768 {
			return nil, ErrMalformedBody
		}
	}
	if len(ct) != mlkem.CiphertextSize768 || len(xPubR) != x25519Len {
		return nil, ErrMalformedBody
	}
	e := t.epoch
	if s.peer != nil && !s.peer.Verify(s.respSigMsg(s.peerRole(), e, t.turnPub, ct, xPubR, ekR), sig) {
		return nil, ErrBadSignature
	}
	ssK, err := t.dk.Decapsulate(ct)
	if err != nil {
		return nil, ErrMalformedBody
	}
	peerX, err := ecdh.X25519().NewPublicKey(xPubR)
	if err != nil {
		return nil, ErrMalformedBody
	}
	ssX, err := t.xk.ECDH(peerX)
	if err != nil {
		return nil, ErrMalformedBody
	}
	ekKEM, xPubI := t.turnPub[:mlkem.EncapsulationKeySize768], t.turnPub[mlkem.EncapsulationKeySize768:]
	kems, pubs := [][]byte{ssK}, [][]byte{ekKEM, xPubI, ct, xPubR}
	var replies [][]byte
	if s.dualKEM {
		ek, err := mlkem.NewEncapsulationKey768(ekR)
		if err != nil {
			return nil, ErrMalformedBody
		}
		ssI, ctI := ek.Encapsulate()
		var fsig []byte
		if s.signer != nil {
			if fsig, err = s.signer.Sign(s.finSigMsg(s.role, e, t.turnPub, ct, xPubR, ekR, ctI)); err != nil {
				return nil, err
			}
		}
		replies = append(replies, s.seal(TypeTurnFin, pack(ctI, fsig))) // our last epoch-e record
		kems, pubs = append(kems, ssI), append(pubs, ekR, ctI)
		defer clear(ssI)
	}
	k := s.deriveEpochN(e, kems, ssX, pubs...)
	clear(ssK)
	clear(ssX)
	t.dk, t.xk = nil, nil // ephemeral secrets erased

	// Both directions of epoch e are now final from our point of view.
	t.sendFinal, t.recvFinal, t.recvFinalSet = sum32(s.hSend), sum32(s.hRecv), true
	t.agreed, t.awaitingPeerLock, t.kLock = true, true, k.lock
	T := s.transcript(e, t.sendFinal, t.recvFinal)

	clear(s.sendCK)
	s.sendEpoch++
	s.sendCK, s.sendSeq, s.hSend = k.send, 0, s.newTH()
	lock, err := s.sealConfirmation(t, T)
	if err != nil {
		return nil, err
	}

	clear(s.recvCK)
	s.recvEpoch++
	s.recvCK, s.recvSeq, s.hRecv = k.recv, 0, s.newTH()
	return append(replies, lock), nil
}

// onTurnFin completes a dual-KEM turn at the responder.
func (s *Session) onTurnFin(body []byte) ([][]byte, error) {
	t := s.turn
	if t == nil || !t.waitFin {
		return nil, ErrUnexpected
	}
	f, err := unpack(body, 2)
	if err != nil {
		return nil, err
	}
	ctI, sig := f[0], f[1]
	if len(ctI) != mlkem.CiphertextSize768 {
		return nil, ErrMalformedBody
	}
	if s.peer != nil && !s.peer.Verify(s.finSigMsg(s.peerRole(), t.epoch, t.turnPub, t.ct, t.xPubR, t.ekR, ctI), sig) {
		return nil, ErrBadSignature
	}
	ssI, err := t.dkR.Decapsulate(ctI)
	if err != nil {
		return nil, ErrMalformedBody
	}
	ekKEM, xPubI := t.turnPub[:mlkem.EncapsulationKeySize768], t.turnPub[mlkem.EncapsulationKeySize768:]
	k := s.deriveEpochN(t.epoch, [][]byte{t.ssR, ssI}, t.ssX, ekKEM, xPubI, t.ct, t.xPubR, t.ekR, ctI)
	clear(ssI)
	clear(t.ssR)
	clear(t.ssX)
	t.dkR, t.ssR, t.ssX = nil, nil, nil
	t.waitFin, t.agreed, t.awaitingPeerLock, t.kLock = false, true, true, k.lock
	t.nextRecvCK = k.recv
	clear(s.sendCK)
	s.sendEpoch++
	s.sendCK, s.sendSeq, s.hSend = k.send, 0, s.newTH()
	return nil, nil
}

// allowPeerTurn applies the MaxPeerTurnRate token bucket.
func (s *Session) allowPeerTurn() bool {
	if s.turnRate <= 0 {
		return true
	}
	now := s.clock()
	s.turnTokens += now.Sub(s.turnRefill).Seconds() * s.turnRate
	if s.turnTokens > turnBurst {
		s.turnTokens = turnBurst
	}
	s.turnRefill = now
	if s.turnTokens < 1 {
		return false
	}
	s.turnTokens--
	return true
}

const (
	turnBurst = 10
	x25519Len = 32
)

func (s *Session) onLock(body []byte) ([][]byte, error) {
	t := s.turn
	if t == nil || !t.agreed || !t.awaitingPeerLock || !t.recvFinalSet || s.recvEpoch != t.epoch+1 {
		return nil, ErrUnexpected
	}
	T := s.transcript(t.epoch, t.sendFinal, t.recvFinal)
	var replies [][]byte
	if s.lockSign != nil {
		if err := s.verifyConfirmation(t, T, body); err != nil {
			return nil, err
		}
		if !t.initiator {
			lock, err := s.sealConfirmation(t, T)
			if err != nil {
				return nil, err
			}
			replies = append(replies, lock)
		}
	} else {
		if !t.initiator {
			// H01 two-sided lock: the responder sends its own tag over ITS view
			// BEFORE verifying the initiator's, so a divergence is detectable by
			// the initiator too whenever this record is delivered.
			t.awaitingPeerLock = false
			replies = append(replies, s.seal(TypeLock, lockTag(s.kdf, t.kLock, s.role, T)))
		}
		if !hmac.Equal(body, lockTag(s.kdf, t.kLock, s.peerRole(), T)) {
			return replies, ErrLockMismatch
		}
	}
	clear(t.kLock)
	s.prevT = T
	s.confirmed = t.epoch + 1
	s.turn = nil
	s.epochStart = s.clock()
	return replies, nil
}

// ---- key schedule -------------------------------------------------------

type epochKeys struct{ send, recv, lock []byte }

// testHookSharedSecrets lets tests model a KEM break (attacker learns the
// shared secrets). Always nil outside tests.
var testHookSharedSecrets func(ssK, ssX []byte)

func (s *Session) deriveEpoch(e uint64, ssK, ssX, ekKEM, xPubI, ct, xPubR []byte) epochKeys {
	return s.deriveEpochN(e, [][]byte{ssK}, ssX, ekKEM, xPubI, ct, xPubR)
}

// deriveEpochN derives epoch e+1 from the KEM secrets (one, or two in dual-KEM
// mode), the X25519 secret and every public value of the turn.
func (s *Session) deriveEpochN(e uint64, kems [][]byte, ssX []byte, pubs ...[]byte) epochKeys {
	if testHookSharedSecrets != nil {
		testHookSharedSecrets(kems[0], ssX)
	}
	// ctx binds every public value; pack is length-prefixed (injective).
	ctx := s.sum(pack(append([][]byte{[]byte("FK1 ctx"), s.sid, u64(e), s.prevT[:]}, pubs...)...))
	var prk []byte
	switch s.kdfSuite {
	case KDFNestedSHA256:
		// FK1-v3 nested schedule: one secret per Extract, KEM secrets first,
		// X25519 last (the only non-uniform input), salted by the old root key.
		prk = append([]byte(nil), s.rk...)
		for _, ss := range kems {
			next := must(hkdf.Extract(s.kdf, ss, prk))
			clear(prk)
			prk = next
		}
		next := must(hkdf.Extract(s.kdf, ssX, prk))
		clear(prk)
		prk = next
	default:
		// Baseline (SHA3 suite): ikm = KEM secrets || ssX || ctx.
		// FK1-v2 (SHA-256 suite): ikm = KEM secrets || ssX, as in the RFC 9954
		// concatenation combiner; ctx is bound through every Expand label.
		ikm := cat(cat(kems...), ssX, ctx[:])
		if s.kdfSuite == KDFSHA256 {
			ikm = cat(cat(kems...), ssX)
		}
		prk = must(hkdf.Extract(s.kdf, ikm, s.rk))
	}
	info := string(ctx[:])
	newRK := must(hkdf.Expand(s.kdf, prk, "FK1 root"+info, 32))
	c2s := must(hkdf.Expand(s.kdf, prk, "FK1 c2s"+info, 32))
	s2c := must(hkdf.Expand(s.kdf, prk, "FK1 s2c"+info, 32))
	lock := must(hkdf.Expand(s.kdf, prk, "FK1 lock"+info, 32))
	clear(prk)
	clear(s.rk)
	s.rk = newRK
	send, recv := s.dirKeys(c2s, s2c)
	return epochKeys{send: send, recv: recv, lock: lock}
}

func (s *Session) transcript(e uint64, sendFinal, recvFinal [32]byte) [32]byte {
	c2s, s2c := sendFinal, recvFinal
	if s.role == Server {
		c2s, s2c = recvFinal, sendFinal
	}
	return s.sum(pack([]byte("FK1 transcript"), s.sid, u64(e), s.prevT[:], c2s[:], s2c[:]))
}

func lockTag(kdf func() hash.Hash, kLock []byte, r Role, T [32]byte) []byte {
	m := hmac.New(kdf, kLock)
	m.Write([]byte("FK1 lock"))
	m.Write([]byte{byte(r)})
	m.Write(T[:])
	return m.Sum(nil)
}

// Signed messages are length-prefixed field by field (pack), so each has a
// unique parse regardless of field lengths (PO-KS7).
func (s *Session) turnSigMsg(signer Role, e uint64, ekKEM, xPub []byte) []byte {
	return pack([]byte("FK1 turn"), []byte{byte(signer)}, s.sid, u64(e), s.prevT[:], ekKEM, xPub)
}

func (s *Session) respSigMsg(signer Role, e uint64, turnPub, ct, xPubR, ekR []byte) []byte {
	h := s.sum(turnPub)
	return pack([]byte("FK1 resp"), []byte{byte(signer)}, s.sid, u64(e), s.prevT[:], h[:], ct, xPubR, ekR)
}

func (s *Session) finSigMsg(signer Role, e uint64, turnPub, ct, xPubR, ekR, ctI []byte) []byte {
	h := s.sum(turnPub)
	return pack([]byte("FK1 fin"), []byte{byte(signer)}, s.sid, u64(e), s.prevT[:], h[:], ct, xPubR, ekR, ctI)
}

// ---- record layer -------------------------------------------------------

func (s *Session) seal(typ RecordType, body []byte) []byte {
	hdr := make([]byte, headerLen, headerLen+len(body)+tagLen)
	hdr[0], hdr[1] = s.WireVersion(), byte(typ)
	binary.BigEndian.PutUint64(hdr[2:10], s.sendEpoch)
	binary.BigEndian.PutUint64(hdr[10:18], s.sendSeq)
	key, nonce, next := step(s.sendCK)
	rec := newGCM(key).Seal(hdr, nonce, body, hdr)
	clear(key)
	clear(s.sendCK)
	s.sendCK = next
	s.sendSeq++
	absorb(s.hSend, rec)
	return rec
}

func openWith(ck, rec []byte) (body, next []byte, ok bool) {
	key, nonce, next := step(ck)
	defer clear(key)
	body, err := newGCM(key).Open(nil, nonce, rec[headerLen:], rec[:headerLen])
	if err != nil {
		clear(next)
		return nil, nil, false
	}
	return body, next, true
}

// step advances the symmetric chain: one-way, so a captured chain key
// cannot recompute earlier message keys. cSHAKE256 keyed by the chain key
// (domain-separated by its customisation string) is used as the PRF: one
// Keccak permutation instead of ~12 for three HMAC-based HKDF expansions.
func step(ck []byte) (key, nonce, next []byte) {
	h := sha3.NewCSHAKE256(nil, []byte("FK1-v1 chain step"))
	h.Write(ck)
	out := make([]byte, 32+12+32)
	h.Read(out)
	return out[:32:32], out[32:44:44], out[44:]
}

func newGCM(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

// absorb adds a record, length-prefixed, to a direction's epoch transcript.
// The full ciphertext is hashed: an attacker holding stolen keys can forge
// GCM tags, so binding only headers or tags would not detect tampering.
func absorb(h hash.Hash, rec []byte) {
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(rec))))
	h.Write(rec)
}

func sum32(h hash.Hash) (out [32]byte) {
	copy(out[:], h.Sum(nil))
	return
}

// ---- helpers ------------------------------------------------------------

// Tick enforces the lifecycle timers (H02). Call it periodically; Seal and
// Open call it too. It returns ErrClosed-class errors once the session ends.
func (s *Session) Tick() error {
	if s.closed {
		return ErrClosed
	}
	now := s.clock()
	if t := s.turn; t != nil && s.lockTimeout > 0 && now.Sub(s.pendingSince) > s.lockTimeout {
		s.abort(AbortLockTimeout)
		return ErrLockTimeout
	}
	if s.maxAge > 0 && now.Sub(s.epochStart) > s.maxAge {
		s.abort(AbortEpochExpired)
		return ErrEpochExpired
	}
	return nil
}

// TurnDue reports whether the driver should start a turn now.
func (s *Session) TurnDue() bool {
	return !s.closed && s.turn == nil && s.turnInterval > 0 && s.clock().Sub(s.epochStart) >= s.turnInterval
}

// Status returns the lifecycle state and, if closed, the reason.
func (s *Session) Status() (State, AbortReason) {
	switch {
	case s.closed:
		return StateClosed, s.reason
	case s.turn == nil:
		return StateActive, AbortNone
	case s.turn.agreed:
		return StateAwaitingLock, AbortNone
	default:
		return StateTurnInFlight, AbortNone
	}
}

// Close ends the session at the application's request.
func (s *Session) Close() {
	if !s.closed {
		s.abort(AbortLocalClose)
	}
}

// OpenDelivery is Open with the record's epoch attached (H05).
func (s *Session) OpenDelivery(rec []byte) (*Delivery, [][]byte, error) {
	data, replies, err := s.Open(rec)
	if data == nil {
		return nil, replies, err
	}
	return &Delivery{Data: data, Epoch: s.lastEpoch}, replies, err
}

// IsConfirmed reports whether data received in epoch e is confirmed by both
// locks (H05). Unconfirmed data must be treated as tentative.
func (s *Session) IsConfirmed(e uint64) bool { return e < s.confirmed }

func reasonFor(err error) AbortReason {
	switch {
	case errors.Is(err, ErrLocalLockSigner):
		return AbortLocalSigner
	case errors.Is(err, ErrLockMismatch):
		return AbortTamperDetected
	case errors.Is(err, ErrBadSignature):
		return AbortAuthFailure
	case errors.Is(err, ErrTurnOverdue):
		return AbortRecordBound
	default:
		return AbortProtocolViolation
	}
}

func (s *Session) abort(r AbortReason) {
	if s.reason == AbortNone {
		s.reason = r
	}
	s.fail()
}

func (s *Session) fail() {
	s.closed = true
	clear(s.sendCK)
	clear(s.recvCK)
	clear(s.rk)
	s.turn = nil
}

func (s *Session) dirKeys(c2s, s2c []byte) (send, recv []byte) {
	if s.role == Client {
		return c2s, s2c
	}
	return s2c, c2s
}

func (s *Session) peerRole() Role {
	if s.role == Client {
		return Server
	}
	return Client
}

func newSHA3() hash.Hash { return sha3.New256() }

func (s *Session) sum(b []byte) (out [32]byte) {
	h := s.kdf()
	h.Write(b)
	copy(out[:], h.Sum(nil))
	return
}

func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func cat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func pack(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		if len(f) > 0xFFFF {
			panic("fk1: pack field longer than 65535 bytes") // keeps the encoding injective
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(f)))
		out = append(out, f...)
	}
	return out
}

func unpack(b []byte, n int) ([][]byte, error) {
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		if len(b) < 2 {
			return nil, ErrMalformedBody
		}
		l := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+l {
			return nil, ErrMalformedBody
		}
		out = append(out, b[2:2+l])
		b = b[2+l:]
	}
	if len(b) != 0 {
		return nil, ErrMalformedBody
	}
	return out, nil
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

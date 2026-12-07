// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// LockRequest is a typed candidate-v0.3 confirmation request. It is not a
// general-purpose signing API. The session identifier is the TLS exporter SID.
type LockRequest struct {
	Role       fk1.Role
	Session    [32]byte
	Epoch      uint64
	Transcript [32]byte
}

const (
	lockRequestSize    = 73
	lockSignatureLimit = 4096
	lockSignerCapacity = 4096
)

var (
	ErrLockSignerConflict    = errors.New("lock signer: confirmation already requested")
	ErrLockSignerRole        = errors.New("lock signer: wrong role")
	ErrLockSignerCapacity    = errors.New("lock signer: lifetime capacity reached")
	ErrLockSignerUnavailable = errors.New("lock signer: unavailable")
)

// LockSigner is a single-role, bounded lifetime signing service. Its spent
// set is process-local, never evicted and intentionally not crash-persistent.
// It must not be reused across a restarted session. The caller must establish
// peer identity trust independently. This does not establish transcript truth.
type echoChain struct { count uint64; previous string }

type LockSigner struct {
	echoEnabled bool
	echoEvidence map[[40]byte][32]byte
	echoLast map[string]echoChain
	identity *Identity
	mu     sync.Mutex
	role   fk1.Role
	signer fk1.Signer
	spent  map[[40]byte]struct{}
	turnWindow time.Time
	turnDecisions int
}

// NewLockSigner is used inside the candidate signer process, not by the
// connection process. Both identity components are required.
func NewLockSigner(id *Identity, role fk1.Role) (*LockSigner, error) {
	if role != fk1.Client && role != fk1.Server {
		return nil, ErrLockSignerRole
	}
	if id == nil || len(id.priv) != ed25519.PrivateKeySize || len(id.pqSeed) == 0 || pqImpl == nil {
		return nil, ErrLockSignerUnavailable
	}
	ps, _, err := pqImpl.signer(id.pqSeed)
	if err != nil {
		return nil, err
	}
	return &LockSigner{identity:id, role: role, signer: fk1.CompositeSigner{Label: pqContext, A: ps, B: fk1.Ed25519IdentityFromKey(id.priv)}, spent: make(map[[40]byte]struct{})}, nil
}

func lockRequestBody(r LockRequest) []byte {
	// Match SERAPHIM C-1's length-prefixed message, using the existing
	// composite representative and ML-DSA context. No wire mode is activated.
	var b []byte
	for _, f := range [][]byte{[]byte("FK1 slock"), {byte(r.Role)}, r.Session[:], binary.BigEndian.AppendUint64(nil, r.Epoch), r.Transcript[:]} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
		b = append(b, f...)
	}
	return b
}

func (s *LockSigner) SignLock(r LockRequest) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Role != s.role {
		return nil, ErrLockSignerRole
	}
	var key [40]byte
	copy(key[:32], r.Session[:])
	binary.BigEndian.PutUint64(key[32:], r.Epoch)
	if _, ok := s.spent[key]; ok {
		return nil, ErrLockSignerConflict
	}
	if len(s.spent) >= lockSignerCapacity {
		return nil, ErrLockSignerCapacity
	}
	// Reserve before invoking the primitive; an uncertain outcome cannot be retried.
	s.spent[key] = struct{}{}
	sig, err := s.signer.Sign(lockRequestBody(r))
	if err != nil || len(sig) == 0 || len(sig) > lockSignatureLimit {
		return nil, ErrLockSignerUnavailable
	}
	s.rememberEchoSignLocked(r)
	return sig, nil
}

// VerifyLockSignature verifies both components against independently pinned public keys.
func VerifyLockSignature(ed ed25519.PublicKey, pq []byte, r LockRequest, sig []byte) bool {
	if (r.Role != fk1.Client && r.Role != fk1.Server) || len(ed) != ed25519.PublicKeySize || pqImpl == nil || len(sig) > lockSignatureLimit {
		return false
	}
	pv, err := pqImpl.verifier(pq)
	if err != nil {
		return false
	}
	return (fk1.CompositeVerifier{Label: pqContext, A: pv, B: fk1.Ed25519Verifier(ed)}).Verify(lockRequestBody(r), sig)
}

func encodeLockRequest(r LockRequest) [lockRequestSize]byte {
	var b [lockRequestSize]byte
	b[0] = byte(r.Role)
	copy(b[1:33], r.Session[:])
	binary.BigEndian.PutUint64(b[33:41], r.Epoch)
	copy(b[41:], r.Transcript[:])
	return b
}
func decodeLockRequest(b [lockRequestSize]byte) LockRequest {
	r := LockRequest{Role: fk1.Role(b[0]), Epoch: binary.BigEndian.Uint64(b[33:41])}
	copy(r.Session[:], b[1:33])
	copy(r.Transcript[:], b[41:])
	return r
}
func writeLockBytes(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}

// ServeLockSigner uses only inherited pipes, one fixed-size request at a time.
// EOF between requests is a normal stop. Partial frames and I/O errors are fatal.
// The owning process must enforce a deadline and terminate a failed child.
func ServeLockSigner(in io.Reader, out io.Writer, s *LockSigner) error {
	return serveLockSigner(in, out, s, nil)
}

// ServeAuditedLockSigner records each completed signing decision before
// returning any response. Failure to record is terminal.
func ServeAuditedLockSigner(in io.Reader, out io.Writer, s *LockSigner, audit *SignerAudit) error {
	if audit == nil { return ErrLockSignerUnavailable }
	return serveLockSigner(in, out, s, audit)
}

func serveLockSigner(in io.Reader, out io.Writer, s *LockSigner, audit *SignerAudit) error {
	if s == nil {
		return ErrLockSignerUnavailable
	}
	for {
		var b [lockRequestSize]byte
		if _, err := io.ReadFull(in, b[:1]); err != nil {
			if errors.Is(err, io.EOF) { return nil }
			return err
		}
		if b[0] == echoRequestMarker {
			if err:=serveEchoRequest(in,out,s,audit);err!=nil{return err}
			continue
		}
		if b[0] == tlsRequestMarker {
			if err := serveTLSRequest(in,out,s,audit); err != nil { return err }
			continue
		}
		if b[0] == turnRequestMarker {
			if err := serveTurnRequest(in,out,s,audit); err != nil { return err }
			continue
		}
		if _, err := io.ReadFull(in,b[1:]); err != nil {
			if errors.Is(err,io.EOF) { return io.ErrUnexpectedEOF }
			return err
		}
		r := decodeLockRequest(b)
		sig, err := s.SignLock(r)
		var status byte
		switch {
		case err == nil:
		case errors.Is(err, ErrLockSignerConflict):
			status = 1
		case errors.Is(err, ErrLockSignerRole):
			status = 2
		case errors.Is(err, ErrLockSignerCapacity):
			status = 3
		default:
			status = 4
		}
		if audit != nil {
			if err := audit.RecordLock(r, status); err != nil { return fmt.Errorf("signer audit: %w", err) }
		}
		if status != 0 {
			sig = nil
		}
		reply := binary.BigEndian.AppendUint16([]byte{status}, uint16(len(sig)))
		reply = append(reply, sig...)
		if err := writeLockBytes(out, reply); err != nil {
			return err
		}
		if status == 4 {
			return ErrLockSignerUnavailable
		}
	}
}

// ExchangeLock is synchronous. One owner must serialise calls and enforce a
// process deadline. A transport error invalidates that process connection.
func ExchangeLock(in io.Reader, out io.Writer, r LockRequest) ([]byte, error) {
	b := encodeLockRequest(r)
	if err := writeLockBytes(out, b[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLockSignerUnavailable, err)
	}
	var header [3]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLockSignerUnavailable, err)
	}
	n := int(binary.BigEndian.Uint16(header[1:]))
	if header[0] != 0 {
		if n != 0 {
			return nil, ErrLockSignerUnavailable
		}
		switch header[0] {
		case 1:
			return nil, ErrLockSignerConflict
		case 2:
			return nil, ErrLockSignerRole
		case 3:
			return nil, ErrLockSignerCapacity
		default:
			return nil, ErrLockSignerUnavailable
		}
	}
	if n == 0 || n > lockSignatureLimit {
		return nil, ErrLockSignerUnavailable
	}
	sig := make([]byte, n)
	if _, err := io.ReadFull(in, sig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLockSignerUnavailable, err)
	}
	return sig, nil
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

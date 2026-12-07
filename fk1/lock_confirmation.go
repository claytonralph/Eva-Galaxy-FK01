// SPDX-License-Identifier: Apache-2.0
package fk1

import (
	"crypto/hmac"
	"errors"
)

// LockSVersion is incompatible with legacy Version 2. Version selection is
// explicit at construction; the transport must negotiate it before NewSession.
const LockSVersion byte = 3
const maxLockSignature = 4096

var ErrLocalLockSigner = errors.New("fk1: local confirmation signer unavailable")

// LockConfirmation carries the typed assertion used by the separate signer.
// It describes the local transcript, not an externally established fact.
type LockConfirmation struct {
	Role       Role
	Session    [32]byte
	Epoch      uint64
	Transcript [32]byte
}

func (s *Session) WireVersion() byte {
	if s.lockSign != nil {
		return LockSVersion
	}
	return Version
}

// AuthenticatedEpochs counts locally accepted signed confirmations only.
// It is zero for legacy sessions and does not imply mutual knowledge.
func (s *Session) AuthenticatedEpochs() uint64 {
	if s.lockSign == nil {
		return 0
	}
	return s.confirmed
}

func (s *Session) confirmation(role Role, epoch uint64, transcript [32]byte) LockConfirmation {
	var sid [32]byte
	copy(sid[:], s.sid)
	return LockConfirmation{Role: role, Session: sid, Epoch: epoch, Transcript: transcript}
}

func (s *Session) sealConfirmation(t *turnState, transcript [32]byte) ([]byte, error) {
	mac := lockTag(s.kdf, t.kLock, s.role, transcript)
	if s.lockSign == nil {
		return s.seal(TypeLock, mac), nil
	}
	sig, err := s.lockSign(s.confirmation(s.role, t.epoch, transcript))
	if err != nil || len(sig) == 0 || len(sig) > maxLockSignature {
		return nil, ErrLocalLockSigner
	}
	return s.seal(TypeLock, pack(mac, sig)), nil
}

func (s *Session) verifyConfirmation(t *turnState, transcript [32]byte, body []byte) error {
	fields, err := unpack(body, 2)
	if err != nil || len(fields[0]) != 32 || len(fields[1]) == 0 || len(fields[1]) > maxLockSignature {
		return ErrMalformedBody
	}
	if !hmac.Equal(fields[0], lockTag(s.kdf, t.kLock, s.peerRole(), transcript)) {
		return ErrLockMismatch
	}
	if !s.lockVerify(s.confirmation(s.peerRole(), t.epoch, transcript), fields[1]) {
		return ErrBadSignature
	}
	return nil
}

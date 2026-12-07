//go:build echo_observe_lab

package fk1

import "crypto/sha256"

// LabConfirmedObservation exposes only a copy of the confirmed transcript
// and a derived session identifier for the local observation experiment.
// The caller must serialize access to Session, as for other Session methods.
func (s *Session) LabConfirmedObservation() (uint64, [32]byte, [32]byte) {
	return s.confirmed, sha256.Sum256(s.sid), s.prevT
}

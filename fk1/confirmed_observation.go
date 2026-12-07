// SPDX-License-Identifier: Apache-2.0
package fk1

import "crypto/sha256"

// ConfirmedObservation copies the latest confirmed transcript and a derived
// session identifier. Count zero represents genesis, not a confirmed epoch.
// As with other Session methods, the caller must serialize access.
func (s *Session) ConfirmedObservation() (uint64, [32]byte, [32]byte) {
	return s.confirmed, sha256.Sum256(s.sid), s.prevT
}

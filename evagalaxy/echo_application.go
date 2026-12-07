// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import "errors"

// ErrEchoFrame indicates that the provisional consent profile received an
// unsupported application envelope. It is not proof of cryptographic tampering.
var ErrEchoFrame = errors.New("evagalaxy: unsupported ECHO-R application frame")

// ConfirmedObservation is a local snapshot, not an independently verified receipt.
type ConfirmedObservation struct {
	Count      uint64
	Session    [32]byte
	Transcript [32]byte
}

// EchoObservation returns the latest confirmed snapshot only for a live,
// explicitly negotiated consent profile.
func (c *Conn) EchoObservation() (ConfirmedObservation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.EchoConsent || c.err != nil {
		return ConfirmedObservation{}, false
	}
	n, sid, digest := c.sess.ConfirmedObservation()
	if n == 0 {
		return ConfirmedObservation{}, false
	}
	return ConfirmedObservation{Count: n, Session: sid, Transcript: digest}, true
}

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

// EchoHistoryLimit bounds the number of recent confirmed snapshots retained
// in memory per consent-enabled connection. It is not a time guarantee.
const EchoHistoryLimit = 256

type observationHistory struct {
	latest uint64
	items  [EchoHistoryLimit]ConfirmedObservation
}

func (h *observationHistory) add(o ConfirmedObservation) {
	if o.Count == 0 || o.Count <= h.latest {
		return
	}
	h.items[o.Count%EchoHistoryLimit] = o
	h.latest = o.Count
}

func (h *observationHistory) at(count uint64) (ConfirmedObservation, bool) {
	if count == 0 || count > h.latest || h.latest-count >= EchoHistoryLimit {
		return ConfirmedObservation{}, false
	}
	o := h.items[count%EchoHistoryLimit]
	if o.Count != count {
		return ConfirmedObservation{}, false
	}
	return o, true
}

// rememberEchoLocked records only a successful local confirmation. The
// connection mutex serializes this with FK-1 state and all snapshot readers.
func (c *Conn) rememberEchoLocked() {
	if !c.cfg.EchoConsent || c.err != nil {
		return
	}
	n := c.sess.ConfirmedEpochs()
	if n == 0 || (c.echoHistory != nil && n <= c.echoHistory.latest) {
		return
	}
	if c.echoHistory == nil {
		c.echoHistory = new(observationHistory)
	}
	_, sid, digest := c.sess.ConfirmedObservation()
	c.echoHistory.add(ConfirmedObservation{Count: n, Session: sid, Transcript: digest})
}

// EchoObservationAt copies a retained local observation for the exact count.
// A false result means unavailable, not conflict or proof of peer misconduct.
// Nothing is retained for non-consenting connections or after termination.
func (c *Conn) EchoObservationAt(count uint64) (ConfirmedObservation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.EchoConsent || c.err != nil || c.echoHistory == nil {
		return ConfirmedObservation{}, false
	}
	return c.echoHistory.at(count)
}

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"net"
	"time"
)

const (
	initialAcceptBackoff = 10 * time.Millisecond
	maxAcceptBackoff     = time.Second
)

// nextAcceptBackoff prevents a persistent listener or handshake error from
// turning the server's accept loop into a busy-spin. A closed listener is a
// normal stop condition. Other errors are retried because Listener.Accept also
// reports rejected TLS/FK-1 handshakes, not just net.Listener.Accept failures.
func nextAcceptBackoff(err error, previous time.Duration) (time.Duration, bool) {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return 0, false
	}
	if previous < initialAcceptBackoff {
		return initialAcceptBackoff, true
	}
	next := previous * 2
	if next > maxAcceptBackoff {
		next = maxAcceptBackoff
	}
	return next, true
}

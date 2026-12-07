// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestAcceptBackoffStopsOnClosedListener(t *testing.T) {
	for _, err := range []error{net.ErrClosed, fmt.Errorf("accept: %w", net.ErrClosed)} {
		if delay, retry := nextAcceptBackoff(err, time.Second); retry || delay != 0 {
			t.Fatalf("closed listener: delay=%s retry=%v", delay, retry)
		}
	}
}

func TestAcceptBackoffIsBoundedAndExponential(t *testing.T) {
	var previous time.Duration
	for _, want := range []time.Duration{
		10 * time.Millisecond,
		20 * time.Millisecond,
		40 * time.Millisecond,
		80 * time.Millisecond,
		160 * time.Millisecond,
		320 * time.Millisecond,
		640 * time.Millisecond,
		time.Second,
		time.Second,
	} {
		got, retry := nextAcceptBackoff(errors.New("temporary accept/handshake failure"), previous)
		if !retry || got != want {
			t.Fatalf("previous=%s got=%s retry=%v want=%s", previous, got, retry, want)
		}
		previous = got
	}
}

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestRejectedSetupClosesConnection(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(net.Conn, Config) (*Conn, error)
	}{{"client", Client}, {"server", Server}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			if c, err := tc.open(a, Config{}); err == nil || c != nil {
				t.Fatal("invalid configuration accepted")
			}
			if err := b.SetReadDeadline(time.Now().Add(time.Second)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal(err)
			}
			if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("expected closed stream, got %v", err)
			}
		})
	}
}

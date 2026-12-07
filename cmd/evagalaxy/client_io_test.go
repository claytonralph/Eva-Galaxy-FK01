// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

type localEchoFixture struct {
	messages chan evagalaxy.Message
	echo     bool
	closed   bool
}

func (f *localEchoFixture) Send(p []byte) error {
	if f.echo {
		f.messages <- evagalaxy.Message{Data: append([]byte("echo: "), p...)}
	}
	return nil
}
func (f *localEchoFixture) Recv() (evagalaxy.Message, error) {
	m, ok := <-f.messages
	if !ok {
		return m, io.EOF
	}
	return m, nil
}
func (f *localEchoFixture) Rekey() error           { return nil }
func (f *localEchoFixture) Stats() evagalaxy.Stats { return evagalaxy.Stats{} }
func (f *localEchoFixture) Close() error           { f.closed = true; close(f.messages); return nil }

func TestClientLocalOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, input, expected string
		echo, fail            bool
	}{
		{"EOF", "one\ntwo\n", "queued=2 replies=2 unresolved_reply_count=0", true, false},
		{"quit", "one\n/quit\n", "queued=1 replies=1 unresolved_reply_count=0", true, false},
		{"timeout", "one\n", "queued=1 replies=0 unresolved_reply_count=1", false, true},
		{"empty", "", "queued=0 replies=0 unresolved_reply_count=0", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &localEchoFixture{messages: make(chan evagalaxy.Message, 4), echo: tc.echo}
			var out bytes.Buffer
			err := runClientIO(f, strings.NewReader(tc.input), &out, 50*time.Millisecond)
			if (err != nil) != tc.fail || !f.closed || !strings.Contains(out.String(), tc.expected) {
				t.Fatalf("err=%v closed=%v output=%s", err, f.closed, out.String())
			}
		})
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

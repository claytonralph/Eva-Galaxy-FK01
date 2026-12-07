// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

// clientIO is the existing echo application's transport interface. A successful
// Send means queued locally, not delivery or authenticated peer agreement.
type clientIO interface {
	Send([]byte) error
	Recv() (evagalaxy.Message, error)
	Rekey() error
	Stats() evagalaxy.Stats
	Close() error
}

// runClientIO owns c. It drains ordinary replies after EOF or /quit, with a
// bounded reply wait, and always closes c before returning to the command.
// A blocked reader of interactive stdin may remain until the process exits.
func runClientIO(c clientIO, input io.Reader, output io.Writer, replyWait time.Duration) error {
	var queued, replies atomic.Int64
	var outputMu sync.Mutex
	print := func(format string, args ...any) {
		outputMu.Lock()
		defer outputMu.Unlock()
		fmt.Fprintf(output, format, args...)
	}
	stopInput := make(chan struct{})
	defer close(stopInput)
	receiveDone := make(chan struct{})
	terminal := make(chan error, 1)
	progress := make(chan struct{}, 1)
	go func() {
		defer close(receiveDone)
		for {
			m, err := c.Recv()
			if err != nil {
				terminal <- err
				return
			}
			print("< %s   (epoch %d, legacy-confirmed)\n", m.Data, m.Epoch)
			replies.Add(1)
			select {
			case progress <- struct{}{}:
			default:
			}
		}
	}()
	defer func() {
		c.Close()
		<-receiveDone
		n, r := queued.Load(), replies.Load()
		print("local outcome: queued=%d replies=%d unresolved_reply_count=%d\n", n, r, max(0, n-r))
		print("Reply counts are not proof of remote processing, authenticated agreement or mutual completion.\n")
	}()
	type inputEvent struct {
		line string
		end  bool
		err  error
	}
	events := make(chan inputEvent)
	go func() {
		sc := bufio.NewScanner(input)
		for sc.Scan() {
			select {
			case events <- inputEvent{line: strings.TrimSpace(sc.Text())}:
			case <-stopInput:
				return
			}
		}
		select {
		case events <- inputEvent{end: true, err: sc.Err()}:
		case <-stopInput:
		}
	}()
	drain := func() error {
		timer := time.NewTimer(replyWait)
		defer timer.Stop()
		for replies.Load() < queued.Load() {
			select {
			case <-progress:
			case err := <-terminal:
				if replies.Load() >= queued.Load() {
					return nil
				}
				return fmt.Errorf("connection ended with unresolved replies: %s", describe(err))
			case <-timer.C:
				if replies.Load() >= queued.Load() {
					return nil
				}
				return fmt.Errorf("reply wait expired; outcome unresolved")
			}
		}
		return nil
	}
	for {
		select {
		case err := <-terminal:
			return fmt.Errorf("connection ended: %s", describe(err))
		case event := <-events:
			if event.err != nil {
				return fmt.Errorf("input: %w", event.err)
			}
			if event.end {
				return drain()
			}
			switch event.line {
			case "":
				continue
			case "/quit":
				return drain()
			case "/rekey":
				if err := c.Rekey(); err != nil {
					print("%s\n", describe(err))
				}
			case "/stats":
				print("%+v\n", c.Stats())
			default:
				if err := c.Send([]byte(event.line)); err != nil {
					return fmt.Errorf("send failed; outcome unresolved: %s", describe(err))
				}
				queued.Add(1)
			}
		}
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

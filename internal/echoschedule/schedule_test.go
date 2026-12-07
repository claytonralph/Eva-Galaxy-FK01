// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package echoschedule

import (
	"testing"
	"time"
)

func TestConsentMatrix(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, local := range []bool{false, true} {
		for _, peer := range []bool{false, true} {
			s, err := New(local, peer, 0, start)
			if err != nil {
				t.Fatal(err)
			}
			_, ok := s.Due(start.Add(DefaultInterval), 5, false)
			if ok != (local && peer) {
				t.Fatalf("local=%v peer=%v due=%v", local, peer, ok)
			}
			s, _ = New(local, peer, 0, start)
			_, ok = s.Due(start, 5, true)
			if ok != (local && peer) {
				t.Fatal("close consent mismatch")
			}
		}
	}
}
func TestCheckpointLifecycle(t *testing.T) {
	start := time.Unix(1000, 0)
	s, _ := New(true, true, 0, start)
	if _, ok := s.Due(start.Add(DefaultInterval-time.Second), 1, false); ok {
		t.Fatal("early checkpoint")
	}
	now := start.Add(DefaultInterval)
	if _, ok := s.Due(now, 0, false); ok {
		t.Fatal("no confirmation")
	}
	if n, ok := s.Due(now, 4, false); !ok || n != 4 {
		t.Fatal("missing candidate")
	}
	if _, ok := s.Due(now, 5, true); ok {
		t.Fatal("pending candidate replaced")
	}
	if s.Commit(now, 5) == nil {
		t.Fatal("wrong commit accepted")
	}
	if err := s.Cancel(4); err != nil {
		t.Fatal(err)
	}
	if n, ok := s.Due(now, 5, false); !ok || n != 5 {
		t.Fatal("retry missing")
	}
	if err := s.Commit(now, 5); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Due(now.Add(DefaultInterval), 5, false); ok {
		t.Fatal("duplicate checkpoint")
	}
	if _, ok := s.Due(now.Add(-time.Second), 6, true); ok {
		t.Fatal("backward time accepted")
	}
	if n, ok := s.Due(now.Add(time.Second), 6, true); !ok || n != 6 {
		t.Fatal("final checkpoint missing")
	}
	if err := s.Commit(now.Add(time.Second), 6); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Due(now.Add(2*time.Second), 6, true); ok {
		t.Fatal("duplicate final checkpoint")
	}
}
func TestIntervalValidation(t *testing.T) {
	start := time.Unix(1000, 0)
	if _, err := New(true, true, -time.Second, start); err == nil {
		t.Fatal("negative interval accepted")
	}
	s, _ := New(true, true, time.Second, start)
	if _, ok := s.Due(start.Add(time.Second), 1, false); !ok {
		t.Fatal("custom interval ignored")
	}
}

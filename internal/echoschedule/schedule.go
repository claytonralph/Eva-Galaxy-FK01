// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

// Package echoschedule contains application checkpoint policy only. It does
// not negotiate consent, obtain transcript observations, sign or send receipts.
package echoschedule

import (
	"errors"
	"time"
)

const DefaultInterval = 10 * time.Minute

// Schedule is per session and must be owned by one application coordinator.
// A request is pending until Commit records a successfully exported checkpoint.
// Time is local scheduling input, not evidence of absolute time.
type Schedule struct {
	enabled            bool
	interval           time.Duration
	last               time.Time
	committed, pending uint64
}

// New requires explicit consent from both parties. Zero interval uses the
// research default. No consent is inferred from the opening profile.
func New(local, peer bool, interval time.Duration, start time.Time) (*Schedule, error) {
	if interval < 0 {
		return nil, errors.New("negative checkpoint interval")
	}
	if interval == 0 {
		interval = DefaultInterval
	}
	return &Schedule{enabled: local && peer, interval: interval, last: start}, nil
}

// Due returns a checkpoint candidate only for a newer confirmed observation.
// A close event requests a final checkpoint even before the interval expires.
// The caller supplies the observation and retains it while the candidate is
// pending. Repeated calls do not replace a pending observation.
func (s *Schedule) Due(now time.Time, confirmed uint64, closing bool) (uint64, bool) {
	if !s.enabled || s.pending != 0 || confirmed <= s.committed || now.Before(s.last) {
		return 0, false
	}
	if !closing && now.Sub(s.last) < s.interval {
		return 0, false
	}
	s.pending = confirmed
	return confirmed, true
}

// Commit records local successful persistence, not peer agreement.
func (s *Schedule) Commit(now time.Time, count uint64) error {
	if s.pending == 0 || s.pending != count || now.Before(s.last) {
		return errors.New("no matching checkpoint candidate")
	}
	s.committed = count
	s.pending = 0
	s.last = now
	return nil
}

// Cancel releases the matching candidate after local failure. The caller can
// retry; no successful checkpoint or evidence verdict is inferred.
func (s *Schedule) Cancel(count uint64) error {
	if s.pending == 0 || s.pending != count {
		return errors.New("no matching checkpoint candidate")
	}
	s.pending = 0
	return nil
}

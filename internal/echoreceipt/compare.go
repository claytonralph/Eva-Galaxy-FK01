//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package echoreceipt

import (
	"fmt"
	"sort"
)

// ViewDifference compares two authenticated assertions at the same role/count.
// Fingerprints identify the supplied evidence objects, not real-world actors.
type ViewDifference struct {
	Role    string `json:"role"`
	Count   uint64 `json:"confirmed_epochs"`
	Left    string `json:"left_receipt_sha256"`
	Right   string `json:"right_receipt_sha256"`
	Verdict string `json:"verdict"`
}

type ViewComparison struct {
	Format              string           `json:"format"`
	Session             string           `json:"session_digest"`
	Matching            int              `json:"identical_receipts"`
	OnlyLeft            int              `json:"only_left"`
	OnlyRight           int              `json:"only_right"`
	TranscriptConflicts int              `json:"transcript_conflicts"`
	HistoryDifferences  int              `json:"history_differences"`
	SignatureVariants   int              `json:"signature_variants"`
	Differences         []ViewDifference `json:"differences"`
	Limitation          string           `json:"limitation"`
}

// CompareViews verifies each complete-from-genesis export before comparing.
// It never merges a branched history into the ordered ledger or infers an
// unseen receipt. Different signatures on an identical body are not conflict.
func CompareViews(pins []Pin, left, right Export) (ViewComparison, error) {
	out := ViewComparison{Differences: []ViewDifference{}, Limitation: "Comparison of supplied verified views only; no completeness, epoch provenance, attribution, timing or fair exchange established."}
	a, err := Review(pins, left)
	if err != nil {
		return out, fmt.Errorf("left view: %w", err)
	}
	b, err := Review(pins, right)
	if err != nil {
		return out, fmt.Errorf("right view: %w", err)
	}
	if a.Format != b.Format || a.Session == "" || a.Session != b.Session {
		return out, fmt.Errorf("comparison requires nonempty views of the same session and domain")
	}
	out.Format, out.Session = a.Format, a.Session
	type key struct {
		role  string
		count uint64
	}
	l, r := map[key]Receipt{}, map[key]Receipt{}
	for _, v := range left.Receipts {
		l[key{v.Role, v.Count}] = v
	}
	for _, v := range right.Receipts {
		r[key{v.Role, v.Count}] = v
	}
	for k, x := range l {
		y, ok := r[k]
		if !ok {
			out.OnlyLeft++
			continue
		}
		xf, err := FingerprintFor(out.Format, x)
		if err != nil {
			return ViewComparison{}, err
		}
		yf, err := FingerprintFor(out.Format, y)
		if err != nil {
			return ViewComparison{}, err
		}
		verdict := ""
		switch {
		case x.Transcript != y.Transcript:
			verdict = "TRANSCRIPT_CONFLICT"
			out.TranscriptConflicts++
		case x.Previous != y.Previous:
			verdict = "HISTORY_DIFFERENCE"
			out.HistoryDifferences++
		case xf != yf:
			verdict = "SIGNATURE_VARIANT"
			out.SignatureVariants++
		default:
			out.Matching++
			continue
		}
		out.Differences = append(out.Differences, ViewDifference{k.role, k.count, xf, yf, verdict})
	}
	for k := range r {
		if _, ok := l[k]; !ok {
			out.OnlyRight++
		}
	}
	sort.Slice(out.Differences, func(i, j int) bool {
		a, b := out.Differences[i], out.Differences[j]
		if a.Count != b.Count {
			return a.Count < b.Count
		}
		return a.Role < b.Role
	})
	return out, nil
}

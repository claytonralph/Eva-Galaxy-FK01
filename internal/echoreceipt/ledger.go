//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package echoreceipt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const ledgerLimit = 256

// EncodeReceipt produces the canonical on-disk representation of an existing
// laboratory receipt. This does not change the signed body or authenticate it.
func EncodeReceipt(r Receipt) ([]byte, error) {
	if _, err := Fingerprint(r); err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DecodeReceipt accepts only the canonical representation, not a general JSON
// document. Historical JSON exports retain their existing reader.
func DecodeReceipt(b []byte) (Receipt, error) {
	var r Receipt
	if len(b) > 8192 {
		return r, fmt.Errorf("receipt exceeds ledger record limit")
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	canonical, err := EncodeReceipt(r)
	if err != nil || !bytes.Equal(b, canonical) {
		return Receipt{}, fmt.Errorf("noncanonical ledger receipt")
	}
	return r, nil
}

// CreateLedger requires a new trusted directory. Use one writer per session.
func CreateLedger(dir string) error { return os.Mkdir(dir, 0700) }

func recordName(index int) string { return fmt.Sprintf("%06d.json", index) }

// ReadLedger reconstructs and verifies the local receipt chain. Pins must be
// supplied independently. Missing suffixes and filesystem rollback cannot be
// detected from the directory alone.
func ReadLedger(dir string, pins []Pin) (Export, error) {
	return ReadLedgerFor(Format, dir, pins)
}

// ReadLedgerFor requires the expected domain from the caller. A directory
// contains records, not a trusted statement of which domain to use.
func ReadLedgerFor(format, dir string, pins []Pin) (Export, error) {
	out := Export{Format: format, Receipts: []Receipt{}}
	if _, err := receiptContext(format); err != nil {
		return out, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out, err
	}
	if len(entries) > ledgerLimit {
		return out, fmt.Errorf("ledger record limit exceeded")
	}
	for i, entry := range entries {
		if entry.Name() != recordName(i+1) || !entry.Type().IsRegular() {
			return out, fmt.Errorf("unexpected ledger entry %q", entry.Name())
		}
		info, err := entry.Info()
		if err != nil {
			return out, err
		}
		if info.Size() > 8192 {
			return out, fmt.Errorf("oversized ledger record")
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return out, err
		}
		r, err := DecodeReceipt(b)
		if err != nil {
			return out, err
		}
		out.Receipts = append(out.Receipts, r)
	}
	if _, err := Review(pins, out); err != nil {
		return out, err
	}
	return out, nil
}

// AppendReceipt verifies the whole candidate chain before exclusive creation.
// A failed write may leave a partial record; the next read fails closed. This
// is not crash-atomic storage, an externally witnessed log, or fair exchange.
func AppendReceipt(dir string, pins []Pin, r Receipt) error {
	return AppendReceiptFor(Format, dir, pins, r)
}

// AppendReceiptFor verifies the candidate chain under exactly one domain.
func AppendReceiptFor(format, dir string, pins []Pin, r Receipt) error {
	out, err := ReadLedgerFor(format, dir, pins)
	if err != nil {
		return err
	}
	if len(out.Receipts) >= ledgerLimit {
		return fmt.Errorf("ledger record limit exceeded")
	}
	out.Receipts = append(out.Receipts, r)
	if _, err := Review(pins, out); err != nil {
		return err
	}
	b, err := EncodeReceipt(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, recordName(len(out.Receipts))), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

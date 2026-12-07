// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package fk1

import (
	"crypto/sha512"
	"encoding/binary"
)

// CompositeSigner is an AND-combiner of two identity signatures (H03),
// structured after RFC 10073 (composite ML-DSA): both components sign the same
// domain-separated message representative M' = prefix || len(label) || label ||
// SHA-512(msg), and verification requires BOTH. It is NOT an RFC 10073
// implementation (different prefix, no OIDs, no ML-DSA context handling);
// it implements FK-1's generic combiner logic. Component algorithms are
// supplied by callers. The evagalaxy transport supports ML-DSA-65 and
// Ed25519 with Go 1.27; some historical tests use Ed25519 stand-ins.
type CompositeSigner struct {
	Label string
	A, B  Signer
}

type CompositeVerifier struct {
	Label string
	A, B  Verifier
}

const compositePrefix = "FK1-CompositeSig-v1"

func compositeRepresentative(label string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	out := append([]byte(compositePrefix), byte(len(label)))
	out = append(out, label...)
	return append(out, h[:]...)
}

func (c CompositeSigner) Sign(msg []byte) ([]byte, error) {
	m := compositeRepresentative(c.Label, msg)
	sa, err := c.A.Sign(m)
	if err != nil {
		return nil, err
	}
	sb, err := c.B.Sign(m)
	if err != nil {
		return nil, err
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(sa)))
	out = append(out, sa...)
	return append(out, sb...), nil
}

func (c CompositeVerifier) Verify(msg, sig []byte) bool {
	if len(sig) < 2 {
		return false
	}
	la := int(binary.BigEndian.Uint16(sig))
	if len(sig) < 2+la {
		return false
	}
	sa, sb := sig[2:2+la], sig[2+la:]
	m := compositeRepresentative(c.Label, msg)
	okA := c.A.Verify(m, sa)
	okB := c.B.Verify(m, sb)
	return okA && okB // both required: no stripping
}

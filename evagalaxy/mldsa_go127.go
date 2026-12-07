// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

//go:build go1.27

package evagalaxy

import (
	"crypto/mldsa"
	"errors"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// ML-DSA-65 (FIPS 204) via the Go 1.27 standard library. Signatures carry the
// context string pqContext, so they cannot be confused with signatures the
// same key makes for any other purpose.

type mldsaSigner struct{ sk *mldsa.PrivateKey }

func (s mldsaSigner) Sign(msg []byte) ([]byte, error) {
	return s.sk.Sign(nil, msg, &mldsa.Options{Context: pqContext})
}

type mldsaVerifier struct{ pk *mldsa.PublicKey }

func (v mldsaVerifier) Verify(msg, sig []byte) bool {
	return len(sig) == mldsa.MLDSA65SignatureSize &&
		mldsa.Verify(v.pk, msg, sig, &mldsa.Options{Context: pqContext}) == nil
}

func init() {
	pqImpl = &pqScheme{
		name: "mldsa65",
		generate: func() ([]byte, error) {
			sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				return nil, err
			}
			return sk.Bytes(), nil
		},
		signer: func(seed []byte) (fk1.Signer, []byte, error) {
			sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
			if err != nil {
				return nil, nil, err
			}
			return mldsaSigner{sk}, sk.PublicKey().Bytes(), nil
		},
		verifier: func(pub []byte) (fk1.Verifier, error) {
			if len(pub) != mldsa.MLDSA65PublicKeySize {
				return nil, errors.New("evagalaxy: bad ML-DSA-65 public key size")
			}
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
			if err != nil {
				return nil, err
			}
			return mldsaVerifier{pk}, nil
		},
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"bytes"
	"crypto/sha256"
	"fmt"
)

// IdentityInfo contains public identifiers only. Pair verification is local;
// it does not establish peer trust, key ownership or revocation status.
type IdentityInfo struct {
	Classical string
	EdSHA256  string
	PQSHA256  string
}

// CheckIdentityPair verifies that both files represent the same identity,
// including the presence and value of the optional post-quantum public key.
func CheckIdentityPair(privatePath, publicPath string) (IdentityInfo, error) {
	id, err := LoadIdentity(privatePath)
	if err != nil {
		return IdentityInfo{}, err
	}
	return checkLoadedIdentity(id, publicPath)
}

func checkLoadedIdentity(id *Identity, publicPath string) (IdentityInfo, error) {
	pub, pq, err := LoadPeerKeys(publicPath)
	if err != nil {
		return IdentityInfo{}, err
	}
	if !bytes.Equal(id.Public(), pub) || !bytes.Equal(id.PQPublic(), pq) {
		return IdentityInfo{}, fmt.Errorf("evagalaxy: identity pair does not match")
	}
	info := IdentityInfo{Classical: Fingerprint(pub), EdSHA256: fmt.Sprintf("%x", sha256.Sum256(pub))}
	if len(pq) != 0 {
		info.PQSHA256 = fmt.Sprintf("%x", sha256.Sum256(pq))
	}
	return info, nil
}

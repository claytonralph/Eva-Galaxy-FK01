// SPDX-License-Identifier: Apache-2.0
//go:build !go1.27

package evagalaxy

import (
	"crypto/tls"
	"io"
)

// The v0.3 protected TLS profile requires the pinned Go 1.27+
// cryptographic interfaces. Older builds must fail closed, not fall back
// to the legacy in-process identity path.
const tlsRequestMarker byte = 254

func serveTLSRequest(_ io.Reader, _ io.Writer, _ *LockSigner, _ *SignerAudit) error {
	return ErrNoPQ
}

func protectedTLSConfig(_ Config, _ bool) (*tls.Config, error) {
	return nil, ErrNoPQ
}

func (c *LockSignerClient) CheckReady(_ bool) error { return ErrNoPQ }

// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// Native TLS authentication experiment. No custom handshake messages or primitives.
func init() { apexTLSConfig = nativeApexTLS }

func nativeApexTLS(c Config, server bool) (*tls.Config, error) {
	if c.Identity == nil || len(c.PeerPQ) != mldsa.MLDSA65PublicKeySize || c.Identity.pqSeed == nil {
		return nil, ErrNoPQ
	}
	// Check the configured pin before opening the connection.
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), c.PeerPQ); err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), c.Identity.pqSeed)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "EVA-GALAXY APEX experimental"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, SignatureAlgorithm: x509.MLDSA65}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, sk.PublicKey(), sk)
	if err != nil {
		return nil, err
	}
	peer := bytes.Clone(c.PeerPQ)
	verify := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return ErrPeerMismatch
		}
		crt := cs.PeerCertificates[0]
		pub, ok := crt.PublicKey.(*mldsa.PublicKey)
		if !ok || pub.Parameters() != mldsa.MLDSA65() || !bytes.Equal(pub.Bytes(), peer) {
			return ErrPeerMismatch
		}
		if crt.SignatureAlgorithm != x509.MLDSA65 {
			return errors.New("evagalaxy: APEX requires ML-DSA-65 certificate signatures")
		}
		if t := time.Now(); t.Before(crt.NotBefore) || t.After(crt.NotAfter) {
			return errors.New("evagalaxy: APEX peer certificate expired or not yet valid")
		}
		return crt.CheckSignature(crt.SignatureAlgorithm, crt.RawTBSCertificate, crt.Signature)
	}
	// Pinned trust, rather than a CA chain. Native TLS CertificateVerify supplies
	// possession proof; VerifyConnection enforces the separately configured pin.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: sk, SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.MLDSA65}}}, InsecureSkipVerify: true, VerifyConnection: verify, NextProtos: []string{c.alpn()}, SessionTicketsDisabled: true}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
	}
	return cfg, nil
}
